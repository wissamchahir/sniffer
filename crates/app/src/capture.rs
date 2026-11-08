use std::io::Write;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use sniffer_engine::adapter::Choice;
use sniffer_engine::capture::STATISTICS_INTERVAL;
use sniffer_engine::capturing::{
    CaptureState, Capturing, Command as CaptureCommand, StartAnswer, StartRefusal,
};
use sniffer_engine::lists::hiding::RuleBook;
use sniffer_engine::location;
use sniffer_engine::service::Reply;
use sniffer_engine::sniffer::Sniffer;
use sniffer_engine::storage::StoredRules;

use crate::command::{
    Command, Failure, Host, chosen, deadline_after, options, seconds, unwritable, with_engine,
    with_session,
};
use crate::frame::{self, Frame};
use crate::lists;
use crate::lookups;
use crate::session;
use crate::storage;
use crate::waiting;

pub(crate) const STOPPED: &str = "Sniffer's capture service stopped.";

const STARTUP_PATIENCE: Duration = Duration::from_secs(30);

pub(crate) const COMMANDS: &[Command<'static>] = &[
    Command {
        name: "adapters",
        usage: "sniffer adapters",
        summary: "Lists every adapter Npcap can capture on, and the one Automatic picks",
        run: adapters,
    },
    Command {
        name: "status",
        usage: "sniffer status [--adapter ID]",
        summary: "Prints Npcap's state, the adapter Sniffer would capture on and why, and exits",
        run: status,
    },
    Command {
        name: "watch",
        usage: "sniffer watch [--adapter ID] [--for N] [--numbers REPORT]",
        summary: "Captures on Automatic's adapter or the one you name, and prints what changes, for N seconds or until you stop it; with an analyser's REPORT, each peer's session kind and state",
        run: watch,
    },
];

fn stored(sniffer: &Sniffer) -> Choice {
    sniffer
        .storage
        .read(|stored| stored.notebook.choice().clone())
}

fn settle(
    sniffer: &Sniffer,
    host: &Host<'_>,
    is_done: impl Fn(&Capturing) -> bool,
) -> Result<Frame, Failure> {
    settle_within(sniffer, host.is_interrupted, STARTUP_PATIENCE, is_done)
}

fn settle_within(
    sniffer: &Sniffer,
    is_interrupted: &dyn Fn() -> bool,
    patience: Duration,
    is_done: impl Fn(&Capturing) -> bool,
) -> Result<Frame, Failure> {
    let Some(deadline) = Instant::now().checked_add(patience) else {
        return Err(Failure::Unable(unsettled(patience)));
    };
    match waiting::until(
        &sniffer.changes,
        &sniffer.capture,
        Some(deadline),
        is_interrupted,
        |capturing| {
            if !capturing.is_settled() || !is_done(capturing) {
                return None;
            }
            Some(Frame::of(capturing))
        },
    ) {
        waiting::Waited::Late => Err(Failure::Unable(unsettled(patience))),
        other => other.ready(STOPPED),
    }
}

pub(crate) fn await_started(
    sniffer: &Sniffer,
    is_interrupted: &dyn Fn() -> bool,
    choice: Option<&Choice>,
) -> Result<Frame, Failure> {
    await_started_within(sniffer, is_interrupted, choice, STARTUP_PATIENCE)
}

fn await_started_within(
    sniffer: &Sniffer,
    is_interrupted: &dyn Fn() -> bool,
    choice: Option<&Choice>,
    patience: Duration,
) -> Result<Frame, Failure> {
    if let Some(choice) = choice {
        sniffer.capture.send(CaptureCommand::Choose(choice.clone()));
    }
    let (reply, answer) = Reply::channel(StartAnswer::Refused(StartRefusal::Stopped));
    sniffer.capture.send(CaptureCommand::Start(reply));
    let Some(deadline) = Instant::now().checked_add(patience) else {
        return Err(Failure::Unable(unsettled(patience)));
    };
    match waiting::answer(&answer, Some(deadline), is_interrupted) {
        waiting::Waited::Ready(StartAnswer::Refused(StartRefusal::Stopped))
        | waiting::Waited::Stopped(_) => {
            let waited = waiting::until(
                &sniffer.changes,
                &sniffer.capture,
                Some(deadline),
                is_interrupted,
                |_| None::<()>,
            );
            match waited {
                waiting::Waited::Stopped(Some(stopped)) => {
                    Err(Failure::Unable(stopped.to_string()))
                }
                _ => Err(Failure::Unable(STOPPED.to_owned())),
            }
        }
        waiting::Waited::Ready(StartAnswer::Started(_) | StartAnswer::Refused(_)) => {
            Ok(sniffer.capture.read(Frame::of))
        }
        waiting::Waited::Late => Err(Failure::Unable(unsettled(patience))),
        waiting::Waited::Interrupted => Err(Failure::Reported),
    }
}

pub(crate) fn stopped(sniffer: &Sniffer) -> Result<(), Failure> {
    match sniffer.died() {
        Some(stopped) => Err(Failure::Unable(stopped.to_string())),
        None => Ok(()),
    }
}

fn unsettled(patience: Duration) -> String {
    format!(
        "Sniffer's capture service didn't finish starting within {} seconds.",
        patience.as_secs()
    )
}

fn adapters(arguments: &[String], output: &mut dyn Write, host: &Host<'_>) -> Result<(), Failure> {
    options(arguments, &[])?;
    with_engine(host, |sniffer| {
        settle(sniffer, host, |_| true)?;
        let (frame, listing) = sniffer.capture.read(|capturing| {
            (
                Frame::of(capturing),
                frame::adapters(capturing.adapters(), capturing.automatic().as_ref()),
            )
        });
        let is_listed = frame.source.is_listed();
        let text = if is_listed {
            listing
        } else {
            frame.render((host.clock)(), location::locate)
        };
        write!(output, "{text}").map_err(|error| unwritable(&error))?;
        if is_listed {
            Ok(())
        } else {
            Err(Failure::Reported)
        }
    })
}

fn status(arguments: &[String], output: &mut dyn Write, host: &Host<'_>) -> Result<(), Failure> {
    let options = options(arguments, &["--adapter"])?;
    with_engine(host, |sniffer| {
        let asked = chosen(&options);
        if let Some(choice) = &asked {
            sniffer.capture.send(CaptureCommand::Choose(choice.clone()));
        }
        let choice = asked.unwrap_or_else(|| stored(sniffer));
        let frame = settle(sniffer, host, |capturing| capturing.choice() == &choice)?;
        write!(output, "{}", frame.render((host.clock)(), location::locate))
            .map_err(|error| unwritable(&error))?;
        if sniffer.capture.read(Capturing::can_start) {
            Ok(())
        } else {
            Err(Failure::Reported)
        }
    })
}

fn watch(arguments: &[String], output: &mut dyn Write, host: &Host<'_>) -> Result<(), Failure> {
    let options = options(arguments, &["--adapter", "--for", "--numbers"])?;
    let duration = seconds(&options)?;
    let choice = chosen(&options);
    let session = options
        .get("--numbers")
        .map(|report| session::measured(report))
        .transpose()?;
    with_session(host, session, |sniffer| {
        follow(
            sniffer,
            choice.as_ref(),
            duration,
            output,
            host,
            &mut || Ok(String::new()),
        )
    })
}

pub(crate) fn follow(
    sniffer: &Sniffer,
    choice: Option<&Choice>,
    duration: Option<Duration>,
    output: &mut dyn Write,
    host: &Host<'_>,
    extra: &mut dyn FnMut() -> Result<String, Failure>,
) -> Result<(), Failure> {
    await_started(sniffer, host.is_interrupted, choice)?;
    let book = RuleBook::open(Box::new(
        StoredRules::open(&sniffer.storage)
            .map_err(|problem| Failure::Unable(problem.to_string()))?,
    ))
    .map_err(Failure::Unable)?;
    lists::wait_loaded(sniffer, host)?;
    let mut frame = sniffer.capture.read(Frame::of);
    frame.sessions = session::sessions(sniffer);
    let deadline = duration.map(deadline_after).transpose()?;
    let mut shown: Option<String> = None;
    loop {
        let stored = sniffer.storage.read(Clone::clone);
        let sorted = lists::sorted(sniffer, &book, &frame.peers);
        frame.joined = Some(lists::joined(sniffer, &sorted.shown, &stored));
        frame.makers = Some(sniffer.lists.read(|lists| {
            frame
                .devices
                .iter()
                .map(|device| lists.maker(device.hardware))
                .collect()
        }));
        let visible: Vec<Ipv4Addr> = sorted.shown.iter().map(|peer| peer.address).collect();
        let is_shown = |address: Ipv4Addr| sorted.shown.iter().any(|peer| peer.address == address);
        let rest = lists::hidden_rows(&sorted)
            + &storage::lines(&visible, &stored)
            + &sniffer
                .lookups
                .read(|found| lookups::lines(&visible, |address| found.answers(address)))
            + &extra()?;
        let key = frame.render_without_ages(location::locate, is_shown) + &rest;
        if shown.as_ref() != Some(&key) {
            let text = frame.render_shown((host.clock)(), location::locate, is_shown) + &rest;
            let separator = if shown.is_some() { "\n" } else { "" };
            if let Some(error) = write!(output, "{separator}{text}").err() {
                break Err(unwritable(&error));
            }
            shown = Some(key);
        }
        stopped(sniffer)?;
        if frame.is_over() {
            break Err(Failure::Reported);
        }
        let wait = deadline.map_or(STATISTICS_INTERVAL, |deadline| {
            deadline
                .saturating_duration_since(Instant::now())
                .min(STATISTICS_INTERVAL)
        });
        if wait.is_zero() {
            break Ok(());
        }
        let _ = sniffer.changes.wait(wait);
        if (host.is_interrupted)() {
            break Ok(());
        }
        frame = sniffer.capture.read(Frame::of);
        frame.sessions = session::sessions(sniffer);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Write;
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
    use std::sync::mpsc::{Receiver, Sender};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};
    use std::{env, fs, process};

    use sniffer_engine::adapter::{Adapter, AdapterId, CaptureAdapter, Choice, InterfaceAddress};
    use sniffer_engine::block::AddressBlock;
    use sniffer_engine::capture::{CaptureEvent, Statistics};
    use sniffer_engine::capturing::{
        CaptureState, CaptureSystem, Command as CaptureCommand, Source,
    };
    use sniffer_engine::datagram::{Datagram, Direction, Ports, Unread};
    use sniffer_engine::folders::Folders;
    use sniffer_engine::lookups::Unplugged;
    use sniffer_engine::npcap::{CaptureAccess, Npcap, NpcapProblem, NpcapVersion};
    use sniffer_engine::service::Sink;
    use sniffer_engine::sniffer::{Parts, Sniffer};

    use super::{
        STARTUP_PATIENCE, await_started, await_started_within, follow, settle_within, stopped,
    };
    use crate::command::tests::{Outcome, now, run_with, run_without_engine};
    use crate::command::{Failure, Host};

    pub(crate) const STANDARD: Npcap = Npcap {
        version: NpcapVersion::MINIMUM,
        access: CaptureAccess::StandardUser,
    };
    pub(crate) const WI_FI_ID: &str = "{8EAF1B11-C398-4664-A300-6F4B82485CE5}";
    const WI_FI_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 168, 18, 17);
    const HOTSPOT_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 1);
    pub(crate) const THIS_PC: &str = "No console adapter, so Sniffer captures this PC's own traffic. Turn on Mobile Hotspot or Internet Connection Sharing in Windows for a console.\n";

    pub(crate) fn adapter(id: &str, description: &str, address: Ipv4Addr) -> Adapter {
        Adapter {
            name: format!("\\Device\\NPF_{id}"),
            description: description.to_owned(),
            addresses: vec![InterfaceAddress {
                address,
                network: AddressBlock::new(address, 24).expect("a /24 block"),
            }],
        }
    }

    pub(crate) fn wi_fi() -> Adapter {
        adapter(WI_FI_ID, "Intel(R) Wi-Fi 6 AX201 160MHz", WI_FI_ADDRESS)
    }

    pub(crate) fn hotspot() -> Adapter {
        adapter(
            "{3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}",
            "Microsoft Wi-Fi Direct Virtual Adapter #2",
            HOTSPOT_ADDRESS,
        )
    }

    static IS_INTERRUPTED: AtomicBool = AtomicBool::new(false);

    fn is_interrupted() -> bool {
        IS_INTERRUPTED.load(Ordering::Acquire)
    }

    fn is_never_interrupted() -> bool {
        false
    }

    pub(crate) enum Opening {
        Delivers(Vec<CaptureEvent>),
        DeliversWhen(std::sync::Arc<Mutex<Receiver<()>>>, Vec<CaptureEvent>),
        Fails(String),
        Lists(Vec<Adapter>),
        ListsAfter(Duration, Vec<Adapter>),
        Panics,
    }

    pub(crate) struct Pc {
        pub(crate) npcap: Option<Result<Npcap, NpcapProblem>>,
        pub(crate) adapters: Mutex<Result<Vec<Adapter>, String>>,
        pub(crate) internet_address: Option<IpAddr>,
        pub(crate) is_watching: bool,
        pub(crate) opening: Opening,
        pub(crate) watch: Mutex<Option<Sink<()>>>,
        pub(crate) gate: Option<Mutex<Receiver<()>>>,
        pub(crate) opening_gate: Option<Arc<Mutex<Receiver<()>>>>,
        pub(crate) opening_reporter: Option<Mutex<Sender<()>>>,
        pub(crate) touched: Arc<AtomicBool>,
        pub(crate) folder: Folder,
        pub(crate) lists: AtomicU32,
        pub(crate) panics_on_list: Option<u32>,
    }

    pub(crate) struct Folder(PathBuf);

    impl Folder {
        pub(crate) fn unique() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let number = NEXT.fetch_add(1, Ordering::Relaxed);
            let folder = env::temp_dir().join(format!("sniffer-app-{}-{number}", process::id()));
            let _ = fs::remove_dir_all(&folder);
            Self(folder)
        }

        pub(crate) fn folders(&self) -> Folders {
            Folders::under(&self.0.join("Roaming"), &self.0.join("Local"))
        }
    }

    impl Pc {
        pub(crate) fn with(adapters: Vec<Adapter>, opening: Opening) -> Self {
            Self {
                npcap: Some(Ok(STANDARD)),
                adapters: Mutex::new(Ok(adapters)),
                internet_address: Some(IpAddr::V4(WI_FI_ADDRESS)),
                is_watching: true,
                opening,
                watch: Mutex::new(None),
                gate: None,
                opening_gate: None,
                opening_reporter: None,
                touched: Arc::new(AtomicBool::new(false)),
                folder: Folder::unique(),
                lists: AtomicU32::new(0),
                panics_on_list: None,
            }
        }

        pub(crate) fn parts(self) -> Parts {
            let folders = Ok(self.folder.folders());
            Parts {
                capture: Box::new(self),
                folders,
                lookups: Box::new(Unplugged),
                lists: Arc::new(crate::lists::tests::Unplugged),
            }
        }
    }

    impl CaptureSystem for Pc {
        fn detect_npcap(&self) -> Result<Npcap, NpcapProblem> {
            self.touched.store(true, Ordering::Relaxed);
            if let Some(gate) = &self.gate {
                let _ = gate.lock().expect("the gate").recv();
            }
            self.npcap.expect("this PC's Npcap check fails")
        }

        fn list_adapters(&self) -> Result<Vec<Adapter>, String> {
            let call = self.lists.fetch_add(1, Ordering::Relaxed);
            assert!(
                self.panics_on_list != Some(call),
                "the adapter list can't be read"
            );
            self.adapters.lock().expect("the adapters").clone()
        }

        fn internet_address(&self) -> Option<IpAddr> {
            self.internet_address
        }

        fn watch_addresses(&self, changes: Sink<()>) -> Option<Box<dyn Send>> {
            self.is_watching.then(|| {
                *self.watch.lock().expect("the watch") = Some(changes);
                Box::new(()) as Box<dyn Send>
            })
        }

        fn open(
            &self,
            _adapter: &CaptureAdapter,
            events: Sink<CaptureEvent>,
        ) -> Result<(), String> {
            if let Some(reporter) = &self.opening_reporter {
                let _ = reporter.lock().expect("the opening reporter").send(());
            }
            if let Some(gate) = &self.opening_gate {
                let _ = gate.lock().expect("the opening gate").recv();
            }
            match &self.opening {
                Opening::Delivers(delivered) => {
                    for event in delivered {
                        events.deliver(event.clone());
                    }
                }
                Opening::DeliversWhen(release, delivered) => {
                    let release = std::sync::Arc::clone(release);
                    let delivered = delivered.clone();
                    let events = events.clone();
                    thread::spawn(move || {
                        let _ = release.lock().expect("the release").recv();
                        for event in &delivered {
                            events.deliver(event.clone());
                        }
                    });
                }
                Opening::Fails(reason) => return Err(reason.clone()),
                Opening::Lists(adapters) => {
                    *self.adapters.lock().expect("the adapters") = Ok(adapters.clone());
                    let watch = self.watch.lock().expect("the watch");
                    watch.as_ref().expect("a watch").deliver(());
                }
                Opening::ListsAfter(delay, adapters) => {
                    *self.adapters.lock().expect("the adapters") = Ok(adapters.clone());
                    let watch = self
                        .watch
                        .lock()
                        .expect("the watch")
                        .as_ref()
                        .expect("a watch")
                        .clone();
                    let delay = *delay;
                    thread::spawn(move || {
                        thread::sleep(delay);
                        watch.deliver(());
                    });
                }
                Opening::Panics => panic!("the capture can't open"),
            }
            Ok(())
        }
    }

    fn adapters(pc: impl Fn() -> Pc + Send + 'static) -> Outcome {
        run_with(&["adapters"], move || pc().parts())
    }

    const NO_PICK: &str =
        "Automatic picks no adapter: no console adapter and no internet connection.\n";

    #[test]
    fn lists_every_adapter_with_the_one_automatic_picks() {
        let loopback = Adapter {
            name: "\\Device\\NPF_Loopback".to_owned(),
            description: "Adapter for loopback traffic capture".to_owned(),
            addresses: Vec::new(),
        };
        let outcome =
            adapters(move || Pc::with(vec![wi_fi(), hotspot(), loopback.clone()], Opening::Panics));
        assert_eq!(outcome.code, 0);
        assert_eq!(
            outcome.output,
            "ID                                      Name                                       IPv4 addresses    Automatic\n\
             {8EAF1B11-C398-4664-A300-6F4B82485CE5}  Intel(R) Wi-Fi 6 AX201 160MHz              192.168.1.17/24\n\
             {3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}  Microsoft Wi-Fi Direct Virtual Adapter #2  192.168.137.1/24  Mobile Hotspot\n\
             LOOPBACK                                Adapter for loopback traffic capture       None\n"
        );
        assert_eq!(outcome.errors, "");
    }

    #[test]
    fn says_when_automatic_picks_no_adapter() {
        let outcome = adapters(|| Pc {
            internet_address: None,
            ..Pc::with(vec![wi_fi()], Opening::Panics)
        });
        assert_eq!(outcome.code, 0);
        assert_eq!(
            outcome.output,
            format!(
                "ID                                      Name                           IPv4 addresses    Automatic\n\
                 {WI_FI_ID}  Intel(R) Wi-Fi 6 AX201 160MHz  192.168.1.17/24\n{NO_PICK}"
            )
        );
    }

    #[test]
    fn says_when_npcap_lists_no_adapter() {
        let outcome = adapters(|| Pc::with(Vec::new(), Opening::Panics));
        assert_eq!(outcome.code, 0);
        assert_eq!(
            outcome.output,
            format!("Npcap lists no adapter.\n{NO_PICK}")
        );
    }

    #[test]
    fn fails_to_list_adapters_without_npcap() {
        let outcome = adapters(|| Pc {
            npcap: Some(Err(NpcapProblem::Missing)),
            ..Pc::with(vec![wi_fi()], Opening::Panics)
        });
        assert_eq!(outcome.code, 1);
        assert!(outcome.output.starts_with("Npcap is missing."));
    }

    #[test]
    fn fails_when_windows_cannot_list_the_adapters() {
        let outcome = adapters(|| Pc {
            adapters: Mutex::new(Err("PacketGetAdapterNames failed".to_owned())),
            ..Pc::with(Vec::new(), Opening::Panics)
        });
        assert_eq!(outcome.code, 1);
        assert_eq!(
            outcome.output,
            "Npcap 1.86, captures as a standard user\n\
             Sniffer couldn't list the network adapters: PacketGetAdapterNames failed\n\
             Stopped\n0 peers\n"
        );
    }

    fn status(arguments: &[&str], pc: impl Fn() -> Pc + Send + 'static) -> Outcome {
        let arguments: Vec<&str> = ["status"].iter().chain(arguments).copied().collect();
        run_with(&arguments, move || pc().parts())
    }

    #[test]
    fn names_the_adapter_it_would_capture_on_and_why() {
        let outcome = status(&[], || Pc::with(vec![wi_fi(), hotspot()], Opening::Panics));
        assert_eq!(outcome.code, 0);
        assert_eq!(
            outcome.output,
            "Npcap 1.86, captures as a standard user\n\
             Adapter: Microsoft Wi-Fi Direct Virtual Adapter #2, Mobile Hotspot, 192.168.137.0/24\n\
             Stopped\n0 peers\n"
        );
        assert_eq!(outcome.errors, "");
    }

    #[test]
    fn names_the_adapter_given_by_its_windows_id() {
        let named = format!("\\device\\npf_{}", WI_FI_ID.to_lowercase());
        let outcome = status(&["--adapter", &named], || {
            Pc::with(vec![hotspot(), wi_fi()], Opening::Panics)
        });
        assert_eq!(outcome.code, 0);
        assert_eq!(
            outcome.output,
            "Npcap 1.86, captures as a standard user\n\
             Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, Your choice, 192.168.1.0/24\n\
             Stopped\n0 peers\n"
        );
    }

    #[test]
    fn fails_when_the_named_adapter_is_not_there() {
        let outcome = status(
            &["--adapter", "{00000000-0000-0000-0000-000000000000}"],
            || Pc::with(vec![wi_fi()], Opening::Panics),
        );
        assert_eq!(outcome.code, 1);
        assert_eq!(
            outcome.output,
            "Npcap 1.86, captures as a standard user\n\
             No adapter has the ID {00000000-0000-0000-0000-000000000000}. Run sniffer adapters to see every adapter.\n\
             Stopped\n0 peers\n"
        );
    }

    #[test]
    fn says_when_the_named_adapter_has_no_ipv4_address() {
        let bluetooth = Adapter {
            name: "\\Device\\NPF_{1F2E3D4C-5B6A-4798-8A9B-0C1D2E3F4A5B}".to_owned(),
            description: "Bluetooth Device (Personal Area Network)".to_owned(),
            addresses: Vec::new(),
        };
        let outcome = status(
            &["--adapter", "{1f2e3d4c-5b6a-4798-8a9b-0c1d2e3f4a5b}"],
            move || Pc::with(vec![wi_fi(), bluetooth.clone()], Opening::Panics),
        );
        assert_eq!(outcome.code, 1);
        assert_eq!(
            outcome.output,
            "Npcap 1.86, captures as a standard user\n\
             The adapter {1F2E3D4C-5B6A-4798-8A9B-0C1D2E3F4A5B} has no IPv4 address, so Sniffer can't capture on it.\n\
             Stopped\n0 peers\n"
        );
    }

    #[test]
    fn fails_with_what_to_do_when_npcap_is_broken() {
        let outcome = status(&[], || Pc {
            npcap: Some(Err(NpcapProblem::Broken)),
            ..Pc::with(vec![wi_fi()], Opening::Panics)
        });
        assert_eq!(outcome.code, 1);
        assert_eq!(
            outcome.output,
            "Npcap is installed, but Sniffer can't load it. Repair it with FixInstall.bat in Npcap's folder, or reinstall it from https://npcap.com/#download.\n"
        );
    }

    #[test]
    fn refuses_an_option_status_does_not_take() {
        let never = || Pc::with(Vec::new(), Opening::Panics);
        let outcome = status(&["--for", "10"], never);
        assert_eq!(outcome.code, 2);
        assert_eq!(
            outcome.errors,
            "Unknown option --for.\nUsage: sniffer status [--adapter ID]\n"
        );
    }

    fn watch(arguments: &[&str], pc: impl Fn() -> Pc + Send + 'static) -> Outcome {
        let arguments: Vec<&str> = ["watch"].iter().chain(arguments).copied().collect();
        run_with(&arguments, move || pc().parts())
    }

    fn last_frame(output: &str) -> &str {
        output.rsplit("\n\n").next().expect("a frame")
    }

    const STANDARD_LINE: &str = "Npcap 1.86, captures as a standard user\n";
    const WI_FI_LINE: &str = "Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, This PC, 192.168.1.0/24\n";

    #[test]
    fn watches_this_pcs_own_traffic_when_no_console_adapter_exists() {
        let outcome = watch(&["--for", "1"], || {
            Pc::with(
                vec![wi_fi()],
                Opening::Delivers(vec![
                    datagram(Ipv4Addr::new(74, 125, 250, 129), Direction::Sent, 384),
                    CaptureEvent::Statistics(Statistics {
                        received: 120,
                        dropped: 3,
                    }),
                ]),
            )
        });
        assert_eq!(outcome.code, 0);
        assert_eq!(
            last_frame(&outcome.output),
            format!(
                "{STANDARD_LINE}{WI_FI_LINE}{THIS_PC}Capturing, run 1, kernel drops 3\n1 peer\n\
                 Country  City     Address         Network               Sent             Received        Last packet  Type                   Organization  Label  Session\n\
                 US       Unknown  74.125.250.129  Google LLC (AS15169)  384 B, 1 packet  0 B, 0 packets  120 s ago    Unknown (provisional)  Unknown              Unmeasured\n"
            )
        );
        assert_eq!(outcome.errors, "");
    }

    fn datagram(remote: Ipv4Addr, direction: Direction, bytes: u16) -> CaptureEvent {
        CaptureEvent::Datagram(Datagram {
            remote,
            local: WI_FI_ADDRESS,
            hardware: None,
            ports: Ports {
                local: 6672,
                remote: 6672,
            },
            direction,
            bytes,
            time: now() - Duration::from_secs(120),
        })
    }

    #[test]
    fn lists_each_peer_with_its_country_network_traffic_and_last_packet() {
        let google = Ipv4Addr::new(74, 125, 250, 129);
        let documentation = Ipv4Addr::new(198, 51, 100, 7);
        let outcome = watch(&["--for", "1"], move || {
            Pc::with(
                vec![wi_fi()],
                Opening::Delivers(vec![
                    datagram(Ipv4Addr::new(81, 2, 69, 160), Direction::Received, 64),
                    datagram(Ipv4Addr::new(81, 2, 69, 160), Direction::Received, 64),
                    datagram(Ipv4Addr::new(203, 0, 113, 9), Direction::Received, 64),
                    datagram(google, Direction::Sent, 480),
                    datagram(documentation, Direction::Sent, 100),
                    datagram(google, Direction::Received, 1_200),
                ]),
            )
        });
        assert_eq!(outcome.code, 0);
        assert_eq!(
            last_frame(&outcome.output),
            format!(
                "{STANDARD_LINE}{WI_FI_LINE}{THIS_PC}Capturing, run 1\n2 peers, 3 packets from 2 addresses before your console sent to them\n\
                 Country  City     Address         Network               Sent             Received          Last packet  Type                   Organization  Label  Session\n\
                 US       Unknown  74.125.250.129  Google LLC (AS15169)  480 B, 1 packet  1.2 kB, 1 packet  120 s ago    Unknown (provisional)  Unknown              Unmeasured\n\
                 Unknown  Unknown  198.51.100.7    Unknown               100 B, 1 packet  0 B, 0 packets    120 s ago    Local, IANA            Unknown              Unmeasured\n"
            )
        );
    }

    #[test]
    fn says_how_many_ipv6_and_teredo_packets_it_cannot_read() {
        let outcome = watch(&["--for", "1"], || {
            Pc::with(
                vec![wi_fi()],
                Opening::Delivers(vec![
                    CaptureEvent::Unread(Unread::Ipv6),
                    CaptureEvent::Unread(Unread::Ipv6),
                    CaptureEvent::Unread(Unread::Teredo),
                ]),
            )
        });
        assert_eq!(outcome.code, 0);
        assert!(
            last_frame(&outcome.output).contains(
                "Capturing, run 1\n0 peers, 2 IPv6 packets Sniffer can't read yet, \
                 1 Teredo packet Sniffer can't read yet\n"
            ),
            "{}",
            outcome.output
        );
    }

    const REPORT: &str = "## Session numbers\n\n\
        - Recording: synthetic.recording, 60 s, 900 packets\n\
        - Quiet after: 30 s, from 9 gaps, of a test, chosen to stay active\n\
        - Left after: 50 s, from 3 silences, of a test, longer than quiet\n\
        - Packets to show: 2 packets, from 4 addresses, of a test, both ways\n\
        - Stream gap: 1 s, from 9 gaps, of a test, relay\n\
        - Stream lasts: 5 s, from 9 bursts, of a test, relay\n\
        - Together within: 2 s, from 3 players, of a test, relay\n\
        - Together count: 3 peers, from 1 switch, of a test, relay\n\
        - Voice smallest: not measured, no party chat\n\
        - Voice largest: not measured, no party chat\n\
        - Relaying above: not measured, no peer relay\n";

    fn report(name: &str, text: &str) -> PathBuf {
        let path = env::temp_dir().join(format!("sniffer-{}-{name}", process::id()));
        fs::write(&path, text).expect("the report is written");
        path
    }

    #[test]
    fn shows_each_peers_session_kind_and_state_with_a_report() {
        let path = report("measured.md", REPORT);
        let google = Ipv4Addr::new(74, 125, 250, 129);
        let documentation = Ipv4Addr::new(198, 51, 100, 7);
        let outcome = watch(
            &["--for", "1", "--numbers", &path.to_string_lossy()],
            move || {
                Pc::with(
                    vec![wi_fi()],
                    Opening::Delivers(vec![
                        datagram(google, Direction::Sent, 100),
                        datagram(google, Direction::Received, 100),
                        datagram(google, Direction::Sent, 100),
                        datagram(google, Direction::Received, 100),
                        datagram(documentation, Direction::Sent, 100),
                    ]),
                )
            },
        );
        fs::remove_file(&path).expect("the report is removed");
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert_eq!(
            last_frame(&outcome.output),
            format!(
                "{STANDARD_LINE}{WI_FI_LINE}{THIS_PC}Capturing, run 1\n2 peers\n\
                 Country  City     Address         Network               Sent              Received          Last packet  Type                   Organization  Label  Session\n\
                 US       Unknown  74.125.250.129  Google LLC (AS15169)  200 B, 2 packets  200 B, 2 packets  120 s ago    Unknown (provisional)  Unknown              Player, active\n\
                 Unknown  Unknown  198.51.100.7    Unknown               100 B, 1 packet   0 B, 0 packets    120 s ago    Local, IANA            Unknown              Unconfirmed, active\n"
            )
        );
    }

    #[test]
    fn refuses_a_report_it_cannot_read_or_trust() {
        let missing = env::temp_dir().join("sniffer-no-such-report.md");
        let given = missing.to_string_lossy();
        let outcome = watch(&["--numbers", &given], || unreachable!());
        assert_eq!(outcome.code, 1);
        assert!(
            outcome
                .errors
                .starts_with("Sniffer couldn't read the report "),
            "{}",
            outcome.errors
        );
        let path = report(
            "unmeasured.md",
            &REPORT.replace(
                "- Quiet after: 30 s, from 9 gaps, of a test, chosen to stay active",
                "- Quiet after: not measured, no players",
            ),
        );
        let outcome = watch(&["--numbers", &path.to_string_lossy()], || unreachable!());
        fs::remove_file(&path).expect("the report is removed");
        assert_eq!(outcome.code, 1);
        assert!(
            outcome
                .errors
                .ends_with(": Quiet after was not measured: no players.\n"),
            "{}",
            outcome.errors
        );
    }

    #[test]
    fn reads_back_the_numbers_analyse_writes_for_a_recording_with_no_time() {
        let recording = env::temp_dir().join(format!("sniffer-{}-zero.recording", process::id()));
        let numbers = env::temp_dir().join(format!("sniffer-{}-zero.numbers", process::id()));
        fs::write(
            &recording,
            "sniffer-recording 1\n\
             1793999000.000000 started 1 mobile-hotspot 192.168.137.0/24 {3C5D6B5A}\n\
             1793999000.000000 closed 1\n\
             1793999000.000000 ended\n",
        )
        .expect("the recording is written");
        let analysed = run_without_engine(&[
            "analyse",
            &recording.to_string_lossy(),
            "--numbers",
            &numbers.to_string_lossy(),
        ]);
        assert_eq!(analysed.code, 0, "{}", analysed.errors);
        let given = numbers.to_string_lossy();
        let outcome = watch(&["--numbers", &given], || unreachable!());
        let _ = fs::remove_file(&recording);
        let _ = fs::remove_file(&numbers);
        assert_eq!(outcome.code, 1);
        assert!(
            outcome.errors.ends_with(
                ": Quiet after was not measured: the recording has no gaps to measure.\n"
            ),
            "{}",
            outcome.errors
        );
    }

    #[test]
    fn prints_a_frame_only_when_it_changes() {
        let outcome = watch(&["--for", "2"], || {
            Pc::with(vec![wi_fi()], Opening::Delivers(Vec::new()))
        });
        assert_eq!(outcome.code, 0);
        assert_eq!(
            outcome.output,
            format!("{STANDARD_LINE}{WI_FI_LINE}{THIS_PC}Capturing, run 1\n0 peers\n")
        );
    }

    fn moving_clock() -> std::time::SystemTime {
        static TICKS: AtomicU64 = AtomicU64::new(0);
        let tick = TICKS.fetch_add(1, Ordering::Relaxed);
        now() + Duration::from_secs(tick)
    }

    struct Releasing {
        written: Vec<u8>,
        release: Option<Sender<()>>,
    }

    impl Write for Releasing {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(bytes);
            if let Some(release) = self.release.take() {
                let _ = release.send(());
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.written.flush()
        }
    }

    #[test]
    fn prints_a_peer_frame_again_only_when_a_packet_arrives() {
        let (release, released) = std::sync::mpsc::channel();
        let sniffer = Sniffer::assemble(
            Pc::with(
                vec![wi_fi()],
                Opening::DeliversWhen(
                    std::sync::Arc::new(Mutex::new(released)),
                    vec![datagram(
                        Ipv4Addr::new(74, 125, 250, 129),
                        Direction::Sent,
                        384,
                    )],
                ),
            )
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        let parts = || -> Parts { unreachable!("the Sniffer is already assembled") };
        let host = Host {
            parts: &parts,
            clock: &moving_clock,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            is_interrupted: &is_never_interrupted,
        };
        let mut output = Releasing {
            written: Vec::new(),
            release: Some(release),
        };
        let followed = follow(
            &sniffer,
            Some(&Choice::Automatic),
            Some(Duration::from_secs(2)),
            &mut output,
            &host,
            &mut || Ok(String::new()),
        );
        assert!(followed.is_ok(), "{followed:?}");
        assert!(sniffer.stop().is_ok());
        assert!(output.flush().is_ok());
        let text = String::from_utf8(output.written).expect("the output is text");
        let frames: Vec<&str> = text.split("\n\n").collect();
        assert_eq!(frames.len(), 2, "{text}");
        assert!(frames[0].ends_with("0 peers"), "{text}");
        assert!(frames[1].contains("\n1 peer\n"), "{text}");
    }

    #[test]
    fn follows_the_choice_the_engine_already_has() {
        let sniffer = Sniffer::assemble(
            Pc::with(vec![hotspot(), wi_fi()], Opening::Delivers(Vec::new())).parts(),
            None,
        )
        .expect("the Sniffer starts");
        assert!(
            sniffer
                .capture
                .send(CaptureCommand::Choose(Choice::Named(AdapterId::of(
                    WI_FI_ID
                ))))
        );
        let parts = || -> Parts { unreachable!("the engine is already assembled") };
        let host = Host {
            parts: &parts,
            clock: &now,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            is_interrupted: &is_never_interrupted,
        };
        let mut output = Vec::new();
        let outcome = follow(
            &sniffer,
            None,
            Some(Duration::ZERO),
            &mut output,
            &host,
            &mut || Ok(String::new()),
        );
        assert_eq!(outcome, Ok(()));
        let output = String::from_utf8(output).expect("the output is text");
        assert!(
            output.contains("Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, Your choice"),
            "{output}"
        );
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn captures_on_the_adapter_named_by_its_windows_id_in_any_case() {
        let outcome = watch(
            &["--adapter", &WI_FI_ID.to_lowercase(), "--for", "0"],
            || Pc::with(vec![hotspot(), wi_fi()], Opening::Delivers(Vec::new())),
        );
        assert_eq!(outcome.code, 0);
        assert_eq!(
            outcome.output,
            format!(
                "{STANDARD_LINE}Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, Your choice, 192.168.1.0/24\nCapturing, run 1\n0 peers\n"
            )
        );
    }

    #[test]
    fn refuses_a_named_adapter_that_is_not_there_without_falling_back() {
        let outcome = watch(
            &[
                "--adapter",
                "\\Device\\NPF_{00000000-0000-0000-0000-000000000000}",
            ],
            || Pc::with(vec![wi_fi()], Opening::Panics),
        );
        assert_eq!(outcome.code, 1);
        assert_eq!(
            outcome.output,
            format!(
                "{STANDARD_LINE}No adapter has the ID {{00000000-0000-0000-0000-000000000000}}. Run sniffer adapters to see every adapter.\nStopped\n0 peers\n"
            )
        );
        assert_eq!(outcome.errors, "");
    }

    #[test]
    fn says_how_to_get_npcap_when_it_is_missing() {
        let outcome = watch(&[], || Pc {
            npcap: Some(Err(NpcapProblem::Missing)),
            ..Pc::with(vec![wi_fi()], Opening::Panics)
        });
        assert_eq!(outcome.code, 1);
        assert_eq!(
            outcome.output,
            "Npcap is missing. Its license doesn't let Sniffer install it for you, so install it from https://npcap.com/#download, then run Sniffer again.\n"
        );
    }

    #[test]
    fn says_why_it_cannot_capture_without_a_console_or_internet() {
        let outcome = watch(&[], || Pc {
            internet_address: None,
            ..Pc::with(vec![wi_fi()], Opening::Panics)
        });
        assert_eq!(outcome.code, 1);
        assert_eq!(
            outcome.output,
            format!(
                "{STANDARD_LINE}No console adapter and no internet connection. Turn on Mobile Hotspot or Internet Connection Sharing in Windows.\nStopped\n0 peers\n"
            )
        );
    }

    #[test]
    fn says_why_it_cannot_list_the_adapters() {
        let outcome = watch(&[], || Pc {
            adapters: Mutex::new(Err("PacketGetAdapterNames failed".to_owned())),
            ..Pc::with(Vec::new(), Opening::Panics)
        });
        assert_eq!(outcome.code, 1);
        assert_eq!(
            outcome.output,
            format!(
                "{STANDARD_LINE}Sniffer couldn't list the network adapters: PacketGetAdapterNames failed\nStopped\n0 peers\n"
            )
        );
    }

    #[test]
    fn pauses_when_the_adapter_goes_away() {
        let outcome = watch(&["--for", "1"], || {
            Pc::with(vec![wi_fi()], Opening::Lists(Vec::new()))
        });
        assert_eq!(outcome.code, 0);
        assert_eq!(
            last_frame(&outcome.output),
            format!(
                "{STANDARD_LINE}{WI_FI_LINE}{THIS_PC}Paused, run 1: the adapter went away, and Sniffer goes on when it comes back\n0 peers\n"
            )
        );
    }

    #[test]
    fn pauses_without_falling_back_when_the_named_adapter_goes_away() {
        let outcome = watch(&["--adapter", WI_FI_ID, "--for", "1"], || {
            Pc::with(vec![wi_fi(), hotspot()], Opening::Lists(vec![hotspot()]))
        });
        assert_eq!(outcome.code, 0);
        assert_eq!(
            last_frame(&outcome.output),
            format!(
                "{STANDARD_LINE}Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, Your choice, 192.168.1.0/24\n\
                 Paused, run 1: the adapter went away, and Sniffer goes on when it comes back\n0 peers\n"
            )
        );
    }

    #[test]
    fn offers_a_console_adapter_that_appears_while_capturing_this_pc() {
        let outcome = watch(&["--for", "1"], || {
            Pc::with(vec![wi_fi()], Opening::Lists(vec![wi_fi(), hotspot()]))
        });
        assert_eq!(outcome.code, 0);
        assert_eq!(
            last_frame(&outcome.output),
            format!(
                "{STANDARD_LINE}{WI_FI_LINE}Microsoft Wi-Fi Direct Virtual Adapter #2 appeared for a console, with Mobile Hotspot. Run sniffer watch again to capture it.\nCapturing, run 1\n0 peers\n"
            )
        );
    }

    #[test]
    fn ends_saying_why_when_the_capture_fails() {
        let outcome = watch(&[], || {
            Pc::with(
                vec![wi_fi()],
                Opening::Fails("The adapter refused Npcap".to_owned()),
            )
        });
        assert_eq!(outcome.code, 1);
        assert_eq!(
            last_frame(&outcome.output),
            format!(
                "{STANDARD_LINE}{WI_FI_LINE}{THIS_PC}Stopped, run 1: The adapter refused Npcap\n0 peers\n"
            )
        );
    }

    #[test]
    fn says_when_windows_does_not_report_address_changes() {
        let outcome = watch(&["--for", "0"], || Pc {
            is_watching: false,
            ..Pc::with(vec![wi_fi()], Opening::Delivers(Vec::new()))
        });
        assert_eq!(
            outcome.output,
            format!(
                "{STANDARD_LINE}{WI_FI_LINE}{THIS_PC}Windows doesn't report address changes, so Sniffer won't see the adapter go away or come back.\nCapturing, run 1\n0 peers\n"
            )
        );
    }

    #[test]
    fn stops_when_the_capture_service_dies_while_capturing() {
        let outcome = watch(&[], || Pc::with(vec![wi_fi()], Opening::Panics));
        assert_eq!(outcome.code, 1);
        assert_eq!(
            outcome.errors,
            "Sniffer's capturing service stopped: the capture can't open\n"
        );
    }

    #[test]
    fn stops_when_the_capture_service_dies_while_checking_npcap() {
        let (release, gate) = std::sync::mpsc::channel();
        let sniffer = Sniffer::assemble(
            Pc {
                npcap: None,
                gate: Some(Mutex::new(gate)),
                ..Pc::with(vec![wi_fi()], Opening::Panics)
            }
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        drop(release);
        assert_eq!(
            settle_within(&sniffer, &is_never_interrupted, STARTUP_PATIENCE, |_| true).err(),
            Some(Failure::Unable(
                "Sniffer's capturing service stopped: this PC's Npcap check fails".to_owned()
            ))
        );
    }

    #[test]
    fn reports_the_service_that_died_with_its_cause() {
        let (release, gate) = std::sync::mpsc::channel();
        let sniffer = Sniffer::assemble(
            Pc {
                npcap: None,
                gate: Some(Mutex::new(gate)),
                ..Pc::with(vec![wi_fi()], Opening::Panics)
            }
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        drop(release);
        let waited = crate::waiting::until(
            &sniffer.changes,
            &sniffer.capture,
            Some(Instant::now() + STARTUP_PATIENCE),
            &is_never_interrupted,
            |_| None::<()>,
        );
        assert!(
            matches!(waited, crate::waiting::Waited::Stopped(Some(_))),
            "{waited:?}"
        );
        assert_eq!(
            stopped(&sniffer).err(),
            Some(Failure::Unable(
                "Sniffer's capturing service stopped: this PC's Npcap check fails".to_owned()
            ))
        );
    }

    #[test]
    fn stops_waiting_when_the_capture_service_never_settles() {
        let (release, gate) = std::sync::mpsc::channel();
        let sniffer = Sniffer::assemble(
            Pc {
                gate: Some(Mutex::new(gate)),
                ..Pc::with(vec![wi_fi()], Opening::Panics)
            }
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        assert_eq!(
            settle_within(&sniffer, &is_never_interrupted, Duration::ZERO, |_| true).err(),
            Some(Failure::Unable(
                "Sniffer's capture service didn't finish starting within 0 seconds.".to_owned()
            ))
        );
        let _ = release.send(());
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn waits_for_the_capture_it_asked_for_before_it_answers() {
        let (release, gate) = std::sync::mpsc::channel();
        let sniffer = Sniffer::assemble(
            Pc {
                gate: Some(Mutex::new(gate)),
                ..Pc::with(vec![wi_fi()], Opening::Delivers(Vec::new()))
            }
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        let missing = Choice::Named(AdapterId::of("{00000000-0000-0000-0000-000000000000}"));
        assert!(
            sniffer
                .capture
                .send(CaptureCommand::Choose(missing.clone()))
        );
        assert!(sniffer.capture.send(CaptureCommand::CheckNpcap));
        release.send(()).expect("the first Npcap check continues");
        assert_eq!(
            crate::waiting::until(
                &sniffer.changes,
                &sniffer.capture,
                Some(Instant::now() + Duration::from_secs(5)),
                &is_never_interrupted,
                |capturing| {
                    (capturing.choice() == &missing
                        && !matches!(capturing.source(), Source::Unchecked))
                    .then_some(())
                },
            ),
            crate::waiting::Waited::Ready(())
        );
        sniffer.changes.doorbell().ring();
        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            release.send(()).expect("the second Npcap check continues");
        });
        let frame = await_started(&sniffer, &is_never_interrupted, Some(&Choice::Automatic))
            .expect("the capture starts");
        assert!(releaser.join().is_ok());
        assert!(matches!(frame.state, CaptureState::Capturing { .. }));
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn stops_waiting_when_it_cannot_count_the_startup_patience() {
        let sniffer = Sniffer::assemble(Pc::with(vec![wi_fi()], Opening::Panics).parts(), None)
            .expect("the Sniffer starts");
        assert_eq!(
            settle_within(&sniffer, &is_never_interrupted, Duration::MAX, |_| true).err(),
            Some(Failure::Unable(format!(
                "Sniffer's capture service didn't finish starting within {} seconds.",
                Duration::MAX.as_secs()
            )))
        );
        assert!(sniffer.stop().is_ok());
    }

    fn is_always_interrupted() -> bool {
        true
    }

    #[test]
    fn stops_waiting_for_a_start_answer_at_its_patience() {
        let (release, gate) = std::sync::mpsc::channel();
        let sniffer = Sniffer::assemble(
            Pc {
                gate: Some(Mutex::new(gate)),
                ..Pc::with(vec![wi_fi()], Opening::Panics)
            }
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        assert_eq!(
            await_started_within(
                &sniffer,
                &is_never_interrupted,
                Some(&Choice::Automatic),
                Duration::ZERO
            )
            .err(),
            Some(Failure::Unable(
                "Sniffer's capture service didn't finish starting within 0 seconds.".to_owned()
            ))
        );
        let _ = release.send(());
        let _ = sniffer.stop();
    }

    #[test]
    fn stops_when_it_cannot_count_the_start_answer_patience() {
        let sniffer = Sniffer::assemble(Pc::with(vec![wi_fi()], Opening::Panics).parts(), None)
            .expect("the Sniffer starts");
        assert_eq!(
            await_started_within(
                &sniffer,
                &is_never_interrupted,
                Some(&Choice::Automatic),
                Duration::MAX
            )
            .err(),
            Some(Failure::Unable(format!(
                "Sniffer's capture service didn't finish starting within {} seconds.",
                Duration::MAX.as_secs()
            )))
        );
        let _ = sniffer.stop();
    }

    #[test]
    fn an_interrupt_ends_the_wait_for_a_start_answer() {
        let sniffer = Sniffer::assemble(Pc::with(vec![wi_fi()], Opening::Panics).parts(), None)
            .expect("the Sniffer starts");
        assert_eq!(
            await_started_within(
                &sniffer,
                &is_always_interrupted,
                Some(&Choice::Automatic),
                STARTUP_PATIENCE
            )
            .err(),
            Some(Failure::Reported)
        );
        let _ = sniffer.stop();
    }

    #[test]
    fn refuses_a_duration_that_is_not_whole_seconds() {
        let never = || Pc::with(Vec::new(), Opening::Panics);
        let outcome = watch(&["--for", "1.5"], never);
        assert_eq!(outcome.code, 2);
        assert_eq!(
            outcome.errors,
            "--for takes a whole number of seconds, not 1.5.\nUsage: sniffer watch [--adapter ID] [--for N] [--numbers REPORT]\n"
        );
    }

    #[test]
    fn refuses_a_duration_no_deadline_can_hold() {
        let never = || -> Pc { unreachable!("no engine") };
        let outcome = watch(&["--for", "18446744073709551615"], never);
        assert_eq!(outcome.code, 2);
        assert_eq!(outcome.output, "");
        assert_eq!(
            outcome.errors,
            "--for takes a number of seconds Sniffer can wait, not 18446744073709551615.\nUsage: sniffer watch [--adapter ID] [--for N] [--numbers REPORT]\n"
        );
    }

    #[test]
    fn watch_ends_normally_when_the_console_asks_it_to_stop() {
        IS_INTERRUPTED.store(false, Ordering::Release);
        let deadline = Instant::now() + Duration::from_millis(500);
        let waiter = thread::spawn(move || {
            while Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            IS_INTERRUPTED.store(true, Ordering::Release);
        });
        let outcome = crate::command::tests::run_creating_with(
            &["watch", "--for", "10"],
            || Pc::with(vec![wi_fi()], Opening::Delivers(Vec::new())).parts(),
            "",
            crate::recording::create,
            &is_interrupted,
        );
        assert!(waiter.join().is_ok());
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert_eq!(outcome.errors, "");
    }
}
