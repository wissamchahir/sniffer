use std::io::{BufRead, Write};
use std::sync::PoisonError;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant, SystemTime};

use sniffer_engine::adapter::Choice;
use sniffer_engine::capture::STATISTICS_INTERVAL;
use sniffer_engine::capturing::{Capturing, StartAnswer, StartRefusal};
use sniffer_engine::line::ECHO_TIMEOUT;
use sniffer_engine::lists::Lists;
use sniffer_engine::recorder::{self, Recorder};
use sniffer_engine::recording::Note;
use sniffer_engine::service::{Commands, Waited};
use sniffer_engine::sniffer::Sniffer;
use sniffer_engine::watching::DeviceChoice;

use crate::command::{
    ADAPTER_FLAG, CommandFailure, FOR_FLAG, Host, NUMBERS_FLAG, SAVE_FLAG, Subcommand,
    adapter_choice, deadline_at, options, seconds, unwritable, with_engine, with_session,
};
use crate::display;
use crate::export::Save;
use crate::frame::Frame;
use crate::lists;
use crate::session;
use crate::sightings::{self, SightingsLayout};
use crate::waiting;
use crate::wording;

pub(crate) const STOPPED: &str = "Sniffer's capture service stopped.";

const STARTUP_PATIENCE: Duration = Duration::from_secs(30);

pub(crate) enum Typed {
    Pause,
    Resume,
    Note(String),
}

fn typed_lines(typed: Box<dyn BufRead + Send>) -> Receiver<Typed> {
    let (sender, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in typed.lines().map_while(Result::ok) {
            let command = match line.trim() {
                "pause" => Typed::Pause,
                "resume" => Typed::Resume,
                _ => Typed::Note(line),
            };
            let _ = sender.send(command);
        }
    });
    lines
}

pub(crate) const COMMANDS: &[Subcommand] = &[
    Subcommand {
        name: "adapters",
        usage: "sniffer adapters",
        summary: "Lists every adapter Npcap can capture on, and the one Automatic picks",
        run: adapters,
    },
    Subcommand {
        name: "status",
        usage: "sniffer status [--adapter ID]",
        summary: "Prints Npcap's state, the adapter Sniffer would capture on and why, and exits",
        run: status,
    },
    Subcommand {
        name: "watch",
        usage: "sniffer watch [--adapter ID] [--for N] [--numbers REPORT] [--save FILE]",
        summary: "Captures on Automatic's adapter or the one you name, and prints what changes, for N seconds or until you stop it; with an analyser's REPORT, each peer's session kind and state",
        run: watch,
    },
];

pub(crate) fn settle(
    sniffer: &Sniffer,
    host: &Host<'_>,
    is_done: impl Fn(&Capturing) -> bool,
) -> Result<Frame, CommandFailure> {
    settle_within(sniffer, host.is_interrupted, STARTUP_PATIENCE, is_done)
}

fn settle_within(
    sniffer: &Sniffer,
    is_interrupted: &dyn Fn() -> bool,
    patience: Duration,
    is_done: impl Fn(&Capturing) -> bool,
) -> Result<Frame, CommandFailure> {
    let Some(deadline) = Instant::now().checked_add(patience) else {
        return Err(CommandFailure::Unable(unsettled(patience)));
    };
    let is_done = &is_done;
    let look = |capturing: &Capturing| {
        if !capturing.is_settled() || !is_done(capturing) {
            return None;
        }
        if !sniffer.has_seen_feeds(capturing.feeds_sent()) && sniffer.died().is_none() {
            return None;
        }
        Some(Frame::of(capturing))
    };
    if let Some(frame) = sniffer.capture(look) {
        return Ok(frame);
    }
    match sniffer.wait_capture(Some(deadline), is_interrupted, look) {
        Waited::Late => Err(CommandFailure::Unable(unsettled(patience))),
        other => waiting::ready(other, STOPPED),
    }
}

pub(crate) fn await_started(
    sniffer: &Sniffer,
    is_interrupted: &dyn Fn() -> bool,
    choice: Option<&Choice>,
) -> Result<Frame, CommandFailure> {
    await_started_within(sniffer, is_interrupted, choice, STARTUP_PATIENCE)
}

fn await_started_within(
    sniffer: &Sniffer,
    is_interrupted: &dyn Fn() -> bool,
    choice: Option<&Choice>,
    patience: Duration,
) -> Result<Frame, CommandFailure> {
    let Some(deadline) = Instant::now().checked_add(patience) else {
        return Err(CommandFailure::Unable(unsettled(patience)));
    };
    match sniffer.start_capture(choice, Some(deadline), is_interrupted) {
        Waited::Ready(StartAnswer::Refused(StartRefusal::Stopped)) | Waited::Stopped(_) => {
            waiting::ready(
                sniffer.wait_capture(Some(deadline), is_interrupted, |_| None::<Frame>),
                STOPPED,
            )
        }
        Waited::Ready(StartAnswer::Started(_) | StartAnswer::Refused(_)) => {
            Ok(sniffer.capture(Frame::of))
        }
        Waited::Late => Err(CommandFailure::Unable(unsettled(patience))),
        Waited::Interrupted => Err(CommandFailure::Reported),
    }
}

pub(crate) fn stopped(sniffer: &Sniffer) -> Result<(), CommandFailure> {
    match sniffer.died() {
        Some(stopped) => Err(CommandFailure::Unable(crate::wording::stopped_text(
            &stopped,
        ))),
        None => Ok(()),
    }
}

fn unsettled(patience: Duration) -> String {
    format!(
        "Sniffer's capture service didn't finish starting within {} seconds.",
        patience.as_secs()
    )
}

fn adapters(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    options(arguments, &[])?;
    with_engine(host, |sniffer| {
        settle(sniffer, host, |_| true)?;
        let (frame, listing) = sniffer.capture(|capturing| {
            (
                Frame::of(capturing),
                display::adapters(capturing.adapters(), capturing.automatic().as_ref()),
            )
        });
        let is_listed = frame.snapshot.source.is_listed();
        let text = if is_listed {
            listing
        } else {
            frame.render(frame.peer_count())
        };
        write!(output, "{text}").map_err(|error| unwritable(&error))?;
        if is_listed {
            Ok(())
        } else {
            Err(CommandFailure::Reported)
        }
    })
}

fn status(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &[ADAPTER_FLAG])?;
    with_engine(host, |sniffer| {
        let asked = adapter_choice(&options);
        if let Some(choice) = &asked {
            let _ = sniffer.choose(choice.clone());
        }
        let choice = asked.unwrap_or_else(|| sniffer.choice());
        let frame = settle(sniffer, host, |capturing| capturing.choice() == &choice)?;
        write!(output, "{}", frame.render(frame.peer_count()))
            .map_err(|error| unwritable(&error))?;
        if sniffer.capture(Capturing::can_start) {
            Ok(())
        } else {
            Err(CommandFailure::Reported)
        }
    })
}

fn watch(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(
        arguments,
        &[ADAPTER_FLAG, FOR_FLAG, NUMBERS_FLAG, SAVE_FLAG],
    )?;
    let duration = seconds(&options)?;
    let choice = adapter_choice(&options);
    let session = options
        .get(NUMBERS_FLAG)
        .map(session::measured)
        .transpose()?;
    let mut save = options.get(SAVE_FLAG).map(Save::new).transpose()?;
    with_session(host, session, |sniffer| {
        follow(
            sniffer,
            choice.as_ref(),
            duration,
            output,
            host,
            &mut || Ok(String::new()),
            save.as_mut(),
            None,
        )
    })
}

fn start(
    sniffer: &Sniffer,
    choice: Option<&Choice>,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    await_started(sniffer, host.is_interrupted, choice)?;
    crate::storage::rules(sniffer)?;
    lists::wait_loaded(sniffer, host)?;
    Ok(())
}

fn show(
    sniffer: &Sniffer,
    frame: &Frame,
    output: &mut dyn Write,
    host: &Host<'_>,
    extra: &mut dyn FnMut() -> Result<String, CommandFailure>,
    shown: &mut Option<String>,
    save: Option<&mut Save>,
) -> Result<(), CommandFailure> {
    settle_within(sniffer, host.is_interrupted, STARTUP_PATIENCE, |_| true)?;
    if frame.snapshot.state.run().is_some() && sniffer.line(|line| line.sent == 0) {
        let deadline = Instant::now().checked_add(ECHO_TIMEOUT);
        let _ = sniffer.wait_line(deadline, host.is_interrupted, |line| {
            (line.sent > 0).then_some(())
        });
        stopped(sniffer)?;
    }
    let sightings = sniffer.sightings();
    let locations = sniffer.lists(Lists::locations);
    let rest = extra()?;
    let state = sniffer.line(Clone::clone);
    let line = (state.sent > 0).then_some(&state);
    let watching = watching(sniffer, frame);
    let now = (host.clock)();
    let key = sightings::render(
        frame,
        &sightings,
        SystemTime::UNIX_EPOCH,
        &locations,
        SightingsLayout::Watch,
        line,
        watching.as_deref(),
    ) + &rest
        + &sightings::rates_at(&sightings, now);
    if shown.as_ref() != Some(&key) {
        let text = sightings::render(
            frame,
            &sightings,
            now,
            &locations,
            SightingsLayout::Watch,
            line,
            watching.as_deref(),
        ) + &rest;
        if let Some(save) = save {
            save.save(&sightings, now)?;
        }
        let separator = if shown.is_some() { "\n" } else { "" };
        if let Some(error) = write!(output, "{separator}{text}").err() {
            return Err(unwritable(&error));
        }
        *shown = Some(key);
    }
    Ok(())
}

fn watching(sniffer: &Sniffer, frame: &Frame) -> Option<String> {
    let chosen = frame.snapshot.device_choice;
    let DeviceChoice::Device(hardware) = chosen else {
        return None;
    };
    let mut text = format!("Watching {chosen}");
    if let Some(maker) = sniffer.lists(|lists| lists.maker(hardware)) {
        text.push_str(", ");
        text.push_str(&wording::shown(&maker));
    }
    if !frame.snapshot.can_tell_devices_apart {
        text.push('\n');
        text.push_str(
            "This adapter's packets carry no hardware address, so Sniffer can't tell the devices apart.",
        );
    }
    Some(text)
}

#[expect(
    clippy::too_many_arguments,
    reason = "the console follow carries its frame's output, host, extra text, save and notes"
)]
pub(crate) fn follow(
    sniffer: &Sniffer,
    choice: Option<&Choice>,
    duration: Option<Duration>,
    output: &mut dyn Write,
    host: &Host<'_>,
    extra: &mut dyn FnMut() -> Result<String, CommandFailure>,
    mut save: Option<&mut Save>,
    notes: Option<&Commands<Recorder>>,
) -> Result<(), CommandFailure> {
    start(sniffer, choice, host)?;
    let mut frame = sniffer.capture(Frame::of);
    let typed = host
        .typed
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .map(typed_lines);
    let deadline = duration
        .map(|duration| deadline_at(host.pacer.now(), duration))
        .transpose()?;
    let mut shown: Option<String> = None;
    let mut shown_at: Option<Instant> = None;
    loop {
        let is_due = until_frame(shown_at, host.pacer.now()).is_zero();
        if is_due || frame.is_over() || sniffer.died().is_some() {
            show(
                sniffer,
                &frame,
                output,
                host,
                extra,
                &mut shown,
                save.as_deref_mut(),
            )?;
            shown_at = Some(host.pacer.now());
        }
        stopped(sniffer)?;
        if frame.is_over() {
            break Err(CommandFailure::Reported);
        }
        if let Some(typed) = &typed {
            for command in typed.try_iter() {
                match command {
                    Typed::Pause => {
                        let _ = sniffer.pause();
                    }
                    Typed::Resume => {
                        let _ = sniffer.resume();
                    }
                    Typed::Note(text) => {
                        if let Some(notes) = notes
                            && let Some(note) = Note::new(&text)
                        {
                            notes.has_sent(recorder::Command::Note(note));
                        }
                    }
                }
            }
        }
        let until_deadline = deadline.map_or(Duration::MAX, |deadline| {
            deadline.saturating_duration_since(host.pacer.now())
        });
        if until_deadline.is_zero() {
            frame = sniffer.capture(Frame::of);
            if duration == Some(Duration::ZERO) && !frame.is_over() {
                break Ok(());
            }
            show(
                sniffer,
                &frame,
                output,
                host,
                extra,
                &mut shown,
                save.as_deref_mut(),
            )?;
            if frame.is_over() {
                break Err(CommandFailure::Reported);
            }
            break Ok(());
        }
        let wait = until_frame(shown_at, host.pacer.now()).min(until_deadline);
        host.pacer.wait(sniffer, wait);
        if (host.is_interrupted)() {
            break Ok(());
        }
        frame = sniffer.capture(Frame::of);
    }
}

fn until_frame(shown_at: Option<Instant>, now: Instant) -> Duration {
    shown_at.map_or(Duration::ZERO, |shown_at| {
        STATISTICS_INTERVAL.saturating_sub(now.saturating_duration_since(shown_at))
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::Write;
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::mpsc::{Receiver, Sender};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime};
    use std::{env, fs, process};

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::unsettled;
    use crate::test_support::UnpluggedLookups;
    use sniffer_engine::adapter::{Adapter, AdapterId, Choice, ListFailure};
    use sniffer_engine::capture::{CaptureEnd, CaptureEvent, CaptureFailure, Statistics, Unopened};
    use sniffer_engine::capturing::{CaptureState, Capturing, Command as CaptureCommand, Source};
    use sniffer_engine::datagram::{Datagram, Direction, Ports, Unread};
    use sniffer_engine::message::Message;
    use sniffer_engine::npcap::NpcapProblem;
    use sniffer_engine::session::{EveryAddressUnlisted, Numbers, Owner, Owners};
    use sniffer_engine::sniffer::{Parts, SessionParts, Sniffer};

    use super::{
        Frame, STARTUP_PATIENCE, STATISTICS_INTERVAL, await_started, await_started_within, follow,
        settle_within, show, stopped,
    };
    use crate::command::tests::{Outcome, now, run_creating, run_without_engine};
    use crate::command::{CommandFailure, Host, Pacer};

    use sniffer_engine::test_support::{INTERNET_PEER, PATIENCE};
    pub(crate) use sniffer_engine::test_support::{WI_FI_ID, hotspot, wi_fi};

    pub(crate) const THIS_COMPUTER: &str = "No console adapter, so Sniffer captures this PC's own traffic. Turn on Mobile Hotspot or Internet Connection Sharing in Windows for a console.\n";

    static IS_INTERRUPTED: AtomicBool = AtomicBool::new(false);

    fn is_interrupted() -> bool {
        IS_INTERRUPTED.load(Ordering::Acquire)
    }

    fn is_never_interrupted() -> bool {
        false
    }

    pub(crate) use sniffer_engine::test_support::{Opening, Scratch, TestCapture};

    pub(crate) trait IntoParts {
        fn parts(self) -> Parts;
    }

    impl IntoParts for TestCapture {
        fn parts(self) -> Parts {
            Parts {
                capture: Box::new(self),
                folders: Ok(Scratch::new().folders()),
                network: Arc::new(sniffer_engine::network::UnpluggedNetwork),
                lookups: Box::new(UnpluggedLookups),
                neighbours: Box::new(sniffer_engine::devices::NoNeighbours),
                lists: Arc::new(crate::lists::tests::Served),
                line: Box::new(crate::test_support::SteadyPinger),
            }
        }
    }

    fn adapters(computer: impl Fn() -> TestCapture + Send + 'static) -> Outcome {
        run_creating(
            &["adapters"],
            move || computer().parts(),
            "",
            crate::recording::create,
        )
    }

    const NO_PICK: &str =
        "Automatic picks no adapter. No console adapter and no internet connection.\n";

    #[test]
    fn lists_every_adapter_with_the_one_automatic_picks() {
        let loopback = Adapter {
            name: "\\Device\\NPF_Loopback".to_owned(),
            description: "Adapter for loopback traffic capture".to_owned(),
            addresses: Vec::new(),
        };
        let outcome = adapters(move || {
            TestCapture::with(vec![wi_fi(), hotspot(), loopback.clone()], Opening::Panics)
        });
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
        let outcome = adapters(|| TestCapture {
            internet_address: None,
            ..TestCapture::with(vec![wi_fi()], Opening::Panics)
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
        let outcome = adapters(|| TestCapture::with(Vec::new(), Opening::Panics));
        assert_eq!(outcome.code, 0);
        assert_eq!(
            outcome.output,
            format!("Npcap lists no adapter.\n{NO_PICK}")
        );
    }

    #[test]
    fn fails_to_list_adapters_without_npcap() {
        let outcome = adapters(|| {
            TestCapture::with(vec![wi_fi()], Opening::Panics).refusing(NpcapProblem::Missing)
        });
        assert_eq!(outcome.code, 1);
        assert!(outcome.output.starts_with("Npcap is missing."));
    }

    fn with_adapter_problem(problem: &str) -> TestCapture {
        let computer = TestCapture::with(Vec::new(), Opening::Panics);
        *computer.shared.adapters.lock().expect("the adapters") =
            Err(ListFailure::Npcap(Message::new(problem)));
        computer
    }

    #[test]
    fn fails_when_windows_cannot_list_the_adapters() {
        let outcome = adapters(|| with_adapter_problem("PacketGetAdapterNames failed"));
        assert_eq!(outcome.code, 1);
        assert_eq!(
            outcome.output,
            "Npcap 1.86, captures as a standard user\n\
             Sniffer couldn't list the network adapters: PacketGetAdapterNames failed\n\
             Stopped\n0 peers\n"
        );
    }

    fn status(arguments: &[&str], computer: impl Fn() -> TestCapture + Send + 'static) -> Outcome {
        let arguments: Vec<&str> = ["status"].iter().chain(arguments).copied().collect();
        run_creating(
            &arguments,
            move || computer().parts(),
            "",
            crate::recording::create,
        )
    }

    #[test]
    fn names_the_adapter_it_would_capture_on_and_why() {
        let outcome = status(&[], || {
            TestCapture::with(vec![wi_fi(), hotspot()], Opening::Panics)
        });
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
            TestCapture::with(vec![hotspot(), wi_fi()], Opening::Panics)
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
            || TestCapture::with(vec![wi_fi()], Opening::Panics),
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
            move || TestCapture::with(vec![wi_fi(), bluetooth.clone()], Opening::Panics),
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
        let outcome = status(&[], || {
            TestCapture::with(vec![wi_fi()], Opening::Panics).refusing(NpcapProblem::Broken)
        });
        assert_eq!(outcome.code, 1);
        assert_eq!(
            outcome.output,
            "Npcap is installed, but Sniffer can't load it. Repair it with FixInstall.bat in Npcap's folder, or reinstall it from https://npcap.com/#download.\n"
        );
    }

    #[test]
    fn refuses_an_option_status_does_not_take() {
        let never = || TestCapture::with(Vec::new(), Opening::Panics);
        let outcome = status(&["--for", "10"], never);
        assert_eq!(outcome.code, 2);
        assert_eq!(
            outcome.errors,
            "Unknown option --for.\nUsage: sniffer status [--adapter ID]\n"
        );
    }

    fn watch(arguments: &[&str], computer: impl Fn() -> TestCapture + Send + 'static) -> Outcome {
        watch_typed(arguments, computer, "")
    }

    fn watch_typed(
        arguments: &[&str],
        computer: impl Fn() -> TestCapture + Send + 'static,
        typed: &str,
    ) -> Outcome {
        let arguments: Vec<&str> = ["watch"].iter().chain(arguments).copied().collect();
        run_creating(
            &arguments,
            move || computer().parts(),
            typed,
            crate::recording::create,
        )
    }

    #[test]
    fn reads_pause_resume_and_notes_from_the_lines_you_type() {
        let lines = super::typed_lines(Box::new(std::io::Cursor::new(
            "pause\n resume \nfriend left\n",
        )));
        assert!(matches!(
            lines.recv_timeout(PATIENCE),
            Ok(super::Typed::Pause)
        ));
        assert!(matches!(
            lines.recv_timeout(PATIENCE),
            Ok(super::Typed::Resume)
        ));
        assert!(matches!(
            lines.recv_timeout(PATIENCE),
            Ok(super::Typed::Note(text)) if text == "friend left"
        ));
        let lines = super::typed_lines(Box::new(std::io::BufReader::new(Unreadable)));
        assert!(lines.recv_timeout(PATIENCE).is_err());
    }

    struct Unreadable;

    impl std::io::Read for Unreadable {
        fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("the console is gone"))
        }
    }

    #[test]
    fn pauses_by_you_when_you_type_pause() {
        let outcome = watch_typed(
            &["--for", "1"],
            || TestCapture::with(vec![wi_fi()], Opening::Delivers(Vec::new())),
            "pause\n",
        );
        assert_eq!(outcome.code, 0);
        assert_eq!(
            last_frame(&outcome.output),
            format!(
                "{STANDARD_LINE}{WI_FI_LINE}{THIS_COMPUTER}Paused by you, run 1\n0 peers\nYour line: 14 ms delay, 0.0 ms jitter, no echoes lost, to 1.1.1.1\n"
            )
        );
    }

    fn last_frame(output: &str) -> &str {
        output.rsplit("\n\n").next().expect("a frame")
    }

    const STANDARD_LINE: &str = "Npcap 1.86, captures as a standard user\n";
    const WI_FI_LINE: &str = "Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, This PC, 192.168.1.0/24\n";

    #[test]
    fn watches_this_computers_own_traffic_when_no_console_adapter_exists() {
        let outcome = watch(&["--for", "1"], || {
            TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(vec![
                    datagram(INTERNET_PEER, Direction::Sent, 384),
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
                "{STANDARD_LINE}{WI_FI_LINE}{THIS_COMPUTER}Capturing, run 1, kernel drops 3\n1 peer\n\
                 Your line: 14 ms delay, 0.0 ms jitter, no echoes lost, to 1.1.1.1\n\
                 Country  City     Address         Network               Sent             Sent rate           Received        Received rate       Last packet    Type                   Organization  Label  Session     Stayed\n\
                 US       Unknown  74.125.250.129  Google LLC (AS15169)  384 B, 1 packet  0 packets/s, 0 B/s  0 B, 0 packets  0 packets/s, 0 B/s  2 minutes ago  Unknown (provisional)  Unknown              Unmeasured  Unknown\n"
            )
        );
        assert_eq!(outcome.errors, "");
    }

    fn datagram(remote: Ipv4Addr, direction: Direction, bytes: u16) -> CaptureEvent {
        CaptureEvent::Datagram(Datagram {
            ports: Ports {
                local: 6672,
                remote: 6672,
            },
            direction,
            bytes,
            time: now() - Duration::from_secs(120),
            ..Datagram::sample(remote.into())
        })
    }

    #[test]
    fn lists_each_peer_with_its_country_network_traffic_and_last_packet() {
        let google = INTERNET_PEER;
        let documentation = Ipv4Addr::new(198, 51, 100, 7);
        let outcome = watch(&["--for", "1"], move || {
            TestCapture::with(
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
                "{STANDARD_LINE}{WI_FI_LINE}{THIS_COMPUTER}Capturing, run 1\n2 peers, 3 packets from 2 addresses before your console sent to them\n\
                 Your line: 14 ms delay, 0.0 ms jitter, no echoes lost, to 1.1.1.1\n\
                 Country  City     Address         Network               Sent             Sent rate           Received          Received rate       Last packet    Type                   Organization  Label  Session     Stayed\n\
                 US       Unknown  74.125.250.129  Google LLC (AS15169)  480 B, 1 packet  0 packets/s, 0 B/s  1.2 kB, 1 packet  0 packets/s, 0 B/s  2 minutes ago  Unknown (provisional)  Unknown              Unmeasured  Unknown\n\
                 Unknown  Unknown  198.51.100.7    Unknown               100 B, 1 packet  0 packets/s, 0 B/s  0 B, 0 packets    0 packets/s, 0 B/s  2 minutes ago  Local, IANA            Unknown              Unmeasured  Unknown\n"
            )
        );
    }

    #[test]
    fn says_how_many_ipv6_and_teredo_packets_it_cannot_read() {
        let outcome = watch(&["--for", "1"], || {
            TestCapture::with(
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
        let google = INTERNET_PEER;
        let documentation = Ipv4Addr::new(198, 51, 100, 7);
        let outcome = watch(
            &["--for", "1", "--numbers", &path.to_string_lossy()],
            move || {
                TestCapture::with(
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
                "{STANDARD_LINE}{WI_FI_LINE}{THIS_COMPUTER}Capturing, run 1\n2 peers\n\
                 Your line: 14 ms delay, 0.0 ms jitter, no echoes lost, to 1.1.1.1\n\
                 Country  City     Address         Network               Sent              Sent rate           Received          Received rate       Last packet    Type                   Organization  Label  Session              Stayed\n\
                 US       Unknown  74.125.250.129  Google LLC (AS15169)  200 B, 2 packets  0 packets/s, 0 B/s  200 B, 2 packets  0 packets/s, 0 B/s  2 minutes ago  Unknown (provisional)  Unknown              Player, active       0 seconds\n\
                 Unknown  Unknown  198.51.100.7    Unknown               100 B, 1 packet   0 packets/s, 0 B/s  0 B, 0 packets    0 packets/s, 0 B/s  2 minutes ago  Local, IANA            Unknown              Unconfirmed, active  0 seconds\n"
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
    fn a_refused_report_cannot_send_an_escape_sequence_to_the_terminal() {
        let path = report(
            "hostile.md",
            &format!(
                "{REPORT}- Owned\u{1b}[2J\u{1b}]0;owned\u{7}: 1 s, from 1 gap, of a test, x\n"
            ),
        );
        let outcome = watch(&["--numbers", &path.to_string_lossy()], || unreachable!());
        fs::remove_file(&path).expect("the report is removed");
        assert_eq!(outcome.code, 1);
        assert!(
            !outcome
                .errors
                .chars()
                .any(|character| character == '\u{1b}' || character == '\u{7}'),
            "{:?}",
            outcome.errors
        );
    }

    #[test]
    fn reads_back_the_numbers_analyse_writes_for_a_recording_with_no_time() {
        let recording = env::temp_dir().join(format!("sniffer-{}-zero.recording", process::id()));
        let numbers = env::temp_dir().join(format!("sniffer-{}-zero.numbers", process::id()));
        fs::write(
            &recording,
            format!(
                "{}\n\
                 1793999000.000000 started 1 mobile-hotspot 192.168.137.0/24 {{3C5D6B5A}}\n\
                 1793999000.000000 closed 1\n\
                 1793999000.000000 ended\n",
                sniffer_engine::recording::first_line()
            ),
        )
        .expect("the recording is written");
        let analysed = run_without_engine(&[
            "analyse",
            &recording.to_string_lossy(),
            "--save",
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
    fn says_no_answer_and_both_loss_counts_when_the_target_never_answers() {
        let outcome = run_creating(
            &["watch", "--for", "1"],
            || {
                let mut parts =
                    TestCapture::with(vec![wi_fi()], Opening::Delivers(Vec::new())).parts();
                parts.line = Box::new(crate::test_support::UnpluggedPinger);
                parts
            },
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        let frame = last_frame(&outcome.output);
        assert!(frame.contains("Your line: no answer yet, "), "{frame}");
        assert!(frame.contains(" lost, to 1.1.1.1\n"), "{frame}");
    }

    struct SlowPinger(Duration);

    impl sniffer_engine::line::Pinger for SlowPinger {
        fn ping(&self, _target: IpAddr, _timeout: Duration) -> Option<Duration> {
            thread::sleep(self.0);
            Some(Duration::from_millis(14))
        }
    }

    #[test]
    fn waits_for_the_lines_first_echo_before_a_failed_captures_frame() {
        let outcome = run_creating(
            &["watch", "--for", "0"],
            || {
                let mut parts = TestCapture::with(
                    vec![wi_fi()],
                    Opening::Fails(CaptureFailure::Npcap(Message::new(
                        "The adapter refused Npcap",
                    ))),
                )
                .parts();
                parts.line = Box::new(SlowPinger(Duration::from_millis(100)));
                parts
            },
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 1);
        assert!(
            last_frame(&outcome.output)
                .contains("Your line: 14 ms delay, 0.0 ms jitter, no echoes lost, to 1.1.1.1")
        );
    }

    struct FailureAfterTheFirstFrame<'a> {
        written: Vec<u8>,
        sniffer: &'a Sniffer,
        release: Option<Sender<()>>,
    }

    impl Write for FailureAfterTheFirstFrame<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(bytes);
            if let Some(release) = self.release.take() {
                let _ = release.send(());
                let waited = self.sniffer.wait_capture(
                    Some(Instant::now() + PATIENCE),
                    &is_never_interrupted,
                    |capturing| capturing.state().failure().is_some().then_some(()),
                );
                assert!(
                    matches!(waited, sniffer_engine::service::Waited::Ready(())),
                    "the failure is heard before the first frame is written"
                );
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.written.flush()
        }
    }

    #[test]
    fn ends_the_watch_with_the_failure_that_lands_after_the_first_frame() {
        let (release, released) = std::sync::mpsc::channel();
        let sniffer = Sniffer::assemble(
            TestCapture::with(
                vec![wi_fi()],
                Opening::DeliversWhen(
                    Arc::new(Mutex::new(released)),
                    vec![CaptureEvent::Ended(CaptureEnd::Failed(
                        CaptureFailure::Npcap(Message::new("The adapter refused Npcap")),
                    ))],
                ),
            )
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        let parts = || -> Parts { unreachable!("the Sniffer is already assembled") };
        let host = Host {
            parts: &parts,
            clock: &now,
            pacer: &crate::command::REAL_PACER,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            link: &crate::recording::link,
            is_interrupted: &is_never_interrupted,
            pending_stop: Mutex::new(None),
        };
        let mut output = FailureAfterTheFirstFrame {
            written: Vec::new(),
            sniffer: &sniffer,
            release: Some(release),
        };
        let followed = follow(
            &sniffer,
            None,
            Some(Duration::ZERO),
            &mut output,
            &host,
            &mut || Ok(String::new()),
            None,
            None,
        );
        assert_eq!(followed, Err(CommandFailure::Reported));
        let text =
            String::from_utf8(std::mem::take(&mut output.written)).expect("the output is text");
        drop(output);
        assert!(sniffer.stop().is_ok());
        assert!(
            last_frame(&text).contains("Stopped, run 1: The adapter refused Npcap"),
            "{text}"
        );
    }

    #[test]
    fn waits_for_the_lines_first_echo_before_the_first_frame() {
        let outcome = run_creating(
            &["watch", "--for", "0"],
            || {
                let mut parts =
                    TestCapture::with(vec![wi_fi()], Opening::Delivers(Vec::new())).parts();
                parts.line = Box::new(SlowPinger(Duration::from_millis(100)));
                parts
            },
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert!(
            last_frame(&outcome.output)
                .contains("Your line: 14 ms delay, 0.0 ms jitter, no echoes lost, to 1.1.1.1")
        );
    }

    #[test]
    fn prints_a_frame_only_when_it_changes() {
        let outcome = watch(&["--for", "2"], || {
            TestCapture::with(vec![wi_fi()], Opening::Delivers(Vec::new()))
        });
        assert_eq!(outcome.code, 0);
        assert_eq!(
            outcome.output,
            format!(
                "{STANDARD_LINE}{WI_FI_LINE}{THIS_COMPUTER}Capturing, run 1\n0 peers\nYour line: 14 ms delay, 0.0 ms jitter, no echoes lost, to 1.1.1.1\n"
            )
        );
    }

    #[test]
    fn refuses_a_save_file_that_is_not_csv_or_json_before_capturing() {
        let outcome = run_without_engine(&["watch", "--save", "table.txt"]);
        assert_eq!(outcome.code, 2);
        assert_eq!(outcome.output, "");
        assert_eq!(
            outcome.errors,
            "--save takes a .csv or .json file, not table.txt.\n\
             Usage: sniffer watch [--adapter ID] [--for N] [--numbers REPORT] [--save FILE]\n"
        );
    }

    #[test]
    fn refuses_an_option_watch_does_not_take() {
        let outcome = run_without_engine(&["watch", "--hide-address", "1.2.3.4"]);
        assert_eq!(outcome.code, 2);
        assert_eq!(
            outcome.errors,
            "Unknown option --hide-address.\n\
             Usage: sniffer watch [--adapter ID] [--for N] [--numbers REPORT] [--save FILE]\n"
        );
    }

    #[test]
    fn saves_the_shown_rows_as_csv_in_the_frames_order() {
        let path = env::temp_dir().join(format!("sniffer-{}-table.csv", process::id()));
        let _ = fs::remove_file(&path);
        let first = Ipv4Addr::new(81, 2, 69, 160);
        let second = Ipv4Addr::new(198, 51, 100, 7);
        let outcome = watch(
            &["--for", "0", "--save", &path.to_string_lossy()],
            move || {
                TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(vec![
                        datagram(first, Direction::Sent, 100),
                        datagram(second, Direction::Sent, 100),
                    ]),
                )
            },
        );
        let saved = fs::read_to_string(&path);
        let _ = fs::remove_file(&path);
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        let saved = saved.expect("the table is saved");
        assert!(saved.starts_with("address,"), "{saved}");
        assert!(saved.ends_with("\r\n"), "{saved}");
        let addresses: Vec<&str> = saved
            .lines()
            .skip(1)
            .filter_map(|line| line.split(',').next())
            .collect();
        assert_eq!(addresses, ["81.2.69.160", "198.51.100.7"]);
        let frame = last_frame(&outcome.output);
        let positions: Vec<usize> = addresses
            .iter()
            .map(|address| frame.find(address).expect("the frame shows the peer"))
            .collect();
        assert!(
            positions.windows(2).all(|pair| pair[0] < pair[1]),
            "{frame}"
        );
    }

    #[test]
    fn saves_the_shown_rows_as_json_when_the_name_ends_in_json() {
        let path = env::temp_dir().join(format!("sniffer-{}-table.json", process::id()));
        let _ = fs::remove_file(&path);
        let outcome = watch(
            &["--for", "0", "--save", &path.to_string_lossy()],
            move || {
                TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(vec![datagram(INTERNET_PEER, Direction::Sent, 384)]),
                )
            },
        );
        let saved = fs::read_to_string(&path);
        let _ = fs::remove_file(&path);
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        let saved = saved.expect("the table is saved");
        assert!(saved.starts_with("[{"), "{saved}");
        assert!(saved.contains("\"address\":\"74.125.250.129\""), "{saved}");
        assert!(saved.ends_with("}]"), "{saved}");
    }

    #[test]
    fn says_when_it_cannot_save_the_table() {
        let path = env::temp_dir().join(format!("sniffer-{}-blocked.csv", process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).expect("a folder where the file goes");
        let outcome = watch(&["--for", "0", "--save", &path.to_string_lossy()], || {
            TestCapture::with(vec![wi_fi()], Opening::Delivers(Vec::new()))
        });
        let _ = fs::remove_dir_all(&path);
        assert_eq!(outcome.code, 1);
        assert!(
            outcome.errors.starts_with(&format!(
                "Sniffer couldn't save the table to {}: ",
                path.display()
            )),
            "{}",
            outcome.errors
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
            TestCapture::with(
                vec![wi_fi()],
                Opening::DeliversWhen(
                    Arc::new(Mutex::new(released)),
                    vec![datagram(INTERNET_PEER, Direction::Sent, 384)],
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
            pacer: &crate::command::REAL_PACER,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            link: &crate::recording::link,
            is_interrupted: &is_never_interrupted,
            pending_stop: Mutex::new(None),
        };
        let mut output = Releasing {
            written: Vec::new(),
            release: Some(release),
        };
        let path = env::temp_dir().join(format!("sniffer-{}-changes.csv", process::id()));
        let _ = fs::remove_file(&path);
        let mut save = crate::export::Save::new(&path.to_string_lossy()).expect("a CSV save");
        let followed = follow(
            &sniffer,
            Some(&Choice::Automatic),
            Some(Duration::from_secs(2)),
            &mut output,
            &host,
            &mut || Ok(String::new()),
            Some(&mut save),
            None,
        );
        assert!(followed.is_ok(), "{followed:?}");
        assert!(sniffer.stop().is_ok());
        assert!(output.flush().is_ok());
        let text = String::from_utf8(output.written).expect("the output is text");
        let frames: Vec<&str> = text.split("\n\n").collect();
        assert_eq!(frames.len(), 2, "{text}");
        assert!(
            frames[0].contains("\n0 peers\nYour line: 14 ms delay"),
            "{text}"
        );
        assert!(
            frames[1].contains("\n1 peer\nYour line: 14 ms delay"),
            "{text}"
        );
        let saved = fs::read_to_string(&path).expect("the table is saved");
        let _ = fs::remove_file(&path);
        assert!(
            saved.contains("74.125.250.129"),
            "the second frame replaced the empty table: {saved}"
        );
        assert_eq!(saved.lines().count(), 2, "{saved}");
    }

    struct SteppingClock {
        start: SystemTime,
        steps: AtomicU64,
    }

    impl SteppingClock {
        fn read(&self) -> SystemTime {
            let step = self.steps.fetch_add(1, Ordering::Relaxed);
            self.start + Duration::from_secs(step)
        }
    }

    #[test]
    fn prints_a_frame_when_a_peers_rate_falls_to_zero() {
        let (release, released) = std::sync::mpsc::channel();
        let base = now();
        let packet = Datagram {
            ports: Ports {
                local: 6672,
                remote: 6672,
            },
            direction: Direction::Sent,
            bytes: 384,
            time: base,
            ..Datagram::sample(INTERNET_PEER.into())
        };
        let sniffer = Sniffer::assemble(
            TestCapture::with(
                vec![wi_fi()],
                Opening::DeliversWhen(
                    Arc::new(Mutex::new(released)),
                    vec![CaptureEvent::Datagram(packet)],
                ),
            )
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        let parts = || -> Parts { unreachable!("the Sniffer is already assembled") };
        let clock = SteppingClock {
            start: base,
            steps: AtomicU64::new(0),
        };
        let read_clock = || clock.read();
        let host = Host {
            parts: &parts,
            clock: &read_clock,
            pacer: &crate::command::REAL_PACER,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            link: &crate::recording::link,
            is_interrupted: &is_never_interrupted,
            pending_stop: Mutex::new(None),
        };
        let mut output = Releasing {
            written: Vec::new(),
            release: Some(release),
        };
        let followed = follow(
            &sniffer,
            Some(&Choice::Automatic),
            Some(Duration::from_secs(3)),
            &mut output,
            &host,
            &mut || Ok(String::new()),
            None,
            None,
        );
        assert!(followed.is_ok(), "{followed:?}");
        assert!(sniffer.stop().is_ok());
        assert!(output.flush().is_ok());
        let text = String::from_utf8(output.written).expect("the output is text");
        let frames: Vec<&str> = text.split("\n\n").collect();
        assert_eq!(frames.len(), 3, "{text}");
        assert!(frames[1].contains("1 packet/s, 384 B/s"), "{text}");
        assert!(frames[2].contains("0 packets/s, 0 B/s"), "{text}");
    }

    struct DeadlineAfterFirstFrame {
        now: Mutex<Instant>,
        is_past: AtomicBool,
    }

    impl Default for DeadlineAfterFirstFrame {
        fn default() -> Self {
            Self {
                now: Mutex::new(Instant::now()),
                is_past: AtomicBool::new(false),
            }
        }
    }

    impl Pacer for DeadlineAfterFirstFrame {
        fn now(&self) -> Instant {
            let now = *self.now.lock().unwrap_or_else(PoisonError::into_inner);
            if self.is_past.load(Ordering::Acquire) {
                now + Duration::from_secs(2)
            } else {
                now
            }
        }

        fn wait(&self, _sniffer: &Sniffer, duration: Duration) {
            *self.now.lock().unwrap_or_else(PoisonError::into_inner) += duration;
        }
    }

    struct Delivering<'a> {
        written: Vec<u8>,
        sniffer: &'a Sniffer,
        release: Option<Sender<()>>,
        pacer: &'a DeadlineAfterFirstFrame,
    }

    impl Write for Delivering<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(bytes);
            if let Some(release) = self.release.take() {
                let _ = release.send(());
                let waited = self.sniffer.wait_capture(
                    Some(Instant::now() + PATIENCE),
                    &is_never_interrupted,
                    |capturing| (capturing.peers().count() == 1).then_some(()),
                );
                assert!(
                    matches!(waited, sniffer_engine::service::Waited::Ready(())),
                    "the packet is heard before the frame is written"
                );
                self.pacer.is_past.store(true, Ordering::Release);
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.written.flush()
        }
    }

    #[test]
    fn prints_a_change_that_lands_after_its_only_frame_and_before_the_deadline() {
        let (release, released) = std::sync::mpsc::channel();
        let sniffer = Sniffer::assemble(
            TestCapture::with(
                vec![wi_fi()],
                Opening::DeliversWhen(
                    Arc::new(Mutex::new(released)),
                    vec![datagram(INTERNET_PEER, Direction::Sent, 384)],
                ),
            )
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        let parts = || -> Parts { unreachable!("the Sniffer is already assembled") };
        let pacer = DeadlineAfterFirstFrame::default();
        let host = Host {
            parts: &parts,
            clock: &now,
            pacer: &pacer,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            link: &crate::recording::link,
            is_interrupted: &is_never_interrupted,
            pending_stop: Mutex::new(None),
        };
        let mut output = Delivering {
            written: Vec::new(),
            sniffer: &sniffer,
            release: Some(release),
            pacer: &pacer,
        };
        let followed = follow(
            &sniffer,
            Some(&Choice::Automatic),
            Some(Duration::from_secs(1)),
            &mut output,
            &host,
            &mut || Ok(String::new()),
            None,
            None,
        );
        assert!(followed.is_ok(), "{followed:?}");
        let text =
            String::from_utf8(std::mem::take(&mut output.written)).expect("the output is text");
        drop(output);
        assert!(sniffer.stop().is_ok());
        let frames: Vec<&str> = text.split("\n\n").collect();
        assert_eq!(frames.len(), 2, "{text}");
        assert!(frames[0].contains("\n0 peers\n"), "{text}");
        assert!(frames[1].contains("\n1 peer\n"), "{text}");
    }

    #[test]
    fn prints_one_frame_when_the_duration_is_zero_and_a_datagram_lands_after_the_first_frame() {
        let (release, released) = std::sync::mpsc::channel();
        let sniffer = Sniffer::assemble(
            TestCapture::with(
                vec![wi_fi()],
                Opening::DeliversWhen(
                    Arc::new(Mutex::new(released)),
                    vec![datagram(INTERNET_PEER, Direction::Sent, 384)],
                ),
            )
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        let parts = || -> Parts { unreachable!("the Sniffer is already assembled") };
        let pacer = DeadlineAfterFirstFrame::default();
        let host = Host {
            parts: &parts,
            clock: &now,
            pacer: &pacer,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            link: &crate::recording::link,
            is_interrupted: &is_never_interrupted,
            pending_stop: Mutex::new(None),
        };
        let mut output = Delivering {
            written: Vec::new(),
            sniffer: &sniffer,
            release: Some(release),
            pacer: &pacer,
        };
        let followed = follow(
            &sniffer,
            Some(&Choice::Automatic),
            Some(Duration::ZERO),
            &mut output,
            &host,
            &mut || Ok(String::new()),
            None,
            None,
        );
        assert!(followed.is_ok(), "{followed:?}");
        let text =
            String::from_utf8(std::mem::take(&mut output.written)).expect("the output is text");
        drop(output);
        assert!(sniffer.stop().is_ok());
        let frames: Vec<&str> = text.split("\n\n").collect();
        assert_eq!(frames.len(), 1, "{text}");
        assert!(frames[0].contains("\n0 peers\n"), "{text}");
    }

    struct Timed {
        frames: Vec<Instant>,
        release: Option<Sender<()>>,
    }

    impl Write for Timed {
        fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
            unreachable!("frames arrive whole")
        }

        fn write_all(&mut self, _bytes: &[u8]) -> std::io::Result<()> {
            self.frames.push(Instant::now());
            if let Some(release) = self.release.take() {
                let _ = release.send(());
            }
            Ok(())
        }

        fn write_fmt(&mut self, arguments: std::fmt::Arguments<'_>) -> std::io::Result<()> {
            self.write_all(arguments.to_string().as_bytes())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn prints_at_most_one_frame_a_second_as_the_first_session_page_says() {
        let (release, released) = std::sync::mpsc::channel();
        let sniffer = Sniffer::assemble(
            TestCapture::with(
                vec![wi_fi()],
                Opening::DeliversWhen(
                    Arc::new(Mutex::new(released)),
                    vec![datagram(INTERNET_PEER, Direction::Sent, 384)],
                ),
            )
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        let parts = || -> Parts { unreachable!("the Sniffer is already assembled") };
        let host = Host {
            parts: &parts,
            clock: &now,
            pacer: &crate::command::REAL_PACER,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            link: &crate::recording::link,
            is_interrupted: &is_never_interrupted,
            pending_stop: Mutex::new(None),
        };
        let mut output = Timed {
            frames: Vec::new(),
            release: Some(release),
        };
        let followed = follow(
            &sniffer,
            Some(&Choice::Automatic),
            Some(Duration::from_secs(2)),
            &mut output,
            &host,
            &mut || Ok(String::new()),
            None,
            None,
        );
        assert!(followed.is_ok(), "{followed:?}");
        assert!(sniffer.stop().is_ok());
        assert_eq!(output.frames.len(), 2);
        let between = output.frames[1].duration_since(output.frames[0]);
        assert!(
            between >= Duration::from_secs(1),
            "the second frame came {between:?} after the first"
        );
    }

    #[test]
    fn follows_the_choice_the_engine_already_has() {
        let sniffer = Sniffer::assemble(
            TestCapture::with(vec![hotspot(), wi_fi()], Opening::Delivers(Vec::new())).parts(),
            None,
        )
        .expect("the Sniffer starts");
        assert!(
            sniffer
                .capture_commands()
                .has_sent(CaptureCommand::Choose(Choice::Chosen(AdapterId::of(
                    WI_FI_ID
                ))))
        );
        let parts = || -> Parts { unreachable!("the engine is already assembled") };
        let host = Host {
            parts: &parts,
            clock: &now,
            pacer: &crate::command::REAL_PACER,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            link: &crate::recording::link,
            is_interrupted: &is_never_interrupted,
            pending_stop: Mutex::new(None),
        };
        let mut output = Vec::new();
        let outcome = follow(
            &sniffer,
            None,
            Some(Duration::ZERO),
            &mut output,
            &host,
            &mut || Ok(String::new()),
            None,
            None,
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
    fn follow_takes_its_deadline_from_the_clock_it_is_given() {
        let sniffer = Sniffer::assemble(
            TestCapture::with(vec![wi_fi()], Opening::Delivers(Vec::new())).parts(),
            None,
        )
        .expect("the Sniffer starts");
        let parts = || -> Parts { unreachable!("the engine is already assembled") };
        let pacer = crate::test_support::TestPacer::default();
        let host = Host {
            parts: &parts,
            clock: &now,
            pacer: &pacer,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            link: &crate::recording::link,
            is_interrupted: &is_never_interrupted,
            pending_stop: Mutex::new(None),
        };
        let mut output = Vec::new();
        let started = pacer.now();
        let outcome = follow(
            &sniffer,
            None,
            Some(Duration::from_secs(2)),
            &mut output,
            &host,
            &mut || Ok(String::new()),
            None,
            None,
        );
        assert_eq!(outcome, Ok(()));
        assert_eq!(
            pacer.now().saturating_duration_since(started),
            Duration::from_secs(2)
        );
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn captures_on_the_adapter_named_by_its_windows_id_in_any_case() {
        let outcome = watch(
            &["--adapter", &WI_FI_ID.to_lowercase(), "--for", "0"],
            || TestCapture::with(vec![hotspot(), wi_fi()], Opening::Delivers(Vec::new())),
        );
        assert_eq!(outcome.code, 0);
        assert_eq!(
            outcome.output,
            format!(
                "{STANDARD_LINE}Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, Your choice, 192.168.1.0/24\nCapturing, run 1\n0 peers\nYour line: 14 ms delay, 0.0 ms jitter, no echoes lost, to 1.1.1.1\n"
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
            || TestCapture::with(vec![wi_fi()], Opening::Panics),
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
        let outcome = watch(&[], || {
            TestCapture::with(vec![wi_fi()], Opening::Panics).refusing(NpcapProblem::Missing)
        });
        assert_eq!(outcome.code, 1);
        assert_eq!(
            outcome.output,
            "Npcap is missing. Its license doesn't let Sniffer install it for you, so install it from https://npcap.com/#download, then run Sniffer again.\n"
        );
    }

    #[test]
    fn says_why_it_cannot_capture_without_a_console_or_internet() {
        let outcome = watch(&[], || TestCapture {
            internet_address: None,
            ..TestCapture::with(vec![wi_fi()], Opening::Panics)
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
        let outcome = watch(&[], || with_adapter_problem("PacketGetAdapterNames failed"));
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
            TestCapture::with(
                vec![wi_fi()],
                Opening::ListsAfter(Duration::from_millis(100), Vec::new()),
            )
        });
        assert_eq!(outcome.code, 0);
        assert_eq!(
            last_frame(&outcome.output),
            format!(
                "{STANDARD_LINE}{WI_FI_LINE}{THIS_COMPUTER}Paused, run 1: the adapter went away, and Sniffer goes on when it comes back\n0 peers\nYour line: 14 ms delay, 0.0 ms jitter, no echoes lost, to 1.1.1.1\n"
            )
        );
    }

    #[test]
    fn pauses_without_falling_back_when_the_named_adapter_goes_away() {
        let outcome = watch(&["--adapter", WI_FI_ID, "--for", "1"], || {
            TestCapture::with(
                vec![wi_fi(), hotspot()],
                Opening::ListsAfter(Duration::from_millis(100), vec![hotspot()]),
            )
        });
        assert_eq!(outcome.code, 0);
        assert_eq!(
            last_frame(&outcome.output),
            format!(
                "{STANDARD_LINE}Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, Your choice, 192.168.1.0/24\n\
                 Paused, run 1: the adapter went away, and Sniffer goes on when it comes back\n0 peers\n\
                 Your line: 14 ms delay, 0.0 ms jitter, no echoes lost, to 1.1.1.1\n"
            )
        );
    }

    #[test]
    fn offers_a_console_adapter_that_appears_while_capturing_this_computer() {
        let outcome = watch(&["--for", "1"], || {
            TestCapture::with(vec![wi_fi()], Opening::Lists(vec![wi_fi(), hotspot()]))
        });
        assert_eq!(outcome.code, 0);
        assert_eq!(
            last_frame(&outcome.output),
            format!(
                "{STANDARD_LINE}{WI_FI_LINE}Microsoft Wi-Fi Direct Virtual Adapter #2 appeared for a console, with Mobile Hotspot. Run sniffer watch again to capture it.\nCapturing, run 1\n0 peers\nYour line: 14 ms delay, 0.0 ms jitter, no echoes lost, to 1.1.1.1\n"
            )
        );
    }

    #[test]
    fn ends_saying_why_when_the_capture_fails() {
        let outcome = watch(&[], || {
            TestCapture::with(
                vec![wi_fi()],
                Opening::Fails(CaptureFailure::Npcap(Message::new(
                    "The adapter refused Npcap",
                ))),
            )
        });
        assert_eq!(outcome.code, 1);
        let last = last_frame(&outcome.output);
        assert!(
            last.contains(&format!(
                "{STANDARD_LINE}{WI_FI_LINE}{THIS_COMPUTER}Stopped, run 1: The adapter refused Npcap\n0 peers\n"
            )),
            "{last}"
        );
    }

    struct RefusingOnFirstFrame<'a> {
        written: Vec<u8>,
        sniffer: &'a Sniffer,
        computer: TestCapture,
        release: Option<Sender<()>>,
    }

    impl Write for RefusingOnFirstFrame<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if let Some(release) = self.release.take() {
                let _ = release.send(());
                let waited = self.sniffer.wait_capture(
                    Some(Instant::now() + PATIENCE),
                    &is_never_interrupted,
                    |capturing| (capturing.peers().count() == 1).then_some(()),
                );
                assert!(
                    matches!(waited, sniffer_engine::service::Waited::Ready(())),
                    "the peer is heard before the resume"
                );
                *self
                    .computer
                    .shared
                    .refusal
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) =
                    Some(Unopened::Thread(Message::new("the adapter refused Npcap")));
            }
            self.written.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.written.flush()
        }
    }

    #[test]
    fn ends_watch_with_the_reason_when_npcap_refuses_a_reopen() {
        let (release, released) = std::sync::mpsc::channel();
        let computer = TestCapture::with(
            vec![wi_fi()],
            Opening::DeliversWhen(
                Arc::new(Mutex::new(released)),
                vec![datagram(INTERNET_PEER, Direction::Sent, 384)],
            ),
        );
        let sniffer =
            Sniffer::assemble(computer.clone().parts(), None).expect("the Sniffer starts");
        let parts = || -> Parts { unreachable!("the Sniffer is already assembled") };
        let typed =
            Mutex::new(Some(Box::new(std::io::Cursor::new("pause\nresume\n"))
                as Box<dyn std::io::BufRead + Send>));
        let host = Host {
            parts: &parts,
            clock: &now,
            pacer: &crate::command::REAL_PACER,
            typed: &typed,
            create: &crate::recording::create,
            link: &crate::recording::link,
            is_interrupted: &is_never_interrupted,
            pending_stop: Mutex::new(None),
        };
        let mut output = RefusingOnFirstFrame {
            written: Vec::new(),
            sniffer: &sniffer,
            computer: computer.clone(),
            release: Some(release),
        };
        let followed = follow(
            &sniffer,
            Some(&Choice::Automatic),
            Some(Duration::from_secs(2)),
            &mut output,
            &host,
            &mut || Ok(String::new()),
            None,
            None,
        );
        assert_eq!(followed, Err(CommandFailure::Reported));
        let text =
            String::from_utf8(std::mem::take(&mut output.written)).expect("the output is text");
        assert!(text.contains("Capturing, run 1"), "{text}");
        let last = last_frame(&text);
        assert!(
            last.contains(
                "Stopped, run 2: Sniffer couldn't start the capture: the adapter refused Npcap\n"
            ),
            "{text}"
        );
        assert_eq!(sniffer.capture(|capturing| capturing.peers().count()), 1);
        let document = include_str!("../../../docs/concepts/capture.md");
        assert!(
            document.contains(
                "A reopen that Npcap refuses ends `sniffer watch` and `sniffer record` with the reason in the last frame's `Stopped, run N:` line, and the peers stay in history."
            ),
            "capture.md does not say what watch does on a refused reopen"
        );
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn says_when_windows_does_not_report_address_changes() {
        let outcome = watch(&["--for", "0"], || TestCapture {
            is_watching: false,
            ..TestCapture::with(vec![wi_fi()], Opening::Delivers(Vec::new()))
        });
        assert_eq!(
            outcome.output,
            format!(
                "{STANDARD_LINE}{WI_FI_LINE}{THIS_COMPUTER}Windows doesn't report address changes, so Sniffer won't see the adapter go away or come back.\nCapturing, run 1\n0 peers\nYour line: 14 ms delay, 0.0 ms jitter, no echoes lost, to 1.1.1.1\n"
            )
        );
    }

    #[test]
    fn stops_when_the_capture_service_dies_while_capturing() {
        let outcome = watch(&[], || TestCapture::with(vec![wi_fi()], Opening::Panics));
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
            TestCapture {
                should_panic_on_detection: true,
                gate: Some(Arc::new(Mutex::new(gate))),
                ..TestCapture::with(vec![wi_fi()], Opening::Panics).unchecked()
            }
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        drop(release);
        assert_eq!(
            settle_within(&sniffer, &is_never_interrupted, STARTUP_PATIENCE, |_| true).err(),
            Some(CommandFailure::Unable(
                "Sniffer's capturing service stopped: this PC's Npcap check fails".to_owned()
            ))
        );
    }

    #[test]
    fn reports_the_service_that_died_with_its_cause() {
        let (release, gate) = std::sync::mpsc::channel();
        let sniffer = Sniffer::assemble(
            TestCapture {
                should_panic_on_detection: true,
                gate: Some(Arc::new(Mutex::new(gate))),
                ..TestCapture::with(vec![wi_fi()], Opening::Panics).unchecked()
            }
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        drop(release);
        let waited = sniffer.wait_capture(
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
            Some(CommandFailure::Unable(
                "Sniffer's capturing service stopped: this PC's Npcap check fails".to_owned()
            ))
        );
    }

    struct GatedOwners {
        reached: Mutex<Option<Sender<()>>>,
        release: Mutex<Option<Receiver<()>>>,
    }

    impl Owners for GatedOwners {
        fn owner(&self, _address: IpAddr) -> Owner {
            if let Some(reached) = self
                .reached
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            {
                let _ = reached.send(());
            }
            if let Some(release) = self
                .release
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
            {
                let _ = release.recv();
            }
            Owner::Unlisted
        }
    }

    #[test]
    fn settle_waits_for_the_session_to_see_the_feed() {
        let (opening_release, opening_gate) = std::sync::mpsc::channel();
        let (owner_release, owner_gate) = std::sync::mpsc::channel();
        let (reached, owner_reached) = std::sync::mpsc::channel();
        let owners = GatedOwners {
            reached: Mutex::new(Some(reached)),
            release: Mutex::new(Some(owner_gate)),
        };
        let numbers = Numbers::read(REPORT).expect("the report reads");
        let sniffer = Sniffer::assemble(
            TestCapture::with(
                vec![wi_fi()],
                Opening::DeliversWhen(
                    Arc::new(Mutex::new(opening_gate)),
                    vec![datagram(INTERNET_PEER, Direction::Sent, 100)],
                ),
            )
            .parts(),
            Some(SessionParts {
                numbers,
                owners: Box::new(owners),
            }),
        )
        .expect("the Sniffer starts");
        await_started(&sniffer, &is_never_interrupted, Some(&Choice::Automatic))
            .expect("the capture starts");
        opening_release.send(()).expect("the capture delivers");
        owner_reached
            .recv_timeout(PATIENCE)
            .expect("the session records the datagram");
        assert!(!sniffer.has_seen_feeds(sniffer.capture(Capturing::feeds_sent)));
        assert!(
            settle_within(
                &sniffer,
                &is_never_interrupted,
                Duration::from_millis(1),
                |_| true
            )
            .is_err(),
            "settle returned before the session saw the feed"
        );
        owner_release.send(()).expect("the session records");
        assert!(
            settle_within(&sniffer, &is_never_interrupted, PATIENCE, |_| true).is_ok(),
            "settle did not return after the session saw the feed"
        );
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn settle_keeps_its_place_when_the_capture_starts_again() {
        let numbers = Numbers::read(REPORT).expect("the report reads");
        let sniffer = Sniffer::assemble(
            TestCapture::with(vec![wi_fi()], Opening::Holds).parts(),
            Some(SessionParts {
                numbers,
                owners: Box::new(EveryAddressUnlisted),
            }),
        )
        .expect("the Sniffer starts");
        await_started(&sniffer, &is_never_interrupted, Some(&Choice::Automatic))
            .expect("the capture starts");
        await_started(&sniffer, &is_never_interrupted, None).expect("the capture starts again");
        assert!(
            settle_within(&sniffer, &is_never_interrupted, PATIENCE, |_| true).is_ok(),
            "settle kept waiting after a new run restarted the session"
        );
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn show_waits_for_the_session_before_it_renders() {
        let (opening_release, opening_gate) = std::sync::mpsc::channel();
        let (owner_release, owner_gate) = std::sync::mpsc::channel();
        let (reached, owner_reached) = std::sync::mpsc::channel();
        let owners = GatedOwners {
            reached: Mutex::new(Some(reached)),
            release: Mutex::new(Some(owner_gate)),
        };
        let numbers = Numbers::read(REPORT).expect("the report reads");
        let sniffer = Sniffer::assemble(
            TestCapture::with(
                vec![wi_fi()],
                Opening::DeliversWhen(
                    Arc::new(Mutex::new(opening_gate)),
                    vec![datagram(INTERNET_PEER, Direction::Sent, 100)],
                ),
            )
            .parts(),
            Some(SessionParts {
                numbers,
                owners: Box::new(owners),
            }),
        )
        .expect("the Sniffer starts");
        await_started(&sniffer, &is_never_interrupted, Some(&Choice::Automatic))
            .expect("the capture starts");
        opening_release.send(()).expect("the capture delivers");
        owner_reached
            .recv_timeout(PATIENCE)
            .expect("the session records the datagram");
        let frame = sniffer.capture(Frame::of);
        let is_interrupted = || true;
        let parts = || -> Parts { unreachable!("the Sniffer is already assembled") };
        let mut extra = || Ok(String::new());
        let host = Host {
            parts: &parts,
            clock: &now,
            pacer: &crate::command::REAL_PACER,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            link: &crate::recording::link,
            is_interrupted: &is_interrupted,
            pending_stop: Mutex::new(None),
        };
        sniffer.doorbell().ring();
        let mut output = Vec::new();
        let mut shown = None;
        assert_eq!(
            show(
                &sniffer,
                &frame,
                &mut output,
                &host,
                &mut extra,
                &mut shown,
                None,
            )
            .err(),
            Some(CommandFailure::Reported)
        );
        owner_release.send(()).expect("the session records");
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn stops_waiting_when_the_capture_service_never_settles() {
        let (release, gate) = std::sync::mpsc::channel();
        let sniffer = Sniffer::assemble(
            TestCapture {
                gate: Some(Arc::new(Mutex::new(gate))),
                ..TestCapture::with(vec![wi_fi()], Opening::Panics)
            }
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        assert_eq!(
            settle_within(&sniffer, &is_never_interrupted, Duration::ZERO, |_| true).err(),
            Some(CommandFailure::Unable(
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
            TestCapture {
                gate: Some(Arc::new(Mutex::new(gate))),
                ..TestCapture::with(vec![wi_fi()], Opening::Delivers(Vec::new()))
            }
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        let missing = Choice::Chosen(AdapterId::of("{00000000-0000-0000-0000-000000000000}"));
        assert!(
            sniffer
                .capture_commands()
                .has_sent(CaptureCommand::Choose(missing.clone()))
        );
        assert!(
            sniffer
                .capture_commands()
                .has_sent(CaptureCommand::CheckNpcap)
        );
        release.send(()).expect("the first Npcap check continues");
        assert_eq!(
            sniffer.wait_capture(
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
        sniffer.doorbell().ring();
        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            release.send(()).expect("the second Npcap check continues");
        });
        let frame = await_started(&sniffer, &is_never_interrupted, Some(&Choice::Automatic))
            .expect("the capture starts");
        assert!(releaser.join().is_ok());
        assert!(matches!(
            frame.snapshot.state,
            CaptureState::Capturing { .. }
        ));
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn stops_waiting_when_it_cannot_count_the_startup_patience() {
        let sniffer = Sniffer::assemble(
            TestCapture::with(vec![wi_fi()], Opening::Panics).parts(),
            None,
        )
        .expect("the Sniffer starts");
        assert_eq!(
            settle_within(&sniffer, &is_never_interrupted, Duration::MAX, |_| true).err(),
            Some(CommandFailure::Unable(format!(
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
            TestCapture {
                gate: Some(Arc::new(Mutex::new(gate))),
                ..TestCapture::with(vec![wi_fi()], Opening::Panics)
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
            Some(CommandFailure::Unable(
                "Sniffer's capture service didn't finish starting within 0 seconds.".to_owned()
            ))
        );
        let _ = release.send(());
        let _ = sniffer.stop();
    }

    #[test]
    fn stops_when_it_cannot_count_the_start_answer_patience() {
        let sniffer = Sniffer::assemble(
            TestCapture::with(vec![wi_fi()], Opening::Panics).parts(),
            None,
        )
        .expect("the Sniffer starts");
        assert_eq!(
            await_started_within(
                &sniffer,
                &is_never_interrupted,
                Some(&Choice::Automatic),
                Duration::MAX
            )
            .err(),
            Some(CommandFailure::Unable(format!(
                "Sniffer's capture service didn't finish starting within {} seconds.",
                Duration::MAX.as_secs()
            )))
        );
        let _ = sniffer.stop();
    }

    #[test]
    fn an_interrupt_ends_the_wait_for_a_start_answer() {
        let sniffer = Sniffer::assemble(
            TestCapture::with(vec![wi_fi()], Opening::Panics).parts(),
            None,
        )
        .expect("the Sniffer starts");
        assert_eq!(
            await_started_within(
                &sniffer,
                &is_always_interrupted,
                Some(&Choice::Automatic),
                STARTUP_PATIENCE
            )
            .err(),
            Some(CommandFailure::Reported)
        );
        let _ = sniffer.stop();
    }

    #[test]
    fn refuses_a_duration_that_is_not_whole_seconds() {
        let never = || TestCapture::with(Vec::new(), Opening::Panics);
        let outcome = watch(&["--for", "1.5"], never);
        assert_eq!(outcome.code, 2);
        assert_eq!(
            outcome.errors,
            "--for takes a whole number of seconds, not 1.5.\nUsage: sniffer watch [--adapter ID] [--for N] [--numbers REPORT] [--save FILE]\n"
        );
    }

    #[test]
    fn refuses_a_duration_no_deadline_can_hold() {
        let never = || -> TestCapture { unreachable!("no engine") };
        let outcome = watch(&["--for", "18446744073709551615"], never);
        assert_eq!(outcome.code, 2);
        assert_eq!(outcome.output, "");
        assert_eq!(
            outcome.errors,
            "--for takes a number of seconds Sniffer can wait, not 18446744073709551615.\nUsage: sniffer watch [--adapter ID] [--for N] [--numbers REPORT] [--save FILE]\n"
        );
    }

    #[test]
    fn watch_ends_normally_when_the_console_asks_it_to_stop() {
        IS_INTERRUPTED.store(false, Ordering::Release);
        let sniffer = Sniffer::assemble(
            TestCapture::with(vec![wi_fi()], Opening::Delivers(Vec::new())).parts(),
            None,
        )
        .expect("the Sniffer starts");
        let parts = || -> Parts { unreachable!("the engine is already assembled") };
        let pacer = crate::test_support::TestPacer::default();
        let started = pacer.now();
        let host = Host {
            parts: &parts,
            clock: &now,
            pacer: &pacer,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            link: &crate::recording::link,
            is_interrupted: &is_interrupted,
            pending_stop: Mutex::new(None),
        };
        let mut output = Stopping {
            written: Vec::new(),
        };
        let outcome = follow(
            &sniffer,
            None,
            Some(Duration::from_secs(10)),
            &mut output,
            &host,
            &mut || Ok(String::new()),
            None,
            None,
        );
        assert_eq!(outcome, Ok(()));
        let written = String::from_utf8(output.written).expect("the output is text");
        assert!(written.contains("Capturing, run 1"), "{written}");
        assert_eq!(
            pacer.now().saturating_duration_since(started),
            STATISTICS_INTERVAL
        );
        assert!(sniffer.stop().is_ok());
        IS_INTERRUPTED.store(false, Ordering::Release);
    }

    struct Stopping {
        written: Vec<u8>,
    }

    impl Write for Stopping {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            IS_INTERRUPTED.store(true, Ordering::Release);
            self.written.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn names_every_patience_in_seconds(seconds in any::<u64>()) {
            let text = unsettled(Duration::from_secs(seconds));
            prop_assert!(text.contains(&format!("{seconds} seconds.")), "{}", text);
        }
    }
}
