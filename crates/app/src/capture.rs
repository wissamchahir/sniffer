use std::io::{BufRead, Write};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use sniffer_engine::adapter::Choice;
use sniffer_engine::alerts::Alert;
use sniffer_engine::capture::STATISTICS_INTERVAL;
use sniffer_engine::lock::Recovered;
use sniffer_engine::recorder::Recording;
use sniffer_engine::sniffer::{Need, Sniffer};
use sniffer_engine::watch::{Revision, WatchView, Watcher};
use sniffer_engine::watching::DeviceChoice;

use crate::command::{
    CommandFailure, Host, NUMBERS_FLAG, SAVE_FLAG, Subcommand, adapter_choice, deadline_at, flags,
    options, process_choice, seconds, unwritable, with_engine, with_session,
};
use crate::display;
use crate::export::Save;
use crate::session;
use crate::sightings::{self, SightingsLayout};
use crate::toast;
use crate::waiting;
use crate::wording;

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
        usage: wording::ADAPTERS_USAGE,
        summary: wording::ADAPTERS_SUMMARY,
        options: wording::NO_OPTIONS,
        examples: wording::ADAPTERS_EXAMPLES,
        run: adapters,
    },
    Subcommand {
        name: "status",
        usage: wording::STATUS_USAGE,
        summary: wording::STATUS_SUMMARY,
        options: wording::STATUS_OPTIONS,
        examples: wording::STATUS_EXAMPLES,
        run: status,
    },
    Subcommand {
        name: "watch",
        usage: wording::WATCH_USAGE,
        summary: wording::WATCH_SUMMARY,
        options: wording::WATCH_OPTIONS,
        examples: wording::WATCH_EXAMPLES,
        run: watch,
    },
];

pub(crate) fn stopped(sniffer: &Sniffer) -> Result<(), CommandFailure> {
    match sniffer.died() {
        Some(stopped) => Err(CommandFailure::Unable(crate::wording::stopped_text(
            &stopped,
        ))),
        None => Ok(()),
    }
}

fn adapters(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    options(arguments, &[])?;
    with_engine(host, |sniffer| {
        waiting::ready(sniffer, host, &[Need::Settled(None)])?;
        let snapshot = sniffer.capture();
        let is_listed = snapshot.source.is_listed();
        let text = if is_listed {
            let adapters = sniffer.adapters();
            display::adapters(&adapters.listed, adapters.automatic.as_ref())
        } else {
            display::capture(&snapshot, snapshot.peer_count)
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
    let options = options(arguments, &flags(wording::STATUS_OPTIONS))?;
    with_engine(host, |sniffer| {
        let asked = adapter_choice(&options);
        if let Some(choice) = &asked {
            let _ = sniffer.choose(choice.clone());
        }
        let choice = asked.unwrap_or_else(|| sniffer.choice());
        waiting::ready(sniffer, host, &[Need::Settled(Some(choice))])?;
        let snapshot = sniffer.capture();
        write!(
            output,
            "{}",
            display::capture(&snapshot, snapshot.peer_count)
        )
        .map_err(|error| unwritable(&error))?;
        if snapshot.can_start() {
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
    let options = options(arguments, &flags(wording::WATCH_OPTIONS))?;
    let duration = seconds(&options)?;
    let process = process_choice(&options)?;
    let choice = adapter_choice(&options);
    let session = options
        .get(NUMBERS_FLAG)
        .map(session::measured)
        .transpose()?;
    let mut save = options.get(SAVE_FLAG).map(Save::new).transpose()?;
    with_session(host, session, |sniffer| {
        if process.is_some() {
            let _ = sniffer.choose_process(process);
        }
        follow(
            sniffer,
            choice.as_ref(),
            duration,
            output,
            host,
            save.as_mut(),
            None,
        )
    })
}

pub(crate) struct Recorded<'recording> {
    pub(crate) path: &'recording str,
    pub(crate) recording: &'recording Recording,
}

fn show(
    sniffer: &Sniffer,
    watcher: &mut Watcher,
    output: &mut dyn Write,
    host: &Host<'_>,
    recorded: Option<&Recorded<'_>>,
    shown: Option<Revision>,
    save: Option<&mut Save>,
) -> Result<Revision, CommandFailure> {
    waiting::ready(sniffer, host, &[Need::Settled(None)])?;
    let view = watcher.look(sniffer, recorded.map(|recorded| recorded.recording));
    if let Some(failure) = view
        .recording
        .as_ref()
        .and_then(|recording| recording.progress.failure.as_ref())
    {
        return Err(CommandFailure::Unable(wording::recording_failure(failure)));
    }
    if shown == Some(view.revision) {
        return Ok(view.revision);
    }
    let recording =
        recorded
            .zip(view.recording.as_ref())
            .map_or_else(String::new, |(recorded, recording)| {
                wording::recording_to(
                    recorded.path,
                    recording.progress.datagrams,
                    recording.progress.notes,
                    recording.left_behind,
                )
            });
    let text = sightings::render(
        &view.capture,
        &view.sightings,
        view.now,
        &view.locations,
        SightingsLayout::Watch,
        view.line.as_ref(),
        watching(&view).as_deref(),
    ) + &recording
        + &view
            .arp_warnings
            .iter()
            .map(|warning| wording::arp_warning(warning) + "\n")
            .collect::<String>()
        + &view
            .alerts
            .iter()
            .map(|alert| wording::alert(alert) + "\n")
            .collect::<String>()
        + &notified(host, &view.alerts);
    if let Some(save) = save {
        save.save(&view.sightings, view.now)?;
    }
    let separator = if shown.is_some() { "\n" } else { "" };
    write!(output, "{separator}{text}").map_err(|error| unwritable(&error))?;
    Ok(view.revision)
}

fn notified(host: &Host<'_>, alerts: &[Alert]) -> String {
    let mut refusals: Vec<String> = Vec::new();
    for notice in toast::notices(alerts) {
        if let Err(refusal) = (host.notify)(&notice) {
            let sentence = wording::notice_refused(&refusal);
            if !refusals.contains(&sentence) {
                refusals.push(sentence);
            }
        }
    }
    let mut text = String::new();
    for sentence in &refusals {
        text.push_str(sentence);
        text.push('\n');
    }
    text
}

fn watching(view: &WatchView) -> Option<String> {
    let chosen = view.capture.device_choice;
    let DeviceChoice::Device(_) = chosen else {
        return None;
    };
    let mut text = wording::watching(chosen, view.maker.as_deref());
    if !view.capture.can_tell_devices_apart {
        text.push('\n');
        text.push_str(wording::NO_HARDWARE_ADDRESS);
    }
    Some(text)
}

pub(crate) fn follow(
    sniffer: &Sniffer,
    choice: Option<&Choice>,
    duration: Option<Duration>,
    output: &mut dyn Write,
    host: &Host<'_>,
    mut save: Option<&mut Save>,
    recorded: Option<&Recorded<'_>>,
) -> Result<(), CommandFailure> {
    waiting::ready(
        sniffer,
        host,
        &[Need::Started(choice.cloned()), Need::Notebook, Need::Lists],
    )?;
    let mut has_ended = sniffer.capture().has_ended();
    let typed = host.typed.lock().recovered().take().map(typed_lines);
    let deadline = duration
        .map(|duration| deadline_at(sniffer.now().instant, duration))
        .transpose()?;
    let mut watcher = Watcher::default();
    let mut shown: Option<(Revision, Instant)> = None;
    loop {
        let is_due = until_frame(shown, sniffer.now().instant).is_zero();
        if is_due || has_ended || sniffer.died().is_some() {
            let revision = show(
                sniffer,
                &mut watcher,
                output,
                host,
                recorded,
                shown.map(|(revision, _)| revision),
                save.as_deref_mut(),
            )?;
            shown = Some((revision, sniffer.now().instant));
        }
        stopped(sniffer)?;
        if has_ended {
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
                        if let Some(recorded) = recorded {
                            let _ = recorded.recording.note(&text);
                        }
                    }
                }
            }
        }
        let until_deadline = deadline.map_or(Duration::MAX, |deadline| {
            deadline.saturating_duration_since(sniffer.now().instant)
        });
        if until_deadline.is_zero() {
            has_ended = sniffer.capture().has_ended();
            if duration == Some(Duration::ZERO) && !has_ended {
                break Ok(());
            }
            show(
                sniffer,
                &mut watcher,
                output,
                host,
                recorded,
                shown.map(|(revision, _)| revision),
                save.as_deref_mut(),
            )?;
            if has_ended {
                break Err(CommandFailure::Reported);
            }
            break Ok(());
        }
        let wait = until_frame(shown, sniffer.now().instant).min(until_deadline);
        sniffer.wait(wait);
        if (host.is_interrupted)() {
            break Ok(());
        }
        has_ended = sniffer.capture().has_ended();
    }
}

fn until_frame(shown: Option<(Revision, Instant)>, now: Instant) -> Duration {
    shown.map_or(Duration::ZERO, |(_, looked_at)| {
        STATISTICS_INTERVAL.saturating_sub(now.saturating_duration_since(looked_at))
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fs;
    use std::io::Write;
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{Receiver, Sender};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use sniffer_engine::adapter::{Adapter, AdapterId, Choice, ListFailure};
    use sniffer_engine::arp::Claim;
    use sniffer_engine::capture::{
        CaptureEnd, CaptureEvent, CaptureFailure, NpcapError, Statistics, Unopened,
    };
    use sniffer_engine::lock::Recovered;

    use sniffer_engine::datagram::{Datagram, Direction, Ports, Unread};
    use sniffer_engine::message::Message;
    use sniffer_engine::npcap::NpcapProblem;
    use sniffer_engine::processes::{Endpoint, Process, ProcessName, Reading};
    use sniffer_engine::service::Stopped;
    use sniffer_engine::session::{EveryAddressUnlisted, Numbers, Owner, Owners};
    use sniffer_engine::sniffer::{Need, Parts, Readiness, SessionParts, Sniffer, Why};

    use super::{STATISTICS_INTERVAL, Watcher, follow, show, stopped};
    use crate::command::CommandFailure;
    use crate::command::tests::{
        Outcome, now, run_creating, run_creating_with, run_without_engine,
    };
    use crate::test_support::{CLASSED_PEERS, classes_analysed, column, recording_of};

    use sniffer_engine::test_support::{INTERNET_PEER, ManualClock, PATIENCE, waiting_for};
    pub(crate) use sniffer_engine::test_support::{WI_FI_ID, hotspot, wi_fi};

    pub(crate) const THIS_COMPUTER: &str = "No console adapter, so Sniffer captures this PC's own traffic. Turn on Mobile Hotspot or Internet Connection Sharing in Windows for a console.\n";

    static IS_INTERRUPTED: AtomicBool = AtomicBool::new(false);

    fn is_interrupted() -> bool {
        IS_INTERRUPTED.load(Ordering::Acquire)
    }

    pub(crate) use sniffer_engine::test_support::{Opening, Scratch, TestCapture};

    fn adapters(computer: impl Fn() -> TestCapture + Send + 'static) -> Outcome {
        run_creating(
            &["adapters"],
            move || crate::test_support::engine(computer()).parts(),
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
             {D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}  Intel(R) Wi-Fi 6 AX201 160MHz              192.168.1.17/24\n\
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
                "ID                                      Name                           IPv4 addresses   Automatic\n\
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
            Err(ListFailure::Npcap(NpcapError::Said(Message::new(problem))));
        computer
    }

    #[test]
    fn fails_when_windows_cannot_list_the_adapters() {
        let outcome = adapters(|| with_adapter_problem("PacketGetAdapterNames failed"));
        assert_eq!(outcome.code, 1);
        assert_eq!(
            outcome.output,
            "Npcap 1.86, captures as a standard user\n\
             Sniffer couldn't list the network adapters: libpcap error: PacketGetAdapterNames failed\n\
             Stopped\n0 peers\n"
        );
    }

    fn status(arguments: &[&str], computer: impl Fn() -> TestCapture + Send + 'static) -> Outcome {
        let arguments: Vec<&str> = ["status"].iter().chain(arguments).copied().collect();
        run_creating(
            &arguments,
            move || crate::test_support::engine(computer()).parts(),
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
            move || crate::test_support::engine(computer()).parts(),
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
        assert!(matches!(
            lines.recv_timeout(PATIENCE),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        ));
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
                 Country  City     Address         Network               Sent             Sent rate           Received        Received rate       Rate factor  Last packet    Type                   Owner     Organization  Label  Seen before  Note  Session     Stayed\n\
                 US       Unknown  74.125.250.129  Google LLC (AS15169)  384 B, 1 packet  0 packets/s, 0 B/s  0 B, 0 packets  0 packets/s, 0 B/s  Unknown      2 minutes ago  Unknown (provisional)  Unlisted  Unknown              Never              Unmeasured  Unknown\n"
            )
        );
        assert_eq!(outcome.errors, "");
    }

    fn running_cs2(capture: TestCapture) -> TestCapture {
        *capture.shared.processes.lock().recovered() = Ok(Reading {
            processes: vec![Process {
                id: 7_120,
                name: ProcessName::new("cs2.exe").expect("a process name"),
            }],
            endpoints: vec![Endpoint {
                address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                port: 6672,
                process: 7_120,
            }],
        });
        capture
    }

    #[test]
    fn names_the_process_beside_each_peer_and_watches_only_the_one_you_name() {
        let outcome = watch(&["--for", "1", "--process", "CS2"], || {
            running_cs2(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(vec![datagram(INTERNET_PEER, Direction::Sent, 384)]),
            ))
        });
        assert_eq!(outcome.code, 0);
        assert_eq!(
            last_frame(&outcome.output),
            format!(
                "{STANDARD_LINE}{WI_FI_LINE}{THIS_COMPUTER}Watching only CS2's traffic\nCapturing, run 1\n1 peer\n\
                 Your line: 14 ms delay, 0.0 ms jitter, no echoes lost, to 1.1.1.1\n\
                 Country  City     Address         Network               Sent             Sent rate           Received        Received rate       Rate factor  Last packet    Type                   Owner     Organization  Label  Seen before  Note  Session     Stayed   Process\n\
                 US       Unknown  74.125.250.129  Google LLC (AS15169)  384 B, 1 packet  0 packets/s, 0 B/s  0 B, 0 packets  0 packets/s, 0 B/s  Unknown      2 minutes ago  Unknown (provisional)  Unlisted  Unknown              Never              Unmeasured  Unknown  cs2.exe\n"
            )
        );
        let refused = watch(&["--for", "1", "--process", " "], || {
            TestCapture::with(vec![wi_fi()], Opening::Panics)
        });
        assert_eq!(refused.code, 2);
        assert!(
            refused.errors.starts_with(
                "--process takes a process name, such as cs2.exe.\nUsage: sniffer watch"
            ),
            "{}",
            refused.errors
        );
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
                 Country  City     Address         Network               Sent             Sent rate           Received          Received rate       Rate factor  Last packet    Type                   Owner     Organization  Label  Seen before  Note  Session     Stayed\n\
                 US       Unknown  74.125.250.129  Google LLC (AS15169)  480 B, 1 packet  0 packets/s, 0 B/s  1.2 kB, 1 packet  0 packets/s, 0 B/s  Unknown      2 minutes ago  Unknown (provisional)  Unlisted  Unknown              Never              Unmeasured  Unknown\n\
                 Unknown  Unknown  198.51.100.7    Unknown               100 B, 1 packet  0 packets/s, 0 B/s  0 B, 0 packets    0 packets/s, 0 B/s  Unknown      2 minutes ago  Local, IANA            Unlisted  Unknown              Never              Unmeasured  Unknown\n"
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

    fn arp_claim(address: [u8; 4], hardware: [u8; 6]) -> CaptureEvent {
        CaptureEvent::Arp(Claim {
            address: Ipv4Addr::from(address),
            hardware,
        })
    }

    const ROUTER: [u8; 4] = [192, 168, 137, 1];
    const PHONE: [u8; 4] = [192, 168, 137, 31];
    const ROUTER_HARDWARE: [u8; 6] = [0x2c, 0x30, 0x33, 0x01, 0x02, 0x03];
    const PHONE_HARDWARE: [u8; 6] = [0xb2, 0xe8, 0x59, 0x76, 0x0c, 0x90];

    #[test]
    fn warns_once_of_each_arp_spoofing_case_with_both_addresses() {
        let outcome = watch(&["--for", "1"], || {
            TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(vec![
                    arp_claim(ROUTER, ROUTER_HARDWARE),
                    arp_claim(PHONE, PHONE_HARDWARE),
                    arp_claim(ROUTER, PHONE_HARDWARE),
                    arp_claim(ROUTER, PHONE_HARDWARE),
                    arp_claim(ROUTER, PHONE_HARDWARE),
                ]),
            )
        });
        assert_eq!(outcome.code, 0);
        let spoofing = "Someone on this network may be ARP spoofing. Sniffer only listens and changed nothing.";
        assert_eq!(
            outcome
                .output
                .lines()
                .filter(|line| line.starts_with("Warning: "))
                .collect::<Vec<_>>(),
            [
                format!(
                    "Warning: 192.168.137.1 was at 2C:30:33:01:02:03 and now answers from B2:E8:59:76:0C:90. {spoofing}"
                ),
                format!(
                    "Warning: B2:E8:59:76:0C:90 claimed 192.168.137.31 and now also claims 192.168.137.1. {spoofing}"
                ),
            ]
        );
    }

    #[test]
    fn warns_of_nothing_when_each_address_keeps_its_hardware_address() {
        let outcome = watch(&["--for", "1"], || {
            TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(vec![
                    arp_claim(ROUTER, ROUTER_HARDWARE),
                    arp_claim(PHONE, PHONE_HARDWARE),
                    arp_claim(ROUTER, ROUTER_HARDWARE),
                    arp_claim(PHONE, PHONE_HARDWARE),
                ]),
            )
        });
        assert_eq!(outcome.code, 0);
        assert!(!outcome.output.contains("Warning"), "{}", outcome.output);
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

    fn report(scratch: &Scratch, name: &str, text: &str) -> PathBuf {
        let path = scratch.path().join(name);
        fs::write(&path, text).expect("the report is written");
        path
    }

    #[test]
    fn shows_each_peers_session_kind_and_state_with_a_report() {
        let scratch = Scratch::new();
        let path = report(&scratch, "measured.md", REPORT);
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
                 Country  City     Address         Network               Sent              Sent rate           Received          Received rate       Rate factor  Last packet    Type                   Owner     Organization  Label  Seen before  Note  Session              Stayed\n\
                 US       Unknown  74.125.250.129  Google LLC (AS15169)  200 B, 2 packets  0 packets/s, 0 B/s  200 B, 2 packets  0 packets/s, 0 B/s  Unknown      2 minutes ago  Unknown (provisional)  Unlisted  Unknown              Never              Player, active       0 seconds\n\
                 Unknown  Unknown  198.51.100.7    Unknown               100 B, 1 packet   0 packets/s, 0 B/s  0 B, 0 packets    0 packets/s, 0 B/s  Unknown      2 minutes ago  Local, IANA            Unlisted  Unknown              Never              Unconfirmed, active  0 seconds\n"
            )
        );
    }

    fn datagram_at(remote: Ipv4Addr, direction: Direction, seconds: u64) -> CaptureEvent {
        CaptureEvent::Datagram(Datagram {
            ports: Ports {
                local: 6672,
                remote: 6672,
            },
            direction,
            bytes: 100,
            time: now() - Duration::from_secs(120) + Duration::from_secs(seconds),
            ..Datagram::sample(remote.into())
        })
    }

    #[test]
    fn names_a_company_server_a_service_and_one_that_streams_a_relay_with_a_report() {
        let scratch = Scratch::new();
        let path = report(&scratch, "measured.md", REPORT);
        let service = Ipv4Addr::new(104, 255, 104, 10);
        let relay = Ipv4Addr::new(185, 56, 64, 1);
        let party_host = Ipv4Addr::new(51, 137, 137, 111);
        let player = INTERNET_PEER;
        let outcome = watch(
            &["--for", "1", "--numbers", &path.to_string_lossy()],
            move || {
                let mut events = vec![
                    datagram_at(service, Direction::Sent, 0),
                    datagram_at(service, Direction::Received, 0),
                    datagram_at(party_host, Direction::Sent, 0),
                    datagram_at(party_host, Direction::Received, 0),
                ];
                for second in 0..=6 {
                    events.push(datagram_at(relay, Direction::Sent, second));
                    events.push(datagram_at(relay, Direction::Received, second));
                }
                for second in 0..2 {
                    events.push(datagram_at(player, Direction::Sent, second));
                    events.push(datagram_at(player, Direction::Received, second));
                }
                TestCapture::with(vec![wi_fi()], Opening::Delivers(events))
            },
        );
        fs::remove_file(&path).expect("the report is removed");
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        let frame = last_frame(&outcome.output);
        for (address, session) in [
            (service, "Service, active"),
            (party_host, "Service, active"),
            (relay, "Relay, active"),
            (player, "Player, active"),
        ] {
            let row = frame
                .lines()
                .find(|line| line.contains(&format!("{address} ")))
                .expect("a row for the address");
            assert!(row.contains(session), "{address}: {row}");
        }
    }

    #[test]
    fn watch_gives_each_peer_the_class_analyse_gives_for_the_same_packets() {
        let text = recording_of(&CLASSED_PEERS);
        let by_analyse = classes_analysed(&text);
        assert_eq!(by_analyse.len(), CLASSED_PEERS.len(), "{by_analyse:?}");
        let events: Vec<CaptureEvent> =
            sniffer_engine::recording::entries(std::io::Cursor::new(text))
                .filter_map(|entry| match entry {
                    Ok(sniffer_engine::recording::Entry::Datagram(datagram)) => {
                        Some(CaptureEvent::Datagram(datagram))
                    }
                    _ => None,
                })
                .collect();
        let scratch = Scratch::new();
        let path = report(&scratch, "measured.md", REPORT);
        let watched = watch(
            &["--for", "1", "--numbers", &path.to_string_lossy()],
            move || TestCapture::with(vec![wi_fi()], Opening::Delivers(events.clone())),
        );
        assert_eq!(watched.code, 0, "{}", watched.errors);
        let frame = last_frame(&watched.output);
        let owners = column(frame, "Owner");
        let by_watch: Vec<(String, String)> = column(frame, "Address")
            .into_iter()
            .zip(owners.iter().cloned())
            .collect();
        assert_eq!(by_watch, by_analyse, "{frame}");
        for (owner, session) in owners.iter().zip(column(frame, "Session")) {
            let expected = if owner == "Unlisted" {
                "Player"
            } else {
                "Service"
            };
            assert!(session.starts_with(expected), "{owner}: {session}");
        }
    }

    #[test]
    fn refuses_a_report_it_cannot_read_or_trust() {
        let missing = Scratch::new().path().join("no-such-report.md");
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
        let scratch = Scratch::new();
        let path = report(
            &scratch,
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
        let scratch = Scratch::new();
        let path = report(
            &scratch,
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
        let scratch = Scratch::new();
        let recording = scratch.path().join("zero.recording");
        let numbers = scratch.path().join("zero.numbers");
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
                crate::test_support::engine(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(Vec::new()),
                ))
                .pinging(crate::test_support::UnpluggedPinger)
                .parts()
            },
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        let frame = last_frame(&outcome.output);
        assert!(frame.contains("Your line: no answer yet, "), "{frame}");
        assert!(frame.contains(" lost, to 1.1.1.1\n"), "{frame}");
    }

    struct HeldPinger(Mutex<Receiver<()>>);

    impl sniffer_engine::line::Pinger for HeldPinger {
        fn echo(
            &self,
            target: IpAddr,
            _timeout: Duration,
            _hop_limit: Option<u8>,
        ) -> sniffer_engine::line::Reply {
            let _ =
                sniffer_engine::test_support::waiting_outside(|| self.0.lock().recovered().recv());
            sniffer_engine::test_support::reply_after(target, Some(Duration::from_millis(14)))
        }
    }

    fn held_until_settling() -> (HeldPinger, impl Fn() -> bool + Send + Sync + 'static) {
        let (release, released) = std::sync::mpsc::channel();
        let release = Mutex::new(Some(release));
        let is_interrupted = move || {
            if waiting_for() == Some(Need::Settled(None))
                && let Some(release) = release.lock().recovered().take()
            {
                let _ = release.send(());
            }
            false
        };
        (HeldPinger(Mutex::new(released)), is_interrupted)
    }

    #[test]
    fn waits_for_the_lines_first_echo_before_a_failed_captures_frame() {
        let (pinger, is_interrupted) = held_until_settling();
        let pinger = Mutex::new(Some(pinger));
        let outcome = run_creating_with(
            &["watch", "--for", "0"],
            move || {
                crate::test_support::engine(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Fails(CaptureFailure::Npcap(NpcapError::Said(Message::new(
                        "The adapter refused Npcap",
                    )))),
                ))
                .pinging(pinger.lock().recovered().take().expect("one engine"))
                .parts()
            },
            "",
            crate::recording::create,
            crate::recording::link,
            is_interrupted,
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
                assert!(
                    crate::test_support::until(self.sniffer, |capture| capture
                        .state
                        .failure()
                        .is_some()),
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
            crate::test_support::engine(TestCapture::with(
                vec![wi_fi()],
                Opening::DeliversWhen(
                    Arc::new(Mutex::new(released)),
                    vec![CaptureEvent::Ended(CaptureEnd::Failed(
                        CaptureFailure::Npcap(NpcapError::Said(Message::new(
                            "The adapter refused Npcap",
                        ))),
                    ))],
                ),
            ))
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        let host = crate::test_support::host();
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
            None,
            None,
        );
        assert_eq!(followed, Err(CommandFailure::Reported));
        let text =
            String::from_utf8(std::mem::take(&mut output.written)).expect("the output is text");
        drop(output);
        assert_eq!(sniffer.stop(), Ok(()));
        assert!(
            last_frame(&text).contains("Stopped, run 1: libpcap error: The adapter refused Npcap"),
            "{text}"
        );
    }

    #[test]
    fn waits_for_the_lines_first_echo_before_the_first_frame() {
        let (pinger, is_interrupted) = held_until_settling();
        let pinger = Mutex::new(Some(pinger));
        let outcome = run_creating_with(
            &["watch", "--for", "0"],
            move || {
                crate::test_support::engine(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(Vec::new()),
                ))
                .pinging(pinger.lock().recovered().take().expect("one engine"))
                .parts()
            },
            "",
            crate::recording::create,
            crate::recording::link,
            is_interrupted,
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
             Usage: sniffer watch [--adapter ID] [--for N] [--numbers REPORT] [--save FILE] [--process NAME]\n"
        );
    }

    #[test]
    fn refuses_an_option_watch_does_not_take() {
        let outcome = run_without_engine(&["watch", "--hide-address", "1.2.3.4"]);
        assert_eq!(outcome.code, 2);
        assert_eq!(
            outcome.errors,
            "Unknown option --hide-address.\n\
             Usage: sniffer watch [--adapter ID] [--for N] [--numbers REPORT] [--save FILE] [--process NAME]\n"
        );
    }

    #[test]
    fn saves_the_shown_rows_as_csv_in_the_frames_order() {
        let scratch = Scratch::new();
        let path = scratch.path().join("table.csv");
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
        let scratch = Scratch::new();
        let path = scratch.path().join("table.json");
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
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        let saved = saved.expect("the table is saved");
        assert!(saved.starts_with("[{"), "{saved}");
        assert!(saved.contains("\"address\":\"74.125.250.129\""), "{saved}");
        assert!(saved.ends_with("}]"), "{saved}");
    }

    #[test]
    fn says_when_it_cannot_save_the_table() {
        let scratch = Scratch::new();
        let path = scratch.path().join("blocked.csv");
        fs::create_dir(&path).expect("a folder where the file goes");
        let outcome = watch(&["--for", "0", "--save", &path.to_string_lossy()], || {
            TestCapture::with(vec![wi_fi()], Opening::Delivers(Vec::new()))
        });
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

    struct Releasing<'a> {
        written: Vec<u8>,
        sniffer: &'a Sniffer,
        release: Option<Sender<()>>,
    }

    impl Write for Releasing<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(bytes);
            if let Some(release) = self.release.take() {
                let _ = release.send(());
                assert!(
                    crate::test_support::until(self.sniffer, |capture| capture.peer_count == 1),
                    "the packet is heard before the next frame"
                );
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
            crate::test_support::engine(TestCapture::with(
                vec![wi_fi()],
                Opening::DeliversWhen(
                    Arc::new(Mutex::new(released)),
                    vec![datagram(INTERNET_PEER, Direction::Sent, 384)],
                ),
            ))
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        let host = crate::test_support::host();
        let mut output = Releasing {
            written: Vec::new(),
            sniffer: &sniffer,
            release: Some(release),
        };
        let scratch = Scratch::new();
        let path = scratch.path().join("changes.csv");
        let mut save = crate::export::Save::new(&path.to_string_lossy()).expect("a CSV save");
        let followed = follow(
            &sniffer,
            Some(&Choice::Automatic),
            Some(Duration::from_secs(2)),
            &mut output,
            &host,
            Some(&mut save),
            None,
        );
        assert_eq!(followed, Ok(()), "{followed:?}");
        assert_eq!(output.flush().map_err(|error| error.kind()), Ok(()));
        let written = std::mem::take(&mut output.written);
        drop(output);
        assert_eq!(sniffer.stop(), Ok(()));
        let text = String::from_utf8(written).expect("the output is text");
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
        assert!(
            saved.contains("74.125.250.129"),
            "the second frame replaced the empty table: {saved}"
        );
        assert_eq!(saved.lines().count(), 2, "{saved}");
    }

    #[test]
    fn prints_a_frame_when_a_peers_rate_falls_to_zero() {
        let (release, released) = std::sync::mpsc::channel();
        let clock = ManualClock::stepped_by_waits();
        let base = clock.start();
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
            crate::test_support::engine(TestCapture::with(
                vec![wi_fi()],
                Opening::DeliversWhen(
                    Arc::new(Mutex::new(released)),
                    vec![CaptureEvent::Datagram(packet)],
                ),
            ))
            .on(&clock)
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        let host = crate::test_support::host();
        let mut output = Releasing {
            written: Vec::new(),
            sniffer: &sniffer,
            release: Some(release),
        };
        let followed = follow(
            &sniffer,
            Some(&Choice::Automatic),
            Some(Duration::from_secs(3)),
            &mut output,
            &host,
            None,
            None,
        );
        assert_eq!(followed, Ok(()), "{followed:?}");
        assert_eq!(output.flush().map_err(|error| error.kind()), Ok(()));
        let written = std::mem::take(&mut output.written);
        drop(output);
        assert_eq!(sniffer.stop(), Ok(()));
        let text = String::from_utf8(written).expect("the output is text");
        let frames: Vec<&str> = text.split("\n\n").collect();
        assert_eq!(frames.len(), 3, "{text}");
        assert!(frames[1].contains("1 packet/s, 384 B/s"), "{text}");
        assert!(frames[2].contains("0 packets/s, 0 B/s"), "{text}");
    }

    struct Delivering<'a> {
        written: Vec<u8>,
        sniffer: &'a Sniffer,
        release: Option<Sender<()>>,
    }

    impl Write for Delivering<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.written.extend_from_slice(bytes);
            if let Some(release) = self.release.take() {
                let _ = release.send(());
                assert!(
                    crate::test_support::until(self.sniffer, |capture| capture.peer_count == 1),
                    "the packet is heard before the frame is written"
                );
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
            crate::test_support::engine(TestCapture::with(
                vec![wi_fi()],
                Opening::DeliversWhen(
                    Arc::new(Mutex::new(released)),
                    vec![datagram(INTERNET_PEER, Direction::Sent, 384)],
                ),
            ))
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        let host = crate::test_support::host();
        let mut output = Delivering {
            written: Vec::new(),
            sniffer: &sniffer,
            release: Some(release),
        };
        let followed = follow(
            &sniffer,
            Some(&Choice::Automatic),
            Some(STATISTICS_INTERVAL / 2),
            &mut output,
            &host,
            None,
            None,
        );
        assert_eq!(followed, Ok(()), "{followed:?}");
        let text =
            String::from_utf8(std::mem::take(&mut output.written)).expect("the output is text");
        drop(output);
        assert_eq!(sniffer.stop(), Ok(()));
        let frames: Vec<&str> = text.split("\n\n").collect();
        assert_eq!(frames.len(), 2, "{text}");
        assert!(frames[0].contains("\n0 peers\n"), "{text}");
        assert!(frames[1].contains("\n1 peer\n"), "{text}");
    }

    #[test]
    fn prints_one_frame_when_the_duration_is_zero_and_a_datagram_lands_after_the_first_frame() {
        let (release, released) = std::sync::mpsc::channel();
        let sniffer = Sniffer::assemble(
            crate::test_support::engine(TestCapture::with(
                vec![wi_fi()],
                Opening::DeliversWhen(
                    Arc::new(Mutex::new(released)),
                    vec![datagram(INTERNET_PEER, Direction::Sent, 384)],
                ),
            ))
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        let host = crate::test_support::host();
        let mut output = Delivering {
            written: Vec::new(),
            sniffer: &sniffer,
            release: Some(release),
        };
        let followed = follow(
            &sniffer,
            Some(&Choice::Automatic),
            Some(Duration::ZERO),
            &mut output,
            &host,
            None,
            None,
        );
        assert_eq!(followed, Ok(()), "{followed:?}");
        let text =
            String::from_utf8(std::mem::take(&mut output.written)).expect("the output is text");
        drop(output);
        assert_eq!(sniffer.stop(), Ok(()));
        let frames: Vec<&str> = text.split("\n\n").collect();
        assert_eq!(frames.len(), 1, "{text}");
        assert!(frames[0].contains("\n0 peers\n"), "{text}");
    }

    struct Timed<'a> {
        frames: Vec<Instant>,
        sniffer: &'a Sniffer,
        release: Option<Sender<()>>,
    }

    impl Write for Timed<'_> {
        fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
            unreachable!("frames arrive whole")
        }

        fn write_all(&mut self, _bytes: &[u8]) -> std::io::Result<()> {
            self.frames.push(self.sniffer.now().instant);
            if let Some(release) = self.release.take() {
                let _ = release.send(());
                assert!(
                    crate::test_support::until(self.sniffer, |capture| capture.peer_count == 1),
                    "the packet is heard before the next frame"
                );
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
            crate::test_support::engine(TestCapture::with(
                vec![wi_fi()],
                Opening::DeliversWhen(
                    Arc::new(Mutex::new(released)),
                    vec![datagram(INTERNET_PEER, Direction::Sent, 384)],
                ),
            ))
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        let host = crate::test_support::host();
        let mut output = Timed {
            frames: Vec::new(),
            sniffer: &sniffer,
            release: Some(release),
        };
        let followed = follow(
            &sniffer,
            Some(&Choice::Automatic),
            Some(Duration::from_secs(2)),
            &mut output,
            &host,
            None,
            None,
        );
        assert_eq!(followed, Ok(()), "{followed:?}");
        let frames = std::mem::take(&mut output.frames);
        drop(output);
        assert_eq!(sniffer.stop(), Ok(()));
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[1].duration_since(frames[0]), STATISTICS_INTERVAL);
    }

    #[test]
    fn follows_the_choice_the_engine_already_has() {
        let sniffer = Sniffer::assemble(
            crate::test_support::engine(TestCapture::with(
                vec![hotspot(), wi_fi()],
                Opening::Delivers(Vec::new()),
            ))
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        assert!(sniffer.choose(Choice::Chosen(AdapterId::of(WI_FI_ID))));
        let host = crate::test_support::host();
        let mut output = Vec::new();
        let outcome = follow(
            &sniffer,
            None,
            Some(Duration::ZERO),
            &mut output,
            &host,
            None,
            None,
        );
        assert_eq!(outcome, Ok(()));
        let output = String::from_utf8(output).expect("the output is text");
        assert!(
            output.contains("Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, Your choice"),
            "{output}"
        );
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn follow_takes_its_deadline_from_the_clock_it_is_given() {
        let clock = ManualClock::stepped_by_waits();
        let sniffer = Sniffer::assemble(
            crate::test_support::engine(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(Vec::new()),
            ))
            .on(&clock)
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        let host = crate::test_support::host();
        let mut output = Vec::new();
        let started = clock.now().instant;
        let outcome = follow(
            &sniffer,
            None,
            Some(Duration::from_secs(2)),
            &mut output,
            &host,
            None,
            None,
        );
        assert_eq!(outcome, Ok(()));
        assert_eq!(
            clock.now().instant.saturating_duration_since(started),
            Duration::from_secs(2)
        );
        assert_eq!(sniffer.stop(), Ok(()));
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
                "{STANDARD_LINE}Sniffer couldn't list the network adapters: libpcap error: PacketGetAdapterNames failed\nStopped\n0 peers\n"
            )
        );
    }

    #[test]
    fn pauses_when_the_adapter_goes_away() {
        let outcome = watch(&["--for", "1"], || {
            TestCapture::with(vec![wi_fi()], Opening::Lists(Vec::new()))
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
            TestCapture::with(vec![wi_fi(), hotspot()], Opening::Lists(vec![hotspot()]))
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
                Opening::Fails(CaptureFailure::Npcap(NpcapError::Said(Message::new(
                    "The adapter refused Npcap",
                )))),
            )
        });
        assert_eq!(outcome.code, 1);
        let last = last_frame(&outcome.output);
        assert!(
            last.contains(&format!(
                "{STANDARD_LINE}{WI_FI_LINE}{THIS_COMPUTER}Stopped, run 1: libpcap error: The adapter refused Npcap\n0 peers\n"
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
                assert!(
                    crate::test_support::until(self.sniffer, |capture| capture.peer_count == 1),
                    "the peer is heard before the resume"
                );
                *self.computer.shared.refusal.lock().recovered() =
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
            Sniffer::assemble(crate::test_support::engine(computer.clone()).parts(), None)
                .expect("the Sniffer starts");
        let parts = || -> Parts { unreachable!("the Sniffer is already assembled") };
        let typed = crate::test_support::TypedLines::new("pause\nresume\n");
        let is_interrupted_once_read = || {
            typed.wait_once_taken();
            false
        };
        let host = crate::test_support::host()
            .assembling(&parts)
            .typing(&typed.typed)
            .interrupted_by(&is_interrupted_once_read);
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
        assert_eq!(sniffer.capture().peer_count, 1);
        let document = include_str!("../../../docs/concepts/capture.md");
        assert!(
            document.contains(
                "A reopen that Npcap refuses ends `sniffer watch` and `sniffer record` with the reason in the last frame's `Stopped, run N:` line, and the peers stay in history."
            ),
            "capture.md does not say what watch does on a refused reopen"
        );
        assert_eq!(sniffer.stop(), Ok(()));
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
            crate::test_support::engine(TestCapture {
                should_panic_on_detection: true,
                gate: Some(Arc::new(Mutex::new(gate))),
                ..TestCapture::with(vec![wi_fi()], Opening::Panics).unchecked()
            })
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        drop(release);
        assert_eq!(
            crate::waiting::answer(sniffer.ready(
                &[Need::Settled(None)],
                None,
                &crate::test_support::is_never_interrupted
            )),
            Err(CommandFailure::Unable(
                "Sniffer's capturing service stopped: this PC's Npcap check fails".to_owned()
            ))
        );
    }

    #[test]
    fn reports_the_service_that_died_with_its_cause() {
        let (release, gate) = std::sync::mpsc::channel();
        let sniffer = Sniffer::assemble(
            crate::test_support::engine(TestCapture {
                should_panic_on_detection: true,
                gate: Some(Arc::new(Mutex::new(gate))),
                ..TestCapture::with(vec![wi_fi()], Opening::Panics).unchecked()
            })
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        drop(release);
        let readiness = sniffer.ready(
            &[Need::Settled(None)],
            None,
            &crate::test_support::is_never_interrupted,
        );
        assert!(
            matches!(
                readiness,
                Readiness::Stopped(Why::Service(Stopped { ref thread, .. })) if thread == "capturing"
            ),
            "{readiness:?}"
        );
        assert_eq!(
            stopped(&sniffer).err(),
            Some(CommandFailure::Unable(
                "Sniffer's capturing service stopped: this PC's Npcap check fails".to_owned()
            ))
        );
    }

    fn start(sniffer: &Sniffer) -> Readiness {
        sniffer.ready(
            &[Need::Started(Some(Choice::Automatic))],
            None,
            &crate::test_support::is_never_interrupted,
        )
    }

    struct GatedOwners {
        reached: Mutex<Option<Sender<()>>>,
        release: Mutex<Option<Receiver<()>>>,
    }

    impl Owners for GatedOwners {
        fn owner(&self, _address: IpAddr) -> Owner {
            if let Some(reached) = self.reached.lock().recovered().take() {
                let _ = reached.send(());
            }
            if let Some(release) = self.release.lock().recovered().take() {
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
            crate::test_support::engine(TestCapture::with(
                vec![wi_fi()],
                Opening::DeliversWhen(
                    Arc::new(Mutex::new(opening_gate)),
                    vec![datagram(INTERNET_PEER, Direction::Sent, 100)],
                ),
            ))
            .parts(),
            Some(SessionParts {
                numbers,
                owners: Box::new(owners),
            }),
        )
        .expect("the Sniffer starts");
        assert_eq!(start(&sniffer), Readiness::Ready);
        opening_release.send(()).expect("the capture delivers");
        owner_reached
            .recv_timeout(PATIENCE)
            .expect("the session records the datagram");
        assert_eq!(
            sniffer.ready(
                &[Need::Settled(None)],
                Some(sniffer.now().instant),
                &crate::test_support::is_never_interrupted
            ),
            Readiness::Late(Need::Settled(None)),
            "the capture settled before the session saw the feed"
        );
        owner_release.send(()).expect("the session records");
        assert_eq!(
            sniffer.ready(
                &[Need::Settled(None)],
                None,
                &crate::test_support::is_never_interrupted
            ),
            Readiness::Ready,
            "the capture did not settle after the session saw the feed"
        );
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn settle_keeps_its_place_when_the_capture_starts_again() {
        let numbers = Numbers::read(REPORT).expect("the report reads");
        let sniffer = Sniffer::assemble(
            crate::test_support::engine(TestCapture::with(vec![wi_fi()], Opening::Holds)).parts(),
            Some(SessionParts {
                numbers,
                owners: Box::new(EveryAddressUnlisted),
            }),
        )
        .expect("the Sniffer starts");
        assert_eq!(start(&sniffer), Readiness::Ready);
        assert_eq!(
            sniffer.ready(
                &[Need::Started(None)],
                None,
                &crate::test_support::is_never_interrupted
            ),
            Readiness::Ready
        );
        assert_eq!(
            sniffer.ready(
                &[Need::Settled(None)],
                None,
                &crate::test_support::is_never_interrupted
            ),
            Readiness::Ready,
            "the capture kept waiting after a new run restarted the session"
        );
        assert_eq!(sniffer.stop(), Ok(()));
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
            crate::test_support::engine(TestCapture::with(
                vec![wi_fi()],
                Opening::DeliversWhen(
                    Arc::new(Mutex::new(opening_gate)),
                    vec![datagram(INTERNET_PEER, Direction::Sent, 100)],
                ),
            ))
            .parts(),
            Some(SessionParts {
                numbers,
                owners: Box::new(owners),
            }),
        )
        .expect("the Sniffer starts");
        assert_eq!(start(&sniffer), Readiness::Ready);
        opening_release.send(()).expect("the capture delivers");
        owner_reached
            .recv_timeout(PATIENCE)
            .expect("the session records the datagram");
        let is_interrupted = || true;
        let host = crate::test_support::host().interrupted_by(&is_interrupted);
        sniffer.doorbell().ring();
        let mut output = Vec::new();
        assert_eq!(
            show(
                &sniffer,
                &mut Watcher::default(),
                &mut output,
                &host,
                None,
                None,
                None,
            )
            .err(),
            Some(CommandFailure::Reported)
        );
        assert!(output.is_empty());
        owner_release.send(()).expect("the session records");
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn refuses_a_duration_that_is_not_whole_seconds() {
        let never = || TestCapture::with(Vec::new(), Opening::Panics);
        let outcome = watch(&["--for", "1.5"], never);
        assert_eq!(outcome.code, 2);
        assert_eq!(
            outcome.errors,
            "--for takes a whole number of seconds, not 1.5.\nUsage: sniffer watch [--adapter ID] [--for N] [--numbers REPORT] [--save FILE] [--process NAME]\n"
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
            "--for takes a number of seconds Sniffer can wait, not 18446744073709551615.\nUsage: sniffer watch [--adapter ID] [--for N] [--numbers REPORT] [--save FILE] [--process NAME]\n"
        );
    }

    #[test]
    fn watch_ends_normally_when_the_console_asks_it_to_stop() {
        IS_INTERRUPTED.store(false, Ordering::Release);
        let clock = ManualClock::stepped_by_waits();
        let sniffer = Sniffer::assemble(
            crate::test_support::engine(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(Vec::new()),
            ))
            .on(&clock)
            .parts(),
            None,
        )
        .expect("the Sniffer starts");
        let started = clock.now().instant;
        let host = crate::test_support::host().interrupted_by(&is_interrupted);
        let mut output = Stopping {
            written: Vec::new(),
        };
        let outcome = follow(
            &sniffer,
            None,
            Some(Duration::from_secs(10)),
            &mut output,
            &host,
            None,
            None,
        );
        assert_eq!(outcome, Ok(()));
        let written = String::from_utf8(output.written).expect("the output is text");
        assert!(written.contains("Capturing, run 1"), "{written}");
        assert!(clock.now().instant.saturating_duration_since(started) <= STATISTICS_INTERVAL);
        assert_eq!(sniffer.stop(), Ok(()));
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
}
