use std::fmt::Arguments;
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use std::{fs, io, mem};

use sniffer_engine::adapter::{Adapter, AdapterId, Choice, ListFailure};
use sniffer_engine::arp::Claim;
use sniffer_engine::capture::{
    Conclusion, Fault, NpcapError, Observation, STATISTICS_INTERVAL, Statistics, Unopened,
};
use sniffer_engine::lock::Recovered as _;

use sniffer_engine::datagram::{Datagram, Direction, Ports, Unread};
use sniffer_engine::message::Message;
use sniffer_engine::npcap::Defect;
use sniffer_engine::processes::{Endpoint, Process, ProcessName, Reading};
use sniffer_engine::service::Stopped;
use sniffer_engine::session::{EveryAddressUnlisted, Numbers, Owner, Owners};
use sniffer_engine::sniffer::{Need, Readiness, Sniffer, Why};
use sniffer_engine::watch::Watcher;

use super::follow::{Frames, Typed, follow, show, typed_lines};
use super::screen::Screen;
use super::stopped;
use crate::command::{CommandFailure, Format};
use crate::sightings::ColumnSet;
use crate::test_support::{
    self, CLASSED_PEERS, Outcome, TypedLines, UnpluggedPinger, classes_analysed, column, now,
    recording_of, run_creating, run_creating_with, run_without_engine,
};

use sniffer_engine::line::{self, Pinger};
use sniffer_engine::recording::{Entry, entries};
use sniffer_engine::test_support::{
    INTERNET_PEER, ManualClock, PATIENCE, after, before, reply_after, waiting_for, waiting_outside,
};

use crate::command::tests::reference;
use crate::export::Save;
use crate::test_support::{Opening, Scratch, TestCapture, WI_FI_ID, hotspot, wi_fi};
use crate::{recording, waiting};

pub(crate) const THIS_COMPUTER: &str = "No console adapter, so Sniffer captures this PC's own traffic. Turn on Mobile Hotspot or Internet Connection Sharing in Windows for a console.\n";

static IS_INTERRUPTED: AtomicBool = AtomicBool::new(false);

const NO_PICK: &str =
    "Automatic picks no adapter. No console adapter and no internet connection.\n";

const STANDARD_LINE: &str = "Npcap 1.86, captures as a standard user\n";
const WI_FI_LINE: &str = "Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, This PC, 192.168.1.0/24\n";

const ROUTER: [u8; 4] = [192, 168, 137, 1];
const PHONE: [u8; 4] = [192, 168, 137, 31];
const ROUTER_HARDWARE: [u8; 6] = [0x2C, 0x30, 0x33, 0x01, 0x02, 0x03];
const PHONE_HARDWARE: [u8; 6] = [0xB2, 0xE8, 0x59, 0x76, 0x0C, 0x90];

const REPORT: &str = "## Session numbers\n\n\
    - Recording: synthetic.recording, 60 s, 900 packets\n\
    - Goodbye size: 67 bytes, from 9 players' last packets from the console, of a test, the game's goodbye\n\
    - Sends before an answer: 8 packets, from 9 peers, of a test, before their first answer\n\
    - Stream gap: 1 s, from 9 gaps, of a test, relay\n\
    - Stream lasts: 5 s, from 9 bursts, of a test, relay\n\
    - Voice smallest: not measured, no party chat\n\
    - Voice largest: not measured, no party chat\n\
    - Relaying above: not measured, no peer relay\n";

struct Unreadable;

impl Read for Unreadable {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("the console is gone"))
    }
}

#[derive(Debug)]
struct HeldPinger(Mutex<Receiver<()>>);

impl Pinger for HeldPinger {
    fn echo(&self, target: IpAddr, _timeout: Duration, _hop_limit: Option<u8>) -> line::Reply {
        waiting_outside(|| self.0.lock().recovered().recv()).unwrap_or_default();
        reply_after(target, Some(Duration::from_millis(14)))
    }
}

struct FailureAfterTheFirstFrame<'sniffer> {
    written: Vec<u8>,
    sniffer: &'sniffer Sniffer,
    release: Option<Sender<()>>,
}

impl Write for FailureAfterTheFirstFrame<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.written.extend_from_slice(bytes);
        if let Some(release) = self.release.take() {
            release.send(()).unwrap_or_default();
            if !test_support::until(self.sniffer, |capture| capture.state.failure().is_some()) {
                return Err(io::Error::other(
                    "the failure is heard before the first frame is written",
                ));
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.written.flush()
    }
}

struct Releasing<'sniffer> {
    written: Vec<u8>,
    sniffer: &'sniffer Sniffer,
    release: Option<Sender<()>>,
}

impl Write for Releasing<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.written.extend_from_slice(bytes);
        if let Some(release) = self.release.take() {
            release.send(()).unwrap_or_default();
            if !test_support::until(self.sniffer, |capture| capture.peer_count == 1) {
                return Err(io::Error::other(
                    "the packet is heard before the next frame",
                ));
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.written.flush()
    }
}

struct Delivering<'sniffer> {
    written: Vec<u8>,
    sniffer: &'sniffer Sniffer,
    release: Option<Sender<()>>,
}

impl Write for Delivering<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.written.extend_from_slice(bytes);
        if let Some(release) = self.release.take() {
            release.send(()).unwrap_or_default();
            if !test_support::until(self.sniffer, |capture| capture.peer_count == 1) {
                return Err(io::Error::other(
                    "the packet is heard before the frame is written",
                ));
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.written.flush()
    }
}

struct Timed<'sniffer> {
    frames: Vec<Instant>,
    sniffer: &'sniffer Sniffer,
    release: Option<Sender<()>>,
}

impl Write for Timed<'_> {
    fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("frames arrive whole"))
    }

    fn write_all(&mut self, _bytes: &[u8]) -> io::Result<()> {
        self.frames.push(self.sniffer.now().instant);
        if let Some(release) = self.release.take() {
            release.send(()).unwrap_or_default();
            if !test_support::until(self.sniffer, |capture| capture.peer_count == 1) {
                return Err(io::Error::other(
                    "the packet is heard before the next frame",
                ));
            }
        }
        Ok(())
    }

    fn write_fmt(&mut self, arguments: Arguments<'_>) -> io::Result<()> {
        self.write_all(arguments.to_string().as_bytes())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ChannelLines {
    lines: Receiver<String>,
    asking: Sender<()>,
    pending: Cursor<Vec<u8>>,
}

impl BufRead for ChannelLines {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pending.position()
            >= u64::try_from(self.pending.get_ref().len()).unwrap_or(u64::MAX)
        {
            self.asking.send(()).unwrap_or_default();
            self.pending = Cursor::new(self.lines.recv().unwrap_or_default().into_bytes());
        }
        self.pending.fill_buf()
    }

    fn consume(&mut self, amount: usize) {
        self.pending.consume(amount);
    }
}

impl Read for ChannelLines {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let amount = self.fill_buf()?.read(bytes)?;
        self.consume(amount);
        Ok(amount)
    }
}

struct Pausing<'sniffer> {
    text: String,
    sniffer: &'sniffer Sniffer,
    clock: ManualClock,
    computer: TestCapture,
    lines: Sender<String>,
    asking: Receiver<()>,
    frames: Vec<(Instant, bool)>,
    is_done: &'sniffer AtomicBool,
    is_listening: bool,
}

impl Pausing<'_> {
    fn type_line(&mut self, line: &str) {
        if !self.is_listening {
            assert_eq!(self.asking.recv_timeout(PATIENCE), Ok(()));
            self.is_listening = true;
        }
        self.lines
            .send(line.to_owned())
            .expect("the command reads what you type");
        assert_eq!(self.asking.recv_timeout(PATIENCE), Ok(()));
    }

    fn hear_new_peer(&self, count: u8) {
        let heard = datagram(Ipv4Addr::new(81, 2, 69, count), Direction::Sent, 100);
        assert!(self.computer.has_delivered_to_latest(heard));
        assert!(test_support::until(self.sniffer, |capture| {
            capture.peer_count == usize::from(count)
        }));
    }
}

impl Write for Pausing<'_> {
    fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("frames arrive whole"))
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        let frame = String::from_utf8(bytes.to_vec()).map_err(io::Error::other)?;
        let is_paused = frame.contains("Paused by you");
        self.frames.push((self.clock.now().instant, is_paused));
        self.text.push_str(&frame);
        let count = self.frames.len();
        if is_paused {
            let _lost = self.computer.has_delivered(
                0,
                datagram(Ipv4Addr::new(198, 51, 100, 77), Direction::Sent, 100),
            );
            self.clock.advance(Duration::from_secs(20));
            self.type_line("resume\n");
        } else if count < 5 {
            self.hear_new_peer(u8::try_from(count).map_err(io::Error::other)?);
            if count == 4 {
                self.type_line("pause\n");
            }
        } else {
            self.hear_new_peer(u8::try_from(count.saturating_sub(1)).map_err(io::Error::other)?);
        }
        self.clock.advance(Duration::from_millis(30));
        if count == 11 {
            self.is_done.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn write_fmt(&mut self, arguments: Arguments<'_>) -> io::Result<()> {
        self.write_all(arguments.to_string().as_bytes())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct RefusingOnFirstFrame<'sniffer> {
    written: Vec<u8>,
    sniffer: &'sniffer Sniffer,
    computer: TestCapture,
    release: Option<Sender<()>>,
}

impl Write for RefusingOnFirstFrame<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(release) = self.release.take() {
            release.send(()).unwrap_or_default();
            if !test_support::until(self.sniffer, |capture| capture.peer_count == 1) {
                return Err(io::Error::other("the peer is heard before the resume"));
            }
            *self.computer.shared.refusal.lock().recovered() =
                Some(Unopened::Thread(Message::new("the adapter refused Npcap")));
        }
        self.written.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.written.flush()
    }
}

#[derive(Debug)]
struct GatedOwners {
    reached: Mutex<Option<Sender<()>>>,
    release: Mutex<Option<Receiver<()>>>,
}

impl Owners for GatedOwners {
    fn owner(&self, _address: IpAddr) -> Owner {
        if let Some(reached) = self.reached.lock().recovered().take() {
            reached.send(()).unwrap_or_default();
        }
        if let Some(release) = self.release.lock().recovered().take() {
            release.recv().unwrap_or_default();
        }
        Owner::Unlisted
    }
}

struct Stopping {
    written: Vec<u8>,
}

impl Write for Stopping {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        IS_INTERRUPTED.store(true, Ordering::Release);
        self.written.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn is_interrupted() -> bool {
    IS_INTERRUPTED.load(Ordering::Acquire)
}

fn adapters(computer: impl Fn() -> TestCapture + Send + 'static) -> Outcome {
    run_creating(
        &["adapters"],
        move || test_support::engine(computer()).parts(),
        "",
        recording::create,
    )
}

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
    let outcome =
        adapters(|| TestCapture::with(vec![wi_fi()], Opening::Panics).refusing(Defect::Missing));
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
    let full_arguments: Vec<&str> = ["status"].iter().chain(arguments).copied().collect();
    run_creating(
        &full_arguments,
        move || test_support::engine(computer()).parts(),
        "",
        recording::create,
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
        TestCapture::with(vec![wi_fi()], Opening::Panics).refusing(Defect::Broken)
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
        "Unknown option --for.\nUsage: sniffer status [--adapter ID] [--json]\n"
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
    let full_arguments: Vec<&str> = ["watch"].iter().chain(arguments).copied().collect();
    run_creating(
        &full_arguments,
        move || test_support::engine(computer()).parts(),
        typed,
        recording::create,
    )
}

#[test]
fn reads_pause_resume_and_notes_from_the_lines_you_type() {
    let lines = typed_lines(
        Box::new(Cursor::new("pause\n resume \nfriend left\n")),
        || {},
    );
    assert!(matches!(lines.recv_timeout(PATIENCE), Ok(Typed::Pause)));
    assert!(matches!(lines.recv_timeout(PATIENCE), Ok(Typed::Resume)));
    assert!(matches!(
        lines.recv_timeout(PATIENCE),
        Ok(Typed::Note(text)) if text == "friend left"
    ));
    let unreadable_lines = typed_lines(Box::new(BufReader::new(Unreadable)), || {});
    assert!(matches!(
        unreadable_lines.recv_timeout(PATIENCE),
        Err(RecvTimeoutError::Disconnected)
    ));
}

#[test]
fn keeps_reading_notes_after_a_line_that_is_not_text() {
    let lines = typed_lines(
        Box::new(Cursor::new(b"count 2\xff9\r\nfriend left\r\n".to_vec())),
        || {},
    );
    assert!(matches!(
        lines.recv_timeout(PATIENCE),
        Ok(Typed::Note(text)) if text == "count 2\u{fffd}9"
    ));
    assert!(matches!(
        lines.recv_timeout(PATIENCE),
        Ok(Typed::Note(text)) if text == "friend left"
    ));
}

#[test]
fn wakes_the_command_once_each_typed_line_is_waiting() {
    let (bell, heard) = mpsc::channel();
    let lines = typed_lines(Box::new(Cursor::new("pause\nresume\n")), move || {
        bell.send(()).unwrap_or_default();
    });
    assert_eq!(heard.recv_timeout(PATIENCE), Ok(()));
    assert!(matches!(lines.try_recv(), Ok(Typed::Pause)));
    assert_eq!(heard.recv_timeout(PATIENCE), Ok(()));
    assert!(matches!(lines.try_recv(), Ok(Typed::Resume)));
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

#[test]
fn watches_this_computers_own_traffic_when_no_console_adapter_exists() {
    let outcome = watch(&["--columns", "all", "--for", "1"], || {
        TestCapture::with(
            vec![wi_fi()],
            Opening::Delivers(vec![
                datagram(INTERNET_PEER, Direction::Sent, 384),
                Observation::Statistics(Statistics {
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
             Country  City     Address         Network               Sent             Sent rate           Received        Received rate       Rate factor  Last packet    Hops     Type                     Owner     Organization  Label  Seen before  Note  Session     Stayed\n\
             US       Unknown  74.125.250.129  Google LLC (AS15169)  384 B, 1 packet  0 packets/s, 0 B/s  0 B, 0 packets  0 packets/s, 0 B/s  Unknown      2 minutes ago  Unknown  Hosting, Google AS15169  Unlisted  Unknown              Never              Unmeasured  Unknown\n"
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
    let outcome = watch(
        &["--columns", "all", "--for", "1", "--process", "CS2"],
        || {
            running_cs2(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(vec![datagram(INTERNET_PEER, Direction::Sent, 384)]),
            ))
        },
    );
    assert_eq!(outcome.code, 0);
    assert_eq!(
        last_frame(&outcome.output),
        format!(
            "{STANDARD_LINE}{WI_FI_LINE}{THIS_COMPUTER}Watching only CS2's traffic\nCapturing, run 1\n1 peer\n\
             Your line: 14 ms delay, 0.0 ms jitter, no echoes lost, to 1.1.1.1\n\
             Country  City     Address         Network               Sent             Sent rate           Received        Received rate       Rate factor  Last packet    Hops     Type                     Owner     Organization  Label  Seen before  Note  Session     Stayed   Process\n\
             US       Unknown  74.125.250.129  Google LLC (AS15169)  384 B, 1 packet  0 packets/s, 0 B/s  0 B, 0 packets  0 packets/s, 0 B/s  Unknown      2 minutes ago  Unknown  Hosting, Google AS15169  Unlisted  Unknown              Never              Unmeasured  Unknown  cs2.exe\n"
        )
    );
    let refused = watch(&["--for", "1", "--process", " "], || {
        TestCapture::with(vec![wi_fi()], Opening::Panics)
    });
    assert_eq!(refused.code, 2);
    assert!(
        refused
            .errors
            .starts_with("--process takes a process name, such as cs2.exe.\nUsage: sniffer watch"),
        "{}",
        refused.errors
    );
}

fn datagram(remote: Ipv4Addr, direction: Direction, bytes: u16) -> Observation {
    Observation::Datagram(Datagram {
        ports: Ports {
            local: 6672,
            remote: 6672,
        },
        direction,
        bytes,
        time: before(now(), Duration::from_secs(120)),
        ..Datagram::sample(remote.into())
    })
}

#[test]
fn lists_each_peer_with_its_country_network_traffic_and_last_packet() {
    let google = INTERNET_PEER;
    let documentation = Ipv4Addr::new(198, 51, 100, 7);
    let outcome = watch(&["--columns", "all", "--for", "1"], move || {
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
             Country  City     Address         Network               Sent             Sent rate           Received          Received rate       Rate factor  Last packet    Hops     Type                     Owner     Organization  Label  Seen before  Note  Session     Stayed\n\
             US       Unknown  74.125.250.129  Google LLC (AS15169)  480 B, 1 packet  0 packets/s, 0 B/s  1.2 kB, 1 packet  0 packets/s, 0 B/s  Unknown      2 minutes ago  Unknown  Hosting, Google AS15169  Unlisted  Unknown              Never              Unmeasured  Unknown\n\
             Unknown  Unknown  198.51.100.7    Unknown               100 B, 1 packet  0 packets/s, 0 B/s  0 B, 0 packets    0 packets/s, 0 B/s  Unknown      2 minutes ago  Unknown  Local, IANA              Unlisted  Unknown              Never              Unmeasured  Unknown\n"
        )
    );
}

#[test]
fn says_how_many_ipv6_and_teredo_packets_it_cannot_read() {
    let outcome = watch(&["--for", "1"], || {
        TestCapture::with(
            vec![wi_fi()],
            Opening::Delivers(vec![
                Observation::Unread(Unread::Ipv6),
                Observation::Unread(Unread::Ipv6),
                Observation::Unread(Unread::Teredo),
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

fn arp_claim(address: [u8; 4], hardware: [u8; 6]) -> Observation {
    Observation::Arp(Claim::new(Ipv4Addr::from(address), hardware).expect("a usable claim"))
}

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
    let spoofing =
        "Someone on this network may be ARP spoofing. Sniffer only listens and changed nothing.";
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
        &[
            "--columns",
            "all",
            "--for",
            "1",
            "--numbers",
            &path.to_string_lossy(),
        ],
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
             Lobby since 2026-11-07 11:58:00 UTC, 1 player\n\
             Your line: 14 ms delay, 0.0 ms jitter, no echoes lost, to 1.1.1.1\n\
             Country  City     Address         Network               Sent              Sent rate           Received          Received rate       Rate factor  Last packet    Hops     Type                     Owner     Organization  Label  Seen before  Note  Session              Stayed\n\
             US       Unknown  74.125.250.129  Google LLC (AS15169)  200 B, 2 packets  0 packets/s, 0 B/s  200 B, 2 packets  0 packets/s, 0 B/s  Unknown      2 minutes ago  Unknown  Hosting, Google AS15169  Unlisted  Unknown              Never              Player, joined       0 seconds\n\
             Unknown  Unknown  198.51.100.7    Unknown               100 B, 1 packet   0 packets/s, 0 B/s  0 B, 0 packets    0 packets/s, 0 B/s  Unknown      2 minutes ago  Unknown  Local, IANA              Unlisted  Unknown              Never              Unconfirmed, joined  0 seconds\n"
        )
    );
}

fn datagram_at(remote: Ipv4Addr, direction: Direction, seconds: u64) -> Observation {
    Observation::Datagram(Datagram {
        ports: Ports {
            local: 6672,
            remote: if remote == INTERNET_PEER {
                6672
            } else {
                61_456
            },
        },
        direction,
        bytes: 100,
        time: after(
            before(now(), Duration::from_secs(120)),
            Duration::from_secs(seconds),
        ),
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
        &[
            "--columns",
            "all",
            "--for",
            "1",
            "--numbers",
            &path.to_string_lossy(),
        ],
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
        (service, "Service, joined"),
        (party_host, "Service, joined"),
        (relay, "Relay, joined"),
        (player, "Player, joined"),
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
    let events: Vec<Observation> = entries(Cursor::new(text))
        .filter_map(|entry| match entry {
            Ok(Entry::Datagram(datagram)) => Some(Observation::Datagram(datagram)),
            _ => None,
        })
        .collect();
    let scratch = Scratch::new();
    let path = report(&scratch, "measured.md", REPORT);
    let watched = watch(
        &[
            "--columns",
            "all",
            "--for",
            "1",
            "--numbers",
            &path.to_string_lossy(),
        ],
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
    let outcome = run_without_engine(&["watch", "--numbers", &given]);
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
            "- Goodbye size: 67 bytes, from 9 players' last packets from the console, of a test, the game's goodbye",
            "- Goodbye size: not measured, no players",
        ),
    );
    let path_outcome = run_without_engine(&["watch", "--numbers", &path.to_string_lossy()]);
    fs::remove_file(&path).expect("the report is removed");
    assert_eq!(path_outcome.code, 1);
    assert!(
        path_outcome
            .errors
            .ends_with(": Goodbye size was not measured: no players.\n"),
        "{}",
        path_outcome.errors
    );
}

#[test]
fn a_refused_report_cannot_send_an_escape_sequence_to_the_terminal() {
    let scratch = Scratch::new();
    let path = report(
        &scratch,
        "hostile.md",
        &format!("{REPORT}- Owned\u{1b}[2J\u{1b}]0;owned\u{7}: 1 s, from 1 gap, of a test, x\n"),
    );
    let outcome = run_without_engine(&["watch", "--numbers", &path.to_string_lossy()]);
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
fn says_no_answer_and_both_loss_counts_when_the_target_never_answers() {
    let outcome = run_creating(
        &["watch", "--for", "1"],
        || {
            test_support::engine(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(Vec::new()),
            ))
            .pinging(UnpluggedPinger)
            .parts()
        },
        "",
        recording::create,
    );
    assert_eq!(outcome.code, 0, "{}", outcome.errors);
    let frame = last_frame(&outcome.output);
    assert!(frame.contains("Your line: no answer yet, "), "{frame}");
    assert!(frame.contains(" lost, to 1.1.1.1\n"), "{frame}");
}

fn held_until_settling() -> (HeldPinger, impl Fn() -> bool + Send + Sync + 'static) {
    let (release, released) = mpsc::channel();
    let release_slot = Mutex::new(Some(release));
    let is_interrupted = move || {
        if waiting_for() == Some(Need::Settled(None))
            && let Some(taken_release) = release_slot.lock().recovered().take()
        {
            taken_release.send(()).unwrap_or_default();
        }
        false
    };
    (HeldPinger(Mutex::new(released)), is_interrupted)
}

#[test]
fn waits_for_the_lines_first_echo_before_a_failed_captures_frame() {
    let (pinger, is_interrupted) = held_until_settling();
    let pinger_slot = Mutex::new(Some(pinger));
    let outcome = run_creating_with(
        &["watch", "--for", "0"],
        move || {
            test_support::engine(TestCapture::with(
                vec![wi_fi()],
                Opening::Fails(Fault::Npcap(NpcapError::Said(Message::new(
                    "The adapter refused Npcap",
                )))),
            ))
            .pinging(pinger_slot.lock().recovered().take().expect("one engine"))
            .parts()
        },
        "",
        recording::create,
        is_interrupted,
    );
    assert_eq!(outcome.code, 1);
    assert!(
        last_frame(&outcome.output)
            .contains("Your line: 14 ms delay, 0.0 ms jitter, no echoes lost, to 1.1.1.1")
    );
}

#[test]
fn ends_the_watch_with_the_failure_that_lands_after_the_first_frame() {
    let (release, released) = mpsc::channel();
    let sniffer = Sniffer::assemble(
        test_support::engine(TestCapture::with(
            vec![wi_fi()],
            Opening::DeliversWhen(
                Arc::new(Mutex::new(released)),
                vec![Observation::Ended(Conclusion::Failed(Fault::Npcap(
                    NpcapError::Said(Message::new("The adapter refused Npcap")),
                )))],
            ),
        ))
        .parts(),
        None,
    )
    .expect("the Sniffer starts");
    let host = test_support::host();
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
        &Frames::default(),
        None,
    );
    assert_eq!(followed, Err(CommandFailure::Reported));
    let text = String::from_utf8(mem::take(&mut output.written)).expect("the output is text");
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
    let pinger_slot = Mutex::new(Some(pinger));
    let outcome = run_creating_with(
        &["watch", "--for", "0"],
        move || {
            test_support::engine(TestCapture::with(
                vec![wi_fi()],
                Opening::Delivers(Vec::new()),
            ))
            .pinging(pinger_slot.lock().recovered().take().expect("one engine"))
            .parts()
        },
        "",
        recording::create,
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
         Usage: sniffer watch [--adapter ID] [--for N] [--numbers REPORT] [--columns (players | all)] [--save FILE] [--process NAME] [--json]\n"
    );
}

#[test]
fn refuses_an_option_watch_does_not_take() {
    let outcome = run_without_engine(&["watch", "--hide-address", "1.2.3.4"]);
    assert_eq!(outcome.code, 2);
    assert_eq!(
        outcome.errors,
        "Unknown option --hide-address.\n\
         Usage: sniffer watch [--adapter ID] [--for N] [--numbers REPORT] [--columns (players | all)] [--save FILE] [--process NAME] [--json]\n"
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
    let saved_text = saved.expect("the table is saved");
    assert!(saved_text.starts_with("address,"), "{saved_text}");
    assert!(saved_text.ends_with("\r\n"), "{saved_text}");
    let addresses: Vec<&str> = saved_text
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
        positions.is_sorted_by(|before, after| before < after),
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
    let saved_text = saved.expect("the table is saved");
    assert!(saved_text.starts_with("[{"), "{saved_text}");
    assert!(
        saved_text.contains("\"address\":\"74.125.250.129\""),
        "{saved_text}"
    );
    assert!(saved_text.ends_with("}]"), "{saved_text}");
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

#[test]
fn prints_a_peer_frame_again_only_when_a_packet_arrives() {
    let (release, released) = mpsc::channel();
    let sniffer = Sniffer::assemble(
        test_support::engine(TestCapture::with(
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
    let host = test_support::host();
    let mut output = Releasing {
        written: Vec::new(),
        sniffer: &sniffer,
        release: Some(release),
    };
    let scratch = Scratch::new();
    let path = scratch.path().join("changes.csv");
    let mut save = Save::new(&path.to_string_lossy()).expect("a CSV save");
    let followed = follow(
        &sniffer,
        Some(&Choice::Automatic),
        Some(Duration::from_secs(2)),
        &mut output,
        &host,
        &Frames {
            save: Some(&mut save),
            ..Frames::default()
        },
        None,
    );
    assert_eq!(followed, Ok(()), "{followed:?}");
    assert_eq!(output.flush().map_err(|error| error.kind()), Ok(()));
    let written = mem::take(&mut output.written);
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

fn revision_of(line: &str) -> u64 {
    line.strip_prefix("{\"revision\":")
        .and_then(|rest| rest.split(',').next())
        .and_then(|number| number.parse().ok())
        .expect("a line that starts with its revision")
}

#[test]
fn streams_one_json_line_for_each_revision_and_none_for_a_frame_that_did_not_change() {
    let (release, released) = mpsc::channel();
    let sniffer = Sniffer::assemble(
        test_support::engine(TestCapture::with(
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
    let host = test_support::host();
    let mut output = Releasing {
        written: Vec::new(),
        sniffer: &sniffer,
        release: Some(release),
    };
    let scratch = Scratch::new();
    let path = scratch.path().join("stream.json");
    let mut save = Save::new(&path.to_string_lossy()).expect("a JSON save");
    let followed = follow(
        &sniffer,
        Some(&Choice::Automatic),
        Some(Duration::from_secs(3)),
        &mut output,
        &host,
        &Frames {
            format: Format::Json,
            save: Some(&mut save),
            ..Frames::default()
        },
        None,
    );
    assert_eq!(followed, Ok(()), "{followed:?}");
    let written = mem::take(&mut output.written);
    drop(output);
    assert_eq!(sniffer.stop(), Ok(()));
    let text = String::from_utf8(written).expect("the output is text");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    for line in &lines {
        reference::assert_documented_with_rows("watch", line, &["peers"]);
    }
    assert!(revision_of(lines[0]) < revision_of(lines[1]), "{text}");
    assert!(lines[0].contains("\"peers\":[]"), "{text}");
    assert!(
        lines[1].contains("\"address\":\"74.125.250.129\""),
        "{text}"
    );
    assert!(lines[1].contains("\"state\":\"capturing\""), "{text}");
    assert!(
        lines[1].contains("\"line\":{\"target\":\"1.1.1.1\","),
        "{text}"
    );
    let saved = fs::read_to_string(&path).expect("the table is saved");
    assert!(saved.contains("74.125.250.129"), "{saved}");
}

#[test]
fn prints_one_json_line_with_the_state_the_json_flag_names() {
    let outcome = watch(&["--for", "0", "--json"], || {
        TestCapture::with(
            vec![wi_fi()],
            Opening::Delivers(vec![datagram(INTERNET_PEER, Direction::Sent, 384)]),
        )
    });
    assert_eq!(outcome.code, 0, "{}", outcome.errors);
    assert_eq!(outcome.output.lines().count(), 1, "{}", outcome.output);
    assert!(
        outcome.output.starts_with("{\"revision\":1,"),
        "{}",
        outcome.output
    );
    reference::assert_documented_with_rows("watch", &outcome.output, &["peers"]);
}

#[test]
fn refuses_the_json_flag_twice_on_watch() {
    let outcome = run_without_engine(&["watch", "--json", "--json"]);
    assert_eq!(outcome.code, 2);
    assert!(
        outcome.errors.starts_with("{\"error\":{\"code\":\"usage\""),
        "{}",
        outcome.errors
    );
}

#[test]
fn prints_a_frame_when_a_peers_rate_falls_to_zero() {
    let (release, released) = mpsc::channel();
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
        test_support::engine(TestCapture::with(
            vec![wi_fi()],
            Opening::DeliversWhen(
                Arc::new(Mutex::new(released)),
                vec![Observation::Datagram(packet)],
            ),
        ))
        .on(&clock)
        .parts(),
        None,
    )
    .expect("the Sniffer starts");
    let host = test_support::host();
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
        &Frames {
            columns: ColumnSet::All,
            ..Frames::default()
        },
        None,
    );
    assert_eq!(followed, Ok(()), "{followed:?}");
    assert_eq!(output.flush().map_err(|error| error.kind()), Ok(()));
    let written = mem::take(&mut output.written);
    drop(output);
    assert_eq!(sniffer.stop(), Ok(()));
    let text = String::from_utf8(written).expect("the output is text");
    let frames: Vec<&str> = text.split("\n\n").collect();
    assert_eq!(frames.len(), 3, "{text}");
    assert!(frames[1].contains("1 packet/s, 384 B/s"), "{text}");
    assert!(frames[2].contains("0 packets/s, 0 B/s"), "{text}");
}

#[test]
fn redraws_each_frame_in_place_on_a_terminal_and_leaves_the_last_one_when_it_ends() {
    let (release, released) = mpsc::channel();
    let clock = ManualClock::stepped_by_waits();
    let packet = Datagram {
        ports: Ports {
            local: 6672,
            remote: 6672,
        },
        direction: Direction::Sent,
        bytes: 384,
        time: clock.start(),
        ..Datagram::sample(INTERNET_PEER.into())
    };
    let sniffer = Sniffer::assemble(
        test_support::engine(TestCapture::with(
            vec![wi_fi()],
            Opening::DeliversWhen(
                Arc::new(Mutex::new(released)),
                vec![Observation::Datagram(packet)],
            ),
        ))
        .on(&clock)
        .parts(),
        None,
    )
    .expect("the Sniffer starts");
    let width = || Some(120);
    let host = test_support::host().drawing_on(&width);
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
        &Frames::default(),
        None,
    );
    assert_eq!(followed, Ok(()), "{followed:?}");
    let written = mem::take(&mut output.written);
    drop(output);
    assert_eq!(sniffer.stop(), Ok(()));
    let text = String::from_utf8(written).expect("the output is text");
    let (drawn, left) = text
        .split_once("\u{1b}[?1049l")
        .expect("the main screen comes back");
    let opened = drawn
        .strip_prefix("\u{1b}[?1049h")
        .expect("the alternate screen opens first");
    assert!(!opened.contains("\n\n"), "{text:?}");
    let frames: Vec<&str> = opened
        .split("\u{1b}[H")
        .skip(1)
        .map(|frame| {
            frame
                .strip_suffix("\u{1b}[J")
                .expect("each frame clears below it")
        })
        .collect();
    assert_eq!(frames.len(), 3, "{text:?}");
    assert!(frames[1].contains("0 in, 1 out"), "{text:?}");
    assert!(frames[2].contains("0 in, 0 out"), "{text:?}");
    assert!(
        frames
            .iter()
            .all(|frame| frame.lines().all(|line| line.ends_with("\u{1b}[K"))),
        "{text:?}"
    );
    assert_eq!(left, frames[2].replace("\u{1b}[K", ""));
}

#[test]
fn prints_the_players_columns_by_default_and_refuses_a_column_set_it_lacks() {
    let outcome = watch(&["--for", "1"], || {
        TestCapture::with(
            vec![wi_fi()],
            Opening::Delivers(vec![datagram(INTERNET_PEER, Direction::Sent, 384)]),
        )
    });
    assert_eq!(outcome.code, 0, "{}", outcome.errors);
    let frame = last_frame(&outcome.output);
    let table: Vec<&str> = frame
        .lines()
        .skip_while(|line| !line.starts_with("State "))
        .collect();
    assert_eq!(table.len(), 2, "{frame}");
    assert_eq!(
        table[0],
        "State  Address         Country  Network     Packets/s    Last packet  Seen before"
    );
    assert!(
        table[1]
            .ends_with("  74.125.250.129  US       Google LLC  0 in, 0 out  2 min        Never"),
        "{frame}"
    );
    assert!(!frame.contains("Lookups"), "{frame}");
    let refused = watch(&["--columns", "wide"], || {
        TestCapture::with(vec![wi_fi()], Opening::Panics)
    });
    assert_eq!(refused.code, 2);
    assert!(
        refused
            .errors
            .starts_with("--columns takes players or all, not wide.\nUsage: sniffer watch"),
        "{}",
        refused.errors
    );
}

#[test]
fn prints_a_change_that_lands_after_its_only_frame_and_before_the_deadline() {
    let (release, released) = mpsc::channel();
    let sniffer = Sniffer::assemble(
        test_support::engine(TestCapture::with(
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
    let host = test_support::host();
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
        &Frames::default(),
        None,
    );
    assert_eq!(followed, Ok(()), "{followed:?}");
    let text = String::from_utf8(mem::take(&mut output.written)).expect("the output is text");
    drop(output);
    assert_eq!(sniffer.stop(), Ok(()));
    let frames: Vec<&str> = text.split("\n\n").collect();
    assert_eq!(frames.len(), 2, "{text}");
    assert!(frames[0].contains("\n0 peers\n"), "{text}");
    assert!(frames[1].contains("\n1 peer\n"), "{text}");
}

#[test]
fn prints_one_frame_when_the_duration_is_zero_and_a_datagram_lands_after_the_first_frame() {
    let (release, released) = mpsc::channel();
    let sniffer = Sniffer::assemble(
        test_support::engine(TestCapture::with(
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
    let host = test_support::host();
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
        &Frames::default(),
        None,
    );
    assert_eq!(followed, Ok(()), "{followed:?}");
    let text = String::from_utf8(mem::take(&mut output.written)).expect("the output is text");
    drop(output);
    assert_eq!(sniffer.stop(), Ok(()));
    let frames: Vec<&str> = text.split("\n\n").collect();
    assert_eq!(frames.len(), 1, "{text}");
    assert!(frames[0].contains("\n0 peers\n"), "{text}");
}

#[test]
fn prints_at_most_one_frame_a_second_as_the_first_session_page_says() {
    let (release, released) = mpsc::channel();
    let sniffer = Sniffer::assemble(
        test_support::engine(TestCapture::with(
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
    let host = test_support::host();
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
        &Frames::default(),
        None,
    );
    assert_eq!(followed, Ok(()), "{followed:?}");
    let frames = mem::take(&mut output.frames);
    drop(output);
    assert_eq!(sniffer.stop(), Ok(()));
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[1].duration_since(frames[0]), STATISTICS_INTERVAL);
}

#[test]
fn stands_still_while_paused_and_prints_every_second_after_the_resume() {
    let clock = ManualClock::stepped_by_waits();
    let computer = TestCapture::with(vec![wi_fi()], Opening::Holds);
    let sniffer = Sniffer::assemble(
        test_support::engine_on(&clock, computer.clone()).parts(),
        None,
    )
    .expect("the Sniffer starts");
    let (lines, typed_lines_received) = mpsc::channel();
    let (asking, asked) = mpsc::channel();
    let typed: Mutex<Option<Box<dyn BufRead + Send>>> = Mutex::new(Some(Box::new(ChannelLines {
        lines: typed_lines_received,
        asking,
        pending: Cursor::new(Vec::new()),
    })));
    let is_done = AtomicBool::new(false);
    let is_interrupted = || is_done.load(Ordering::Acquire);
    let host = test_support::host()
        .typing(&typed)
        .interrupted_by(&is_interrupted);
    let mut output = Pausing {
        text: String::new(),
        sniffer: &sniffer,
        clock,
        computer,
        lines,
        asking: asked,
        frames: Vec::new(),
        is_done: &is_done,
        is_listening: false,
    };
    let followed = follow(
        &sniffer,
        Some(&Choice::Automatic),
        Some(Duration::from_secs(600)),
        &mut output,
        &host,
        &Frames::default(),
        None,
    );
    assert_eq!(followed, Ok(()), "{followed:?}");
    let frames = mem::take(&mut output.frames);
    let text = mem::take(&mut output.text);
    drop(output);
    let peer_count = sniffer.capture().peer_count;
    assert_eq!(sniffer.stop(), Ok(()));
    assert_eq!(
        frames.iter().filter(|(_, is_paused)| *is_paused).count(),
        1,
        "{text}"
    );
    assert_eq!(frames.len(), 11, "{text}");
    for pair in frames.windows(2).take(4) {
        assert_eq!(pair[1].0.duration_since(pair[0].0), STATISTICS_INTERVAL);
    }
    for pair in frames.windows(2).skip(5) {
        assert_eq!(pair[1].0.duration_since(pair[0].0), STATISTICS_INTERVAL);
    }
    assert_eq!(peer_count, 10, "{text}");
    assert!(!text.contains("198.51.100.77"), "{text}");
}

#[test]
fn follows_the_choice_the_engine_already_has() {
    let sniffer = Sniffer::assemble(
        test_support::engine(TestCapture::with(
            vec![hotspot(), wi_fi()],
            Opening::Delivers(Vec::new()),
        ))
        .parts(),
        None,
    )
    .expect("the Sniffer starts");
    assert!(sniffer.choose(Choice::Chosen(AdapterId::of(WI_FI_ID))));
    let host = test_support::host();
    let mut output = Vec::new();
    let outcome = follow(
        &sniffer,
        None,
        Some(Duration::ZERO),
        &mut output,
        &host,
        &Frames::default(),
        None,
    );
    assert_eq!(outcome, Ok(()));
    let output_text = String::from_utf8(output).expect("the output is text");
    assert!(
        output_text.contains("Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, Your choice"),
        "{output_text}"
    );
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn follow_takes_its_deadline_from_the_clock_it_is_given() {
    let clock = ManualClock::stepped_by_waits();
    let sniffer = Sniffer::assemble(
        test_support::engine(TestCapture::with(
            vec![wi_fi()],
            Opening::Delivers(Vec::new()),
        ))
        .on(&clock)
        .parts(),
        None,
    )
    .expect("the Sniffer starts");
    let host = test_support::host();
    let mut output = Vec::new();
    let started = clock.now().instant;
    let outcome = follow(
        &sniffer,
        None,
        Some(Duration::from_secs(2)),
        &mut output,
        &host,
        &Frames::default(),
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
        TestCapture::with(vec![wi_fi()], Opening::Panics).refusing(Defect::Missing)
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
            Opening::Fails(Fault::Npcap(NpcapError::Said(Message::new(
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

#[test]
fn ends_watch_with_the_reason_when_npcap_refuses_a_reopen() {
    let (release, released) = mpsc::channel();
    let computer = TestCapture::with(
        vec![wi_fi()],
        Opening::DeliversWhen(
            Arc::new(Mutex::new(released)),
            vec![datagram(INTERNET_PEER, Direction::Sent, 384)],
        ),
    );
    let sniffer = Sniffer::assemble(test_support::engine(computer.clone()).parts(), None)
        .expect("the Sniffer starts");
    let typed = TypedLines::new("pause\nresume\n");
    let is_interrupted_once_read = || {
        typed.wait_once_taken();
        false
    };
    let host = test_support::host()
        .assembling(&test_support::no_engine)
        .typing(&typed.typed)
        .interrupted_by(&is_interrupted_once_read);
    let mut output = RefusingOnFirstFrame {
        written: Vec::new(),
        sniffer: &sniffer,
        computer,
        release: Some(release),
    };
    let followed = follow(
        &sniffer,
        Some(&Choice::Automatic),
        Some(Duration::from_secs(2)),
        &mut output,
        &host,
        &Frames::default(),
        None,
    );
    assert_eq!(followed, Err(CommandFailure::Reported));
    let text = String::from_utf8(mem::take(&mut output.written)).expect("the output is text");
    assert!(text.contains("Capturing, run 1"), "{text}");
    let last = last_frame(&text);
    assert!(
        last.contains(
            "Stopped, run 2: Sniffer couldn't start the capture: the adapter refused Npcap\n"
        ),
        "{text}"
    );
    assert_eq!(sniffer.capture().peer_count, 1);
    let document = include_str!("../../../../docs/concepts/capture.md");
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
    let (release, gate) = mpsc::channel();
    let sniffer = Sniffer::assemble(
        test_support::engine(TestCapture {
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
        waiting::answer(sniffer.ready(
            &[Need::Settled(None)],
            None,
            &test_support::is_never_interrupted
        )),
        Err(CommandFailure::ServiceStopped(
            "Sniffer's capturing service stopped: this PC's Npcap check fails".to_owned()
        ))
    );
}

#[test]
fn reports_the_service_that_died_with_its_cause() {
    let (release, gate) = mpsc::channel();
    let sniffer = Sniffer::assemble(
        test_support::engine(TestCapture {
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
        &test_support::is_never_interrupted,
    );
    assert!(
        matches!(
            &readiness,
            Readiness::Stopped(Why::Service(Stopped { thread, .. })) if thread == "capturing"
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
        &test_support::is_never_interrupted,
    )
}

#[test]
fn settle_waits_for_the_session_to_see_the_feed() {
    let (opening_release, opening_gate) = mpsc::channel();
    let (owner_release, owner_gate) = mpsc::channel();
    let (reached, owner_reached) = mpsc::channel();
    let owners = GatedOwners {
        reached: Mutex::new(Some(reached)),
        release: Mutex::new(Some(owner_gate)),
    };
    let numbers = Numbers::read(REPORT).expect("the report reads");
    let sniffer = Sniffer::assemble(
        test_support::engine(TestCapture::with(
            vec![wi_fi()],
            Opening::DeliversWhen(
                Arc::new(Mutex::new(opening_gate)),
                vec![datagram(INTERNET_PEER, Direction::Sent, 100)],
            ),
        ))
        .owning(owners)
        .parts(),
        Some(numbers),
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
            &test_support::is_never_interrupted
        ),
        Readiness::Late(Need::Settled(None)),
        "the capture settled before the session saw the feed"
    );
    owner_release.send(()).expect("the session records");
    assert_eq!(
        sniffer.ready(
            &[Need::Settled(None)],
            None,
            &test_support::is_never_interrupted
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
        test_support::engine(TestCapture::with(vec![wi_fi()], Opening::Holds))
            .owning(EveryAddressUnlisted)
            .parts(),
        Some(numbers),
    )
    .expect("the Sniffer starts");
    assert_eq!(start(&sniffer), Readiness::Ready);
    assert_eq!(
        sniffer.ready(
            &[Need::Started(None)],
            None,
            &test_support::is_never_interrupted
        ),
        Readiness::Ready
    );
    assert_eq!(
        sniffer.ready(
            &[Need::Settled(None)],
            None,
            &test_support::is_never_interrupted
        ),
        Readiness::Ready,
        "the capture kept waiting after a new run restarted the session"
    );
    assert_eq!(sniffer.stop(), Ok(()));
}

#[test]
fn show_waits_for_the_session_before_it_renders() {
    let (opening_release, opening_gate) = mpsc::channel();
    let (owner_release, owner_gate) = mpsc::channel();
    let (reached, owner_reached) = mpsc::channel();
    let owners = GatedOwners {
        reached: Mutex::new(Some(reached)),
        release: Mutex::new(Some(owner_gate)),
    };
    let numbers = Numbers::read(REPORT).expect("the report reads");
    let sniffer = Sniffer::assemble(
        test_support::engine(TestCapture::with(
            vec![wi_fi()],
            Opening::DeliversWhen(
                Arc::new(Mutex::new(opening_gate)),
                vec![datagram(INTERNET_PEER, Direction::Sent, 100)],
            ),
        ))
        .owning(owners)
        .parts(),
        Some(numbers),
    )
    .expect("the Sniffer starts");
    assert_eq!(start(&sniffer), Readiness::Ready);
    opening_release.send(()).expect("the capture delivers");
    owner_reached
        .recv_timeout(PATIENCE)
        .expect("the session records the datagram");
    let is_interrupted = || true;
    let host = test_support::host().interrupted_by(&is_interrupted);
    sniffer.doorbell().ring();
    let mut output = Vec::new();
    assert_eq!(
        show(
            &sniffer,
            &mut Watcher::default(),
            &mut Screen::default(),
            &mut output,
            &host,
            None,
            None,
            &Frames::default(),
        )
        .err(),
        Some(CommandFailure::Interrupted)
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
        "--for takes a whole number of seconds, not 1.5.\nUsage: sniffer watch [--adapter ID] [--for N] [--numbers REPORT] [--columns (players | all)] [--save FILE] [--process NAME] [--json]\n"
    );
}

#[test]
fn refuses_a_duration_no_deadline_can_hold() {
    let outcome = run_without_engine(&["watch", "--for", "18446744073709551615"]);
    assert_eq!(outcome.code, 2);
    assert_eq!(outcome.output, "");
    assert_eq!(
        outcome.errors,
        "--for takes a number of seconds Sniffer can wait, not 18446744073709551615.\nUsage: sniffer watch [--adapter ID] [--for N] [--numbers REPORT] [--columns (players | all)] [--save FILE] [--process NAME] [--json]\n"
    );
}

#[test]
fn watch_ends_normally_when_the_console_asks_it_to_stop() {
    IS_INTERRUPTED.store(false, Ordering::Release);
    let clock = ManualClock::stepped_by_waits();
    let sniffer = Sniffer::assemble(
        test_support::engine(TestCapture::with(
            vec![wi_fi()],
            Opening::Delivers(Vec::new()),
        ))
        .on(&clock)
        .parts(),
        None,
    )
    .expect("the Sniffer starts");
    let started = clock.now().instant;
    let host = test_support::host().interrupted_by(&is_interrupted);
    let mut output = Stopping {
        written: Vec::new(),
    };
    let outcome = follow(
        &sniffer,
        None,
        Some(Duration::from_secs(10)),
        &mut output,
        &host,
        &Frames::default(),
        None,
    );
    assert_eq!(outcome, Ok(()));
    let written = String::from_utf8(output.written).expect("the output is text");
    assert!(written.contains("Capturing, run 1"), "{written}");
    assert!(clock.now().instant.saturating_duration_since(started) <= STATISTICS_INTERVAL);
    assert_eq!(sniffer.stop(), Ok(()));
    IS_INTERRUPTED.store(false, Ordering::Release);
}

#[test]
fn status_and_adapters_print_the_capture_as_one_json_object() {
    let ready = status(&["--json"], || {
        TestCapture::with(vec![wi_fi(), hotspot()], Opening::Panics)
    });
    assert_eq!((ready.code, ready.errors.as_str()), (0, ""));
    assert_eq!(
        ready.output,
        "{\"npcap\":\"ready\",\"npcap_version\":\"1.86\",\"npcap_access\":\"standard_user\",\"adapter\":{\"id\":\"{3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}\",\"name\":\"Microsoft Wi-Fi Direct Virtual Adapter #2\",\"network\":\"192.168.137.0/24\",\"origin\":\"mobile-hotspot\"},\"mirroring\":\"off\",\"device\":\"all\",\"process\":null,\"state\":\"stopped\",\"peers\":0,\"other_devices\":0,\"other_processes\":0,\"packets_before_console_sent\":0,\"addresses_before_console_sent\":0,\"left_out\":0,\"unread_ipv6\":0,\"unread_teredo\":0,\"lines\":[\"Npcap 1.86, captures as a standard user\",\"Adapter: Microsoft Wi-Fi Direct Virtual Adapter #2, Mobile Hotspot, 192.168.137.0/24\",\"Stopped\",\"0 peers\"]}\n"
    );
    reference::assert_documented("status", &ready.output);
    let missing = status(&["--json"], || {
        TestCapture::with(vec![wi_fi()], Opening::Panics).refusing(Defect::Missing)
    });
    assert_eq!(missing.code, 1);
    assert_eq!(
        missing.output,
        "{\"npcap\":\"missing\",\"npcap_version\":null,\"npcap_access\":null,\"adapter\":null,\"mirroring\":\"off\",\"device\":\"all\",\"process\":null,\"state\":\"stopped\",\"peers\":0,\"other_devices\":0,\"other_processes\":0,\"packets_before_console_sent\":0,\"addresses_before_console_sent\":0,\"left_out\":0,\"unread_ipv6\":0,\"unread_teredo\":0,\"lines\":[\"Npcap is missing. Its license doesn't let Sniffer install it for you, so install it from https://npcap.com/#download, then run Sniffer again.\"]}\n"
    );
    assert_eq!(
        missing.errors,
        "{\"error\":{\"code\":\"reported\",\"message\":\"Sniffer couldn't do all of it, and its output says what went wrong.\"}}\n"
    );
    reference::assert_documented("status", &missing.output);
    let listed = run_creating(
        &["adapters", "--json"],
        || {
            test_support::engine(TestCapture::with(vec![wi_fi(), hotspot()], Opening::Panics))
                .parts()
        },
        "",
        recording::create,
    );
    assert_eq!((listed.code, listed.errors.as_str()), (0, ""));
    assert_eq!(
        listed.output,
        "{\"adapters\":[{\"id\":\"{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}\",\"name\":\"Intel(R) Wi-Fi 6 AX201 160MHz\",\"addresses\":[\"192.168.1.17/24\"],\"is_automatic\":false},{\"id\":\"{3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}\",\"name\":\"Microsoft Wi-Fi Direct Virtual Adapter #2\",\"addresses\":[\"192.168.137.1/24\"],\"is_automatic\":true}],\"automatic\":{\"id\":\"{3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}\",\"name\":\"Microsoft Wi-Fi Direct Virtual Adapter #2\",\"network\":\"192.168.137.0/24\",\"origin\":\"mobile-hotspot\"},\"capture\":{\"npcap\":\"ready\",\"npcap_version\":\"1.86\",\"npcap_access\":\"standard_user\",\"adapter\":{\"id\":\"{3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}\",\"name\":\"Microsoft Wi-Fi Direct Virtual Adapter #2\",\"network\":\"192.168.137.0/24\",\"origin\":\"mobile-hotspot\"},\"mirroring\":\"off\",\"device\":\"all\",\"process\":null,\"state\":\"stopped\",\"peers\":0,\"other_devices\":0,\"other_processes\":0,\"packets_before_console_sent\":0,\"addresses_before_console_sent\":0,\"left_out\":0,\"unread_ipv6\":0,\"unread_teredo\":0,\"lines\":[\"Npcap 1.86, captures as a standard user\",\"Adapter: Microsoft Wi-Fi Direct Virtual Adapter #2, Mobile Hotspot, 192.168.137.0/24\",\"Stopped\",\"0 peers\"]}}\n"
    );
    reference::assert_documented("adapters", &listed.output);
}
