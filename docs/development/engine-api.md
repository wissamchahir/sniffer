# Engine API

Everything a front end needs from the `sniffer_engine` crate, with an example of each.
The command-line program in `crates/app` is a working front end built on the same calls.
How the services run is in [architecture.md](architecture.md).

## The shape

```text
 window thread                          engine threads
 ─────────────                          ──────────────
 Sniffer::assemble(Parts::windows(), None) ─► one thread per service
 sniffer.wait(..)           ◄─ rings ── any service changed its state
 sniffer.capture()          ◄─ one read of the published capture state
 sniffer.ready(&[Need::..]) ─► commands, handled in order, and one wait for what they need
 sniffer.sightings(..)      ◄─ every service joined into one row per peer
 watcher.look(&sniffer, ..) ◄─ the watch view, with a revision that moves on change
```

- Each service publishes one state value; a window reads what it shows through a Sniffer method that answers it, such as `sniffer.capture()` or `sniffer.lists()`, and never blocks a service.
- All services ring one doorbell, so a window has one thing to wait on, `sniffer.wait(..)`.
- A service rings once it finishes the command or the batch of events that changed its state.
  A window sees every change, at the latest when that batch ends.
- Commands are intents, such as `sniffer.choose(..)` and `sniffer.pause()`, or needs named to `sniffer.ready(..)`, such as `Need::Started`, `Need::Addresses` and `Need::Tried`, queued and handled in order.
- No method hands out a service's handle or takes a closure over its state, so a front end learns only the values it shows.
- Rings in a burst merge into one, so a window wakes once for many changes.

## Starting and stopping

`sniffer::Parts` holds the operating system pieces, and `Parts::windows()` gives the real ones.
`sniffer::Sniffer` starts one service per piece, keeps every handle private, and gives a front end one method per intent.

```rust
use sniffer_engine::service::{StartError, StartFailure};
use sniffer_engine::sniffer::{Parts, Sniffer};

fn word_start_error(error: StartError) -> String {
    let failure = match error.failure {
        StartFailure::Thread(message) => message.text().to_owned(),
        StartFailure::StoppedBefore(step) => format!("stopped before {step:?}"),
        StartFailure::FeedRefused => "the capture feed refused it".to_owned(),
    };
    format!("{}: {failure}", error.thread)
}

let sniffer = Sniffer::assemble(Parts::windows(), None).map_err(word_start_error)?;
// ... run the window ...
if let Err(why) = sniffer.stop() {
    // the last save failed, or a service thread had panicked
}
```

`Sniffer::stop(self) -> Result<(), StopError>` stops the capture first, so its last feed reaches every subscriber, then the session, lookups and lists, the line, and storage last.
`Sniffer::stop_within(self, longest)` waits up to `longest` for each service instead of 30 seconds.
Each service handles every command and event already queued in it and runs `end`.
Each finish waits up to 30 seconds for its thread to end, and a service that ends in time is joined.
`StopError::Save(Problem)` says the last history save failed.
`StopError::Service(Stopped)` names the first service thread that had panicked, with its `Cause`: `Said(Message)` or `Unsaid`; the app words it in `wording::stop_error`.
`StopError::StillRunning(thread)` names a service thread that was still running after the deadline it was given, which is not joined.
When more than one applies, `stop` reports `Save` first, then `StillRunning`, then `Service`.
`service::Handle::finish` answers `service::FinishError::Stopped(Stopped)` or `service::FinishError::StillRunning(thread)`.
`sniffer::StorageOnly` starts the storage service alone, for a command or a window that reads or writes storage and starts no capture, lookups or lists.
`StorageOnly::open(parts.folders)` takes the folders from `sniffer::Parts`, and `StorageOnly::stop` gives the same `StopError` for storage alone.
`StorageOnly::edit(Edit)` saves one edit, `StorageOnly::everyone()` reads every peer's summary, `StorageOnly::history(peer)` reads one peer's history, and `StorageOnly::notes(peer)` gives one peer's label, note and lists.
`Parts::windows()` exists only on Windows, and its eleven fields, `capture`, `folders`, `network`, `lookups`, `lists`, `line`, `neighbours`, `survey`, `zones`, `owners` and `clock`, are public, so tests and previews can build fake ones.
`Parts::offline(capture)` runs the engine on the capture it is given and nothing else: no folder, no network, no lookups, no list downloads, no echoes, no neighbours and no zones, with the built-in owners, on the system clock, as the benchmark replays a recording.
`Parts.folders` is the one answer to where Sniffer keeps its files, and one `network::Network` gives both the lists and lookups services their reach and their requests.
`Parts.lists` is the `lists::Hasher` the lists service checks each download with: `sha256(bytes)` gives the 32-byte digest, or `None` when Windows can't hash.
`Parts.clock` is a `service::Clock`, which `Clock::system()` builds from the system's monotonic and wall clocks, and which every service reads, so a test can step it.
`network::Unplugged` is a `Network` with no reach: it reports `Reach::Offline` and answers every request with `Unreached::NoNetwork`, which is what `Parts::offline` runs on.
`Parts.owners` is the one `session::Owners` the whole Sniffer asks, so the session's peer kind, each sighting's owner and `Answered.owner` always agree; both `Parts::windows()` and `Parts::offline` give `analysis::NetworkOwners::built_in()`.
`assemble` takes a second argument, `Some(numbers)` to start the session model with the other services, or `None` to leave every peer unmeasured.

`assemble` fails with `service::StartError { thread, failure }` when a thread can't start, or when a service stops before `assemble` joins its feeds; no engine error implements `std::error::Error`, so the examples map each one to a `String`.
`StartFailure` is `Thread(Message)`, the text Windows gave when it couldn't start the thread, `StoppedBefore(Step)`, the step the service stopped before, or `FeedRefused`, when the capture feed refused a recorder's subscription.
The app words each one in `wording::start_failure`, and `word_start_error` above is the same match.
`Step` is `SessionFeed`, `HistoryFeed`, `SavedAdapterChoice`, `SavedDeviceChoice`, `LookupPeers`, `ListFeed` or `LineFeed`, the join or command that failed.
`Sniffer::died` gives the first `Stopped` a service left, so a front end names the failure it shows.

## Waiting for changes

`Sniffer::wait(longest)` returns after any service publishes or after `longest`, whichever comes first.
`Sniffer::now()` gives the `Moment` on the clock the engine runs on, so a front end's times and deadlines agree with the engine's.

## Waiting until it's ready to read

`Sniffer::ready(needs, deadline, is_interrupted)` is the one wait a command makes before it reads: the caller names what it needs, and gets one `sniffer::Readiness`.

| `sniffer::Need`          | Ready when                                                                                                                                 |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `Started(Option<Choice>)` | The capture answered a start on that choice, or on the current one; a refusal for a reason counts, since the capture's state says why       |
| `Settled(Option<Choice>)` | The Npcap check and the adapter list have finished, on that choice when one is named, and the session and the line have handled every feed the capture sent |
| `Failed`                 | The capture's run failed                                                                                                                    |
| `Notebook`               | The notebook can be read                                                                                                                    |
| `Lists`                  | The lists are loaded                                                                                                                        |
| `Refreshed`              | No list download is waiting to start                                                                                                        |
| `Tried { key, from }`    | One trial fetch of that list from that address has answered, and `Sniffer::lists().trial` holds it                                          |
| `Addresses(Vec<IpAddr>)` | Each public address in it has been asked for and is looked up; an address that isn't public is skipped                                      |

`Readiness` is `Ready`; `Stopped(Why)`, where `Why` is `Service(Stopped)`, the service a need waited on and why it stopped, or `Notebook(Problem)`; `Late(Need)`, the first need still unmet at the deadline; or `Interrupted`, when `is_interrupted` said so before every need was met.
The engine meets the needs in one order, whatever order the caller names them in: `Started`, `Settled`, `Failed`, `Notebook`, `Lists`, `Refreshed`, `Tried` and `Addresses`, and it stops at the first one that isn't ready.
`deadline` bounds every need, and `sniffer::CAPTURE_PATIENCE`, 30 seconds, also bounds `Started` and `Settled` from when each one's wait begins, so a blocked Npcap call ends as `Late`.
A need that is already met answers at once, an interrupt wins over a stopped service, so an interrupted command says nothing, and a stopped service with no recorded cause answers `Cause::Unsaid`.

```rust
use sniffer_engine::adapter::Choice;
use sniffer_engine::sniffer::{Need, Readiness};

match sniffer.ready(
    &[Need::Started(Some(Choice::Automatic)), Need::Notebook, Need::Lists],
    None,
    &|| false,
) {
    Readiness::Ready => redraw(&sniffer),
    Readiness::Stopped(why) => show_why(why),
    Readiness::Late(need) => show_late(need),
    Readiness::Interrupted => {}
}
```

```rust
use std::time::Duration;

loop {
    sniffer.wait(Duration::from_millis(250));
    redraw(&sniffer);
}
```

A `Sniffer` holds one wake channel, which can't be shared between threads, so a window on its own event loop calls `sniffer.wait(Duration::ZERO)` from its own timer, which returns at once.
`Sniffer::doorbell()` gives a `service::Doorbell`, which a front end can move to another thread and ring with `Doorbell::ring()`; a ring wakes `sniffer.wait(..)` at once, as a service's own change does, so an interrupt handler can end a wait.

## The capture service

`Sniffer::capture()` answers `capturing::Snapshot`, the capture's values a frame shows, from one read of the capture service's state.

### Reading its state

```rust
let capture = sniffer.capture();
let npcap = capture.npcap;                      // None until checked, then Ok(Npcap) or Err(Defect)
let state = capture.state;                      // CaptureState
let choice = capture.choice;                    // Choice, Automatic or Chosen(AdapterId)
let source = capture.source;                    // Source: what the capture would use now, and why
let can_start = capture.can_start();            // whether a start would open a run now
let peers = capture.peer_count;                 // everyone seen in this session; sniffer.sightings() lists them
let device_choice = capture.device_choice;      // DeviceChoice, AllDevices or Device([u8; 6])
let other_devices = capture.other_devices;      // packets from other devices left out
let can_tell = capture.can_tell_devices_apart;  // false once a chosen capture saw no hardware address
let process_choice = capture.process_choice;    // Option<ProcessName>, the one process whose packets count
let other_processes = capture.other_processes;  // packets from other processes left out
let process_failure = capture.process_failure;  // Option<Message>, why the last process reading failed

let adapters = sniffer.adapters();
let listed = adapters.listed;                   // Vec<Adapter>, every adapter Npcap can capture on
let automatic = adapters.automatic;             // Option<CaptureAdapter>, Automatic's pick

let handled = sniffer.handled();                // Handled: kept, before_console_sent, left_out
let counted = handled.total();                  // every datagram the peer table counted
```

`Snapshot::is_npcap_ready()` says Npcap was found fit to capture.
`Snapshot::has_ended()` says the capture is over for good: it stopped and it failed, Npcap isn't ready, or no adapter is left to capture on, so a watch ends rather than waits.
`Snapshot::can_start()` says a start would open a run now, and `Snapshot::start_refusal` says why it wouldn't.
`Sniffer::handled()` is a light read with no copy of the capture state, for a caller that polls the count, such as the benchmark.

| Type                      | Values                                                                                                                                                                                                                                                                                  |
| ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `npcap::Npcap`            | `version: Version`, `access: CaptureAccess` (`StandardUser` or `Administrators`)                                                                                                                                                                                                   |
| `npcap::Defect`     | `Missing`, `Broken`, `Outdated(Version)`; a window links to npcap.com for each                                                                                                                                                                                                     |
| `capturing::CaptureState` | `Stopped`; `Capturing { run, statistics: Option<Statistics> }`, `None` until Npcap's first report; `Paused { run, reason: PauseReason }`; `Failed { run, reason }`                                                                                                                      |
| `capturing::PauseReason`  | `Adapter`, the adapter went away, `Process`, the chosen process isn't running, or `You`, you typed pause                                                                                                                                                                                                                          |
| `capturing::Snapshot`     | `npcap`, `source`, `is_following_adapters`, `address_watch_failure`, `offer`, `state`, `peer_count`, `device_choice`, `other_devices`, `can_tell_devices_apart`, `packets_before_console_sent`, `addresses_before_console_sent`, `left_out`, `unread_ipv6`, `unread_teredo`, `choice`, `start_refusal`, `process_choice`, `other_processes` and `process_failure`, the frame's values from one read |
| `capturing::Adapters`     | `listed: Vec<Adapter>`, `automatic: Option<CaptureAdapter>`                                                                                                                                                                                                                             |
| `capturing::Handled`      | `kept`, the packets the peer table kept; `before_console_sent`; `left_out`; `total()` adds them                                                                                                                                                                                       |
| `capturing::Run`          | `number: RunNumber`, `adapter: CaptureAdapter`                                                                                                                                                                                                                                          |
| `capture::Statistics`     | `received` and `dropped`, the packets Npcap processed, filtered or not, and dropped in this run, every `capture::STATISTICS_INTERVAL`, 1 second                                                                                                                                         |
| `capturing::Source`       | `Unchecked`, while Npcap is missing or broken or the adapters aren't listed yet; `Found(CaptureAdapter)`; `Absent(Absence)`, no adapter to use; `Unlisted(ListFailure)`, why Sniffer has no usable adapter list, such as a console adapter whose netmask it can't read                  |
| `adapter::Absence`        | why `Source` is `Absent`: `NoAdapter`, `UnknownAdapter(AdapterId)`, a named one that isn't listed, or `NoAddress(AdapterId)`, a named one with no IPv4 address                                                                                                                          |

`CaptureState::run()` gives the run of an open, paused or failed capture, and `live_run()` gives only the open one.
`CaptureState::statistics()` gives the live run's last kernel counters, `failure()` gives a failed run's reason, `pause_reason()` gives why a paused capture stopped, and `is_over()` is true for `Stopped` and `Failed`.

A pause whose reason is `Adapter` means the adapter went away, as when Mobile Hotspot turns off, and the capture resumes on its own.
A pause whose reason is `You` ends only when you resume, and an adapter that comes back never resumes it.
A pause during an adapter pause changes its reason to `You`, so only your resume ends it.
A capture that fails mid-run pauses the same way and keeps its peers, so a resume after it carries the list on.
A console capture waits for an adapter that shares the same way, a chosen one for the same ID, and this PC's capture for whichever adapter now reaches the internet.
Each resume starts a new run, so the feed sends `Paused(old)` and then `Resumed(new)`.
While paused, the capture run is closed, so no packet is read or counted, and a packet during the pause is never seen later.
The session model stops its clock on `Paused` and starts it again on `Resumed`, so a relay stream's gaps never span a pause.
`Snapshot::offer` names a console adapter that appeared while the capture runs on this PC.

### Adapters

| Type                        | Fields                                                                                                                                                    |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `adapter::Adapter`          | `name`, `description`, `addresses: Vec<InterfaceAddress>`; `id()` gives its `AdapterId`                                                                   |
| `adapter::InterfaceAddress` | `address: Ipv4Addr`, `network: Subnet`                                                                                                              |
| `adapter::CaptureAdapter`   | `name`, `description`, `network`, `origin`; `id()`                                                                                                        |
| `adapter::Origin`           | `Console(Sharing)`, `ThisComputer`, `Chosen`; the app names each as Windows Settings does, in `wording::origin`                                           |
| `adapter::Sharing`          | `MobileHotspot`, `InternetConnectionSharing`                                                                                                              |
| `adapter::AdapterId`        | the adapter's Windows ID, the GUID in its Npcap name, shown with `Display`; `AdapterId::of(name)` puts it in capitals and drops the `\Device\NPF_` prefix |
| `adapter::Choice`           | `Automatic` (the default), `Chosen(AdapterId)`                                                                                                            |

A dropdown lists `sniffer.adapters().listed` and marks `automatic`; choosing one calls `sniffer.choose(choice)`.

### Commands

| Method                                                     | What it does                                                                                                                                                                                       |
| ---------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Sniffer::ready(&[Need::Started(choice)], ..)`              | Sets the choice when one is given, and starts capturing on the chosen adapter with an empty peer list; `Snapshot::start_refusal` says why a start was refused |
| `Sniffer::choose(Choice)`                                  | Sets Automatic or a named adapter for the next start, without restarting a run                                                                                                                     |
| `Sniffer::choose_device(DeviceChoice)`                     | Sets which device's datagrams count, for the packets after it, without clearing the table                                                                                                          |
| `Sniffer::choose_process(Option<ProcessName>)`             | Sets the one process whose datagrams count on this PC's own traffic, or every process with `None`, for the packets after it |
| `Sniffer::device_choice()`                                 | The device saved in `Sniffer.sqlite`, which `assemble` copies into the capture                                                                                                                     |
| `Sniffer::pause()`                                         | Closes the capture run and answers `Waited<PauseAnswer>`: paused with the run, already paused with the run, not capturing, or stopped                                                              |
| `Sniffer::resume()`                                        | Opens a new run on the paused adapter and answers `Waited<ResumeAnswer>`: resumed with the new run, not paused, no adapter, or stopped                                                             |
| `Sniffer::stop()`                                          | Stops every service and consumes the Sniffer; no peer stays in memory, and the history it saves stays on disk                                                                                      |
| `Sniffer::stop_within(longest)`                            | Stops every service, waiting at most `longest` for each one                                                                                                                                        |
| `Recording::finish()`                                      | Stops the capture and waits for the close its stop caused to reach the recording                                                                                                                   |
| `Sniffer::record(path, create)`                            | Joins the capture feed and writes every item to a file                                                                                                                                             |

`StartAnswer` is `Started(Run)` or `Refused(StartRefusal)`.
`StartRefusal` is `Stopped`, the service ended; `Unchecked`, Npcap is still being checked; `Npcap(Defect)`; `NoAutomaticAdapter`; `UnknownAdapter(AdapterId)`; `AdapterWithoutAddress(AdapterId)`; or `Unlisted(ListFailure)`.
`PauseAnswer` is `Paused(RunNumber)`, `AlreadyPaused(RunNumber)`, `NotCapturing` or `Stopped`.
`ResumeAnswer` is `Resumed(Run)`, `NotPaused`, `NoAdapter` or `Stopped`.
A resume while the paused adapter is still missing answers `NoAdapter` and keeps the capture paused.
A stop while paused closes the paused run, so the feed sends `Closed`.
`ListFailure` is `NotLoaded`, Npcap isn't loaded yet; `Npcap(NpcapError)`, libpcap's failure; or `ConsoleNetmask { adapter, host, problem }`, a console adapter whose netmask Sniffer can't read.
`message::Message` is text from outside the engine, such as libpcap's error or a panic payload; the engine never writes it, and the app prints it.
`capture::Fault` says why a run failed: `Npcap(NpcapError)`, libpcap's failure; `UnreadableLink(i32)`, a link type it can't read; `Unopened(Unopened)`, a capture that couldn't start; `Panicked(Message)`, a capture thread that panicked with text; `PanickedUnsaid`, a capture thread that panicked without a reason; `Vanished`, a thread that ended without saying why; or `EndedOnItsOwn`, a capture that ended by itself.
`capture::NpcapError` is `Said(Message)`, libpcap's own words, or a failure libpcap left without words: `NoText`, `NulInText`, `TimedOut`, `NoMorePackets`, `NoHeader`, `NoData` or `NoExport(name)`; the app words it in `wording::capture_failure`.
`capture::Unopened` is `NotLoaded`, before Npcap is loaded, or `Thread(Message)`, the capture thread Windows couldn't start.
The app writes every sentence for these, so the engine reports a kind and never the words a person reads.
`Snapshot::start_refusal` answers the reason a start would give now, and `Sniffer::ready(&[Need::Settled(choice)], ..)` waits until the Npcap check and the adapter list have finished.

```rust
use sniffer_engine::adapter::{AdapterId, Choice};
use sniffer_engine::service::Waited;
use sniffer_engine::sniffer::{Need, Readiness};

let choice = Choice::Chosen(AdapterId::of(&adapter.name));
let run = match sniffer.ready(&[Need::Started(Some(choice))], None, &|| false) {
    Readiness::Ready => sniffer.capture().state.live_run().cloned(),
    Readiness::Stopped(_) | Readiness::Late(_) | Readiness::Interrupted => None,
};

use sniffer_engine::capturing::{PauseAnswer, ResumeAnswer};

let paused = matches!(sniffer.pause(), Waited::Ready(PauseAnswer::Paused(_)));
let resumed = matches!(sniffer.resume(), Waited::Ready(ResumeAnswer::Resumed(_)));
```

### Watching one device

`watching::DeviceChoice` is `AllDevices`, the default, or `Device([u8; 6])`.
`DeviceChoice::parse(text)` takes `all` in any case, six pairs of hexadecimal digits separated by `:` or `-`, three groups of four separated by `.`, or twelve digits with no separator, in any case.
`Display` writes `all` or the address in capitals with colons, such as `A4:FC:77:01:02:03`.
`text::HardwareAddress([u8; 6])` writes that form, the one a recording, a device choice and `sniffer devices` share.
`HardwareAddress::parse(text)` reads the hardware forms `DeviceChoice::parse` takes, with hexadecimal digits only, for a device choice and for the hotspot clients Windows lists.

With a device chosen, a datagram is kept only when `Datagram.local_hardware` equals it, in either direction.
A datagram with `local_hardware` `None` is left out, and `Snapshot::can_tell_devices_apart` turns false, so the frame can say the adapter can't tell devices apart.
`Snapshot::other_devices` counts the datagrams from every other device, and none of them reaches the feed or the table.
A new choice applies to the packets after it and never clears the table, and a new run resets `other_devices` and `can_tell_devices_apart` with the table.

### Watching one process

`processes::ProcessName` holds a program's file name, such as `cs2.exe`; `ProcessName::new(text)` trims it and refuses an empty one, and `is_named(wanted)` matches the whole name or the name without `.exe`, in any case.
`CaptureSystem::read_processes()` answers `Result<processes::Reading, Message>`: every running `Process { id, name }` and every UDP `Endpoint { address, port, process }`.
`processes::read()` reads them from `GetExtendedUdpTable` with `UDP_TABLE_OWNER_PID` for IPv4 and IPv6, and from a Toolhelp process snapshot, `CreateToolhelp32Snapshot` with `TH32CS_SNAPPROCESS`, which names every process without opening it.
The capturing service reads them once a second, the statistics interval, while a run on `Origin::ThisComputer` is open or paused, and at once when a datagram this PC sent leaves from a port the last reading lacked, at most once per port per reading.
A datagram's owner is the endpoint on its local port bound to its local address, else to the unspecified address of its family, else to `::`, a dual-stack socket.
`Peers::process(address)` and `Sighting.process` name the owner of a kept peer's latest packet that had one, kept beside the peer table rather than in each `Peer`, so a console capture's peers hold no extra bytes.
With a process chosen on a this-PC run, a datagram whose owner isn't that process is counted in `other_processes` and never reaches the feed or the table.
A reading with no process of that name pauses a live run with `PauseReason::Process`, and a reading with one opens a new run, as the adapter pause does; a pause you typed is never resumed by a reading.
A run on any other origin ignores the choice, since a console's packets have no process on the PC.
A failed reading keeps the owners and the state from the last one that worked, and sets `process_failure` until a reading works.

### The feed

`capturing::Feed` is the ordered stream of every packet the peer table admits: `Started(Run)`, `Resumed(Run)`, `Datagram(Datagram)`, `Paused(Closing)` and `Closed(Closing)`.
A `Closing` holds the run's number and the last kernel statistics it reported, so a pause or a close keeps the last second's counts.
A run that is created and fails to open is announced as started and then closed, so a recording of a failed start still names its run.
Each change to the capture names the transitions it made, and the feed sends exactly those, so a run that fails while its adapter moves is announced as paused and then resumed, whether the listing that finds the adapter comes with the failure or after it.
`Sniffer::record` is the front end's way onto the feed; the recorder subscribes once, before `Need::Started` starts the capture, so it always hears the run's `Started`.

Packets from addresses before the console sent to them, with their distinct addresses, and packets left out of a full table never reach the feed.
The kernel's statistics reach it once more with the run's last counts, on a pause or a close.
`Subscription::History` hears the same feed in batches, `Vec<Feed>`: the packets that waited behind each other share one letter, at most 64, a run's change goes out at once with the packets before it, and the batch goes out as soon as the capture service has nothing left to read, so a lone packet is never held back.
`Subscription::Peers` carries a second stream, one address when the peer table first keeps it, so its subscriber hears each new peer once instead of every packet.
`Subscription::Syns` carries a third, a `datagram::Syn` for each TCP SYN a peer sends to the console, kept only from an address the peer table holds, on the chosen device and in the open run, and it adds nothing to the feed or to its counts.

## Peers

| Type                       | Fields                                                                                                                                                                                                                                                                                                         |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `peers::Peers` | `record(Datagram, limit) -> Admission`, `iter()`, which knows its length, `get(IpAddr)`, `count()`, `is_empty()`; a clone shares the peers in chunks of 16 until a packet changes one |
| `peers::Admission`         | `Kept { is_new }`, `Unanswered`, `LeftOut`                                                                                                                                                                                                                                                                     |
| `peers::Peer`              | `address: IpAddr`, `flow: Flow`, `last_packet: SystemTime`                                                                                                                                                                                                                                                     |
| `peers::Flow`              | `remote_ports: PortTrail`, `local_ports: PortTrail`, `sent: Traffic`, `received: Traffic`, `sent_rates: Rates`, `received_rates: Rates`, `received_gaps: Gaps`, `hops: Option<HopTrail>`, what every datagram adds, kept once for a peer and once for each of its joins in history                                                       |
| `peers::Traffic`           | `packets`, `bytes`, `sizes: Option<sizes::Sizes>`, the smallest and largest packet each way, `None` before a packet; `average_size()` reads the totals                                                                                                                                                         |
| `hops::HopTrail`           | `last: u8`, the last hop limit a received packet carried, and `changes: u32`; `hops()` is `start()` minus `last`, with `start()` the nearest of 64, 128 and 255 at or above it; live only, never stored in history |
| `ports::PortTrail`         | `first: u16`, `last: u16`, `between: Between`, `has_more: bool`, `changes: u32`; the app words it in `wording::port_trail`                                                                                                                                                  |
| `ports::Between`      | `ports()` and `count()`, the first 8 distinct ports a side used between its first and last                                                                                                                                                                                                                     |
| `ports::BETWEEN_LIMIT`     | 8, the ports a trail keeps between its first and last                                                                                                                                                                                                                                                          |
| `rates::Rate`              | `packets: u32`, `bytes: u64`, one whole second's count; the app words it in `wording::rate`                                                                                                                                                                                                               |
| `rates::Factors`           | `packets` and `bytes`, each an `Option<Factor>` of `whole` and `tenths`; `rates::factors(&[Rate])` answers each peer's factor over the mean of the peers with a packet, or `None` when none had one, and `Sighting::rate_factors` holds it for a shown peer with traffic |
| `rates::Rates`             | `add(time, bytes)`, `at(now) -> Rate`, `finish(now) -> bool`, `peaks(now) -> Peaks`                                                                                                                                                                                                                            |
| `rates::Peak`              | `rate: Rate`, `start: SystemTime`, the whole second a peak happened                                                                                                                                                                                                                                            |
| `rates::Peaks`             | `packets: Option<Peak>`, `bytes: Option<Peak>`                                                                                                                                                                                                                                                                 |
| `peers::PEER_LIMIT`        | 20,000, the most peers one run keeps                                                                                                                                                                                                                                                                           |
| `sizes::Sizes`             | `smallest`, `largest`, the packet sizes in one direction in bytes                                                                                                                                                                                                                                              |
| `sizes::Average`           | `whole`, `tenths`, the average packet size in bytes                                                                                                                                                                                                                                                            |
| `gaps::Gaps`               | the latest 64 gaps between packets received from a peer, each in microseconds; `add(time)` and `spread() -> Option<Spread>`                                                                                                                                                                                    |
| `analysis::Spread`         | `count`, `minimum`, `lower_quartile`, `median`, `upper_quartile` and `maximum`, at the nearest rank                                                                                                                                                                                                            |
| `analysis::Counts`         | `lengths`, `source_ports`, `destination_ports`, `hop_limits`, `differentiated_services` and `congestion`, each an `analysis::Counted`, a map from a value to the packets that had it, then `fragmentation: FragmentationCounts`, and `with_header` and `without_header`, the packets that carry the IP header fields or lack them; one direction of a peer's packets, from `Series::counts(direction)` |
| `analysis::FragmentationCounts` | `forbidden`, `allowed`, `zero_identification` and `nonzero_identification`, the IPv4 packets that set Don't Fragment, clear it, or had an identification of zero or not |
| `datagram::Datagram`       | `remote: IpAddr`, `reading: AddressReading`, `local: IpAddr`, `sender_hardware: Option<[u8; 6]>`, the frame's sender, `local_hardware: Option<[u8; 6]>`, the local device's address, the source for `Sent` and the destination for `Received`, `ports: Ports { local, remote }`, `direction: Direction`, `bytes: u16`, the IP packet's length, header included, `header: Option<Header>`, `None` for a packet read from a recording older than version 4, `time` |
| `datagram::Syn`            | `remote: IpAddr`, `local: IpAddr`, `sender_hardware` and `local_hardware: Option<[u8; 6]>`, `ports: Ports { local, remote }`, the console's port the peer tried and the peer's own, and `time`, a TCP SYN with no ACK that a peer sent to the console, from `FrameReading::of` |
| `datagram::FrameReading` | `Datagram(Datagram)`, `Unread(Unread)`, `Arp(Claim)` or `Syn(Syn)`, what `FrameReading::of` reads one frame as, or `None` for a frame Sniffer leaves out |
| `datagram::Header`         | `hop_limit: u8`, `differentiated_services: u8`, `congestion: u8` and `fragmentation: Option<Fragmentation>`, the fields of the IP header a recording keeps, read from an IPv4 or IPv6 packet |
| `datagram::Fragmentation`  | `is_forbidden: bool`, the Don't Fragment flag, and `has_zero_identification: bool`, in an IPv4 packet only |
| `datagram::AddressReading` | `Ipv4Header`, `Ipv6Header`, `TeredoAddress`, how `remote` was read                                                                                                                                                                                                                                             |
| `datagram::Direction`      | `Sent`, `Received`                                                                                                                                                                                                                                                                                             |

```rust
let rows: Vec<_> = sniffer
    .sightings()
    .rows
    .into_iter()
    .filter_map(|row| row.traffic.map(|traffic| (row.address, traffic.received.packets, traffic.last_packet)))
    .collect();
```

A rate counts the packets whose `Datagram.time` falls in one whole second, never the time Sniffer handled them.
`Rates::at(now)` gives the last whole second that ended before `now`, so a peer silent since then shows zero.
`Rates::peaks(now)` gives the highest whole second for packets and for bytes, each with the second's start, and a tie keeps the earlier second.
A `PortTrail` counts the packets whose port differs from the packet before it on that side, keeps the ports seen between the first and the last in first-seen order up to `ports::BETWEEN_LIMIT`, and sets `has_more`, shown as `and more`, when it saw a port past that limit.
`Flow::remote_ports` is the peer's side and `Flow::local_ports` the console's, each advanced by every datagram in both directions.

Gaps are between packets received from the peer, by each packet's own time, and keep the latest 64, so `Gaps::spread()` is `None` until the peer has two received packets, and a packet whose time is before the previous one's adds a gap of 0.

`Traffic::sizes` holds the smallest and largest `Datagram.bytes` of that direction, and `Traffic::average_size()` answers `sizes::Average { whole, tenths }`, the stored bytes divided by the stored packets with no floating point, or `None` for no packets.
`text::size(bytes)` writes a size in 1,000-byte units, the ones `wording::traffic` writes a `Traffic` in.
`text::average_size(average)` writes an `Average` on the same ladder, with one decimal below 1,000 bytes too.
`text::grouped(number)` writes a count with a comma between each group of three digits, such as `1,234,567`, as the app's counts and the benchmark's table show them.

## Saving the peer table

`export::csv(&sightings, now)` and `export::json(&sightings, now)` write the rows `sniffer watch` shows, in its order, with hidden peers left out.
`now` is the read time a rate and a peak are counted against, so a rate is the last whole second that ended before it, and a peak is a whole second that ended before it.
Both writers use one column list, so a new column is one line in the engine and appears in both files.
`export::join_json(&join)` writes one `StoredJoin` as the object `sniffer peer --json` lists under `history.sessions`: its `sniff`, `session_first_seen` and `session_last_seen`, then the traffic, port and gap columns of the file, written by the same code under the same names, without the two rate columns a saved join has no rate for.
`export::json_row(&sighting, now)` writes one row, which `sniffer peer --json` and `sniffer type --json` print, and `export::json_text`, `export::seconds_text` and `export::owner_key` write a text, a duration and an owner as the file does, so the app's `--json` output writes every value as `watch --save FILE.json` does.

```text
address, country, country_source, country_source_date, sent_bytes, sent_packets,
sent_smallest_packet, sent_largest_packet, sent_rate_packets, sent_rate_bytes,
sent_packets_peak, sent_packets_peak_bytes, sent_packets_peak_at,
sent_bytes_peak_packets, sent_bytes_peak, sent_bytes_peak_at,
received_bytes, received_packets, received_smallest_packet, received_largest_packet,
received_rate_packets, received_rate_bytes, received_packets_peak,
received_packets_peak_bytes, received_packets_peak_at, received_bytes_peak_packets,
received_bytes_peak, received_bytes_peak_at, remote_ports_first, remote_ports_last,
remote_ports_between, remote_ports_has_more, remote_ports_changes, local_ports_first,
local_ports_last, local_ports_between, local_ports_has_more, local_ports_changes,
received_gap_count, received_gap_smallest, received_gap_lower_quartile,
received_gap_median, received_gap_upper_quartile, received_gap_largest, hop_limit, hops,
hops_changes, last_packet,
region, city, place_source, place_source_date, network_number, network_name,
network_source, network_source_date, type, matched_kind, matched_name, matched_network,
is_type_stale, is_provisional, classification_source, classification_source_date,
organization, organization_source, organization_source_date, hostname,
is_hostname_verified, hostname_source, hostname_source_date, label, owner, process, session_kind,
session_state, session_rejoins, session_first_seen, session_last_seen,
session_last_rejoin, session_stayed_seconds
```

| Column                                                                                                                                                                                          | Holds                                                |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------- |
| `address`                                                                                                                                                                                       | `Sighting.address`, IPv4 or IPv6                     |
| `country`, `country_source`, `country_source_date`                                                                                                                                              | `Sighting.country` and its source                    |
| `sent_bytes`, `sent_packets`, `sent_smallest_packet`, `sent_largest_packet`, `sent_rate_packets`, `sent_rate_bytes`                                                                             | the sent `TrafficSighting` and its rate at `now`     |
| `sent_packets_peak`, `sent_packets_peak_bytes`, `sent_packets_peak_at`                                                                                                                          | the sent `Rates`' packet peak at `now`, its bytes and that second's start |
| `sent_bytes_peak_packets`, `sent_bytes_peak`, `sent_bytes_peak_at`                                                                                                                              | the sent `Rates`' byte peak at `now`, its packets and that second's start |
| `received_bytes`, `received_packets`, `received_smallest_packet`, `received_largest_packet`, `received_rate_packets`, `received_rate_bytes`                                                     | the received `TrafficSighting` and its rate at `now` |
| `received_packets_peak`, `received_packets_peak_bytes`, `received_packets_peak_at`                                                                                                              | the received `Rates`' packet peak at `now`, its bytes and that second's start |
| `received_bytes_peak_packets`, `received_bytes_peak`, `received_bytes_peak_at`                                                                                                                  | the received `Rates`' byte peak at `now`, its packets and that second's start |
| `remote_ports_first`, `remote_ports_last`, `remote_ports_between`, `remote_ports_has_more`, `remote_ports_changes`                                                                              | `TrafficSighting.remote_ports`                       |
| `local_ports_first`, `local_ports_last`, `local_ports_between`, `local_ports_has_more`, `local_ports_changes`                                                                                   | `TrafficSighting.local_ports`                        |
| `received_gap_count`, `received_gap_smallest`, `received_gap_lower_quartile`, `received_gap_median`, `received_gap_upper_quartile`, `received_gap_largest`                                     | `TrafficSighting.received_gaps`, each in microseconds |
| `hop_limit`, `hops`, `hops_changes`                                                                                                                                                             | `TrafficSighting.hops`: the last hop limit, its count of hops and its changes |
| `last_packet`                                                                                                                                                                                   | `TrafficSighting.last_packet`                        |
| `region`, `city`, `place_source`, `place_source_date`                                                                                                                                           | `Sighting.place` and its source                      |
| `network_number`, `network_name`, `network_source`, `network_source_date`                                                                                                                       | `Sighting.network` and its source                    |
| `type`, `matched_kind`, `matched_name`, `matched_network`, `is_type_stale`, `is_provisional`, `classification_source`, `classification_source_date`                                             | `Sighting.classification` and its source             |
| `organization`, `organization_source`, `organization_source_date`                                                                                                                               | the RDAP organization and its source                 |
| `hostname`, `is_hostname_verified`, `hostname_source`, `hostname_source_date`                                                                                                                   | the reverse DNS answer and its source                |
| `label`                                                                                                                                                                                         | your label                                           |
| `owner`                                                                                                                                                                                         | `Sighting.owner`, `unlisted`, `company` or `party-host` |
| `process`                                                                                                                                                                                       | `Sighting.process`, the process name, empty or `null` for a console's peers |
| `session_kind`, `session_state`, `session_rejoins`, `session_first_seen`, `session_last_seen`, `session_last_rejoin`, `session_stayed_seconds`                                 | `Sighting.session`                                   |

A value the row does not hold is an empty field in CSV and `null` in JSON, and a measured zero stays 0.
`last_packet`, the session times, each `*_peak_at` and every `*_source_date` are RFC 3339 UTC, with a fraction only when the time has one, and `session_stayed_seconds` is a raw number of seconds, with a fraction when the stay has one.
`text::rfc3339(time)` writes that form, with a fraction only when the time has one.
`session_kind` is `unconfirmed`, `player`, `relay` or `service`; `session_state` is `joined`, `left`, `paused` or `no-direct-link`.
`owner` is the class `sniffer analyse` gives the address from its network, `unlisted`, `company` or `party-host`.
`matched_kind` is `list`, `company`, `network`, `hostname`, `registration` or `nothing`.
`country_source`, `place_source`, `network_source`, `classification_source`, `organization_source` and `hostname_source` hold the origin that gave the value, as `OWNER KEY`, `RDAP` or `reverse DNS`, and the `*_source_date` column beside each holds that source's `as_of`.
`network_number` is the AS number, and `network_name` is the name that goes with it, empty when the source named no name.
`remote_ports_first` and `local_ports_first` are the first port each side used, `*_last` the last, `*_between` the kept ports in first-seen order, `*_has_more` says a port past the kept eight arrived, and `*_changes` counts the port changes.
`received_gap_count`, `received_gap_smallest`, `received_gap_lower_quartile`, `received_gap_median`, `received_gap_upper_quartile` and `received_gap_largest` hold `TrafficSighting.received_gaps`, with `count` a number of gaps and the other five in microseconds.
`sent_packets_peak` and `sent_bytes_peak` are the sent `Rates`' highest packet and byte counts in a whole second, and `sent_packets_peak_bytes` and `sent_bytes_peak_packets` are the other count in that same second, so the packets and bytes peaks can fall in different seconds.
CSV follows RFC 4180 with CRLF line ends and a header row, and a field with a comma, quote or line break is quoted with its quotes doubled.
A CSV field that starts with `=`, `+`, `-` or `@` gets a leading `'`, so a hostile hostname or label cannot run as a spreadsheet formula.
JSON is one array of objects with the same names as keys, and every number is written with all its digits, never rounded.
`storage::SavedFile::at(path, policy)` is a file you name for Sniffer to save, and it first deletes the parts a killed run left beside it: only a file named `<name>.part.<process>-<stage>` whose lock it can take, holding that lock while it deletes, so a second save to the same file never sweeps the first one's part in flight.
`SavedFile::save(bytes)` writes a new sibling part, locks, flushes and syncs it, then publishes it by its `storage::Policy`, and removes the part whether or not that worked.
`Policy::Replace`, which `watch --save` uses, replaces the path through the shared replace the cache uses, so a reader sees the old file or the new one, never half of either.
`Policy::KeepExisting`, which `analyse --save` uses, publishes with a hard link, so the file system refuses a file or folder already at the path in one step.
A failed save is a `storage::SaveFailure`: `AlreadyExists` and `DriveCannotHold`, a drive with no hard links, come only from `KeepExisting`, and `Other` holds the system's error.
A device's line is not a peer row.

## Local devices

`devices::Devices`, which the capture service holds and `sniffer.sightings().devices` lists, keeps the device that sent each packet a capture kept, by its hardware address, in the order it first sent.
`Devices::count()` is how many it keeps, and a snapshot shares the devices, so a packet from a known device copies nothing.
`sniffer.neighbours(&adapter)` adds what Windows already knows without capturing: the neighbour table rows of that adapter's interface, and the Mobile Hotspot clients while a hotspot runs.
It merges the three sources by hardware address, keeps every address a source named without duplicates, and says which sources named each device.
`datagram::FrameReading::of(frame, link, network, time, special)` reads each frame once, and an ARP request or reply as `FrameReading::Arp`, a `Claim` of its sender, which the capture reports as `capture::Observation::Arp`; `Claim::sent_by(&datagram)` reads the sender of a datagram the PC's side sent.
A capture ends with `capture::Observation::Ended(capture::Conclusion)`: `Finished`, `Stopped`, or `Failed(Fault)` with the kind of failure.
`arp::Watch`, which `capturing::Capturing` resets with each run, remembers each address's hardware address and each hardware address's address, and `sniffer.arp_warnings()` lists its `arp::Warning`s in the order they came: `AddressMoved { address, was, now }`, an address that changed hardware address, and `HardwareHoldsTwo { hardware, was, now }`, a hardware address that changed address.
It reads the neighbour table and the client list, and never sends an ARP request, ping or scan.
It works while no capture runs, since the capture service lists the adapters and keeps an empty device list.

```rust
use sniffer_engine::capturing::Source;

let adapter = match sniffer.capture().source {
    Source::Found(adapter) => Some(adapter),
    Source::Unchecked | Source::Absent(_) | Source::Unlisted(_) => None,
};
if let Some(adapter) = adapter {
    let neighbourhood = sniffer.neighbours(&adapter);
    for neighbour in &neighbourhood.neighbours {
        // neighbour.hardware, neighbour.addresses, neighbour.seen_by and neighbour.maker
    }
    for problem in &neighbourhood.problems {
        // problem is Table(Message) or Hotspot(Message), and the app words it
    }
}
```

| Type                        | Fields                                                                                                                                        |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `devices::Neighbour`        | `hardware: [u8; 6]`, `addresses: Vec<IpAddr>`, `seen_by: SeenBy`, `maker: Option<Sourced<String>>`, from the IEEE list                        |
| `devices::SeenBy`           | `is_neighbour_table`, `is_mobile_hotspot`, `is_captured`; the app words them in `wording::seen_by`, in a fixed order |
| `devices::Neighbourhood`    | `neighbours: Vec<Neighbour>`, `problems: Vec<NeighbourProblem>`                                                                               |
| `devices::NeighbourProblem` | `Table(Message)`, the neighbour table could not be read; `Hotspot(Message)`, the client list could not be read                                |
| `devices::Neighbours`       | the trait a system implements, with the one method `read(&self, adapter: &CaptureAdapter) -> Reading`                                         |
| `devices::Reading`          | `neighbour_table: Result<Vec<NeighbourRow>, Message>`, `hotspot: Hotspot`, `own_hardware: Vec<[u8; 6]>`                                       |
| `devices::NeighbourRow`     | `hardware: [u8; 6]`, `addresses: Vec<IpAddr>`, `state: NeighbourState`                                                                        |
| `devices::NeighbourState`   | `Usable`, `Unreachable`, `Incomplete`; the last two rows are left out                                                                         |
| `devices::Hotspot`          | `NotRunning`, `Clients(Vec<NeighbourRow>)`, `Unreadable(Message)`                                                                             |
| `devices::NoNeighbours`     | the `Neighbours` system that names nothing, for tests and a platform with no neighbour table                                                  |

`devices::merge(reading, captured)` is the portable merge, so a fake `Neighbours` covers every source and every row left out.
`devices::WindowsNeighbours` reads `GetIpNetTable2` for the adapter's interface, `GetAdaptersAddresses` for the interface and the PC's own hardware addresses, and the tethering manager for the hotspot clients.
A hardware address whose multicast bit is set, the broadcast address, the all-zero address and the PC's own hardware addresses are never devices.

## Where a peer is

`location::Locations` owns the countries, networks and cities databases and the IANA special blocks.
`Locations::built_in()` reads the DB-IP, ip-location-db and IANA data built into the .exe, no network involved.
`Sniffer::locations()` answers the `Locations` built from the lists the lists service holds, so one snapshot gives one answer.
A frame of the watch view builds that snapshot once, and `Lists::observe_in` and `Lists::located_in` read every peer's type, network and place from it.
`location::Locations::locate(impl Into<IpAddr>) -> Location` reads that snapshot, `Locations::place` reads its city database and answers only when the city's country is the one its countries database gives, and `Locations::is_public` reads its special blocks, for either family.

| Type                    | Fields                                                            |
| ----------------------- | ----------------------------------------------------------------- |
| `location::Location`    | `country: Option<Country>`, `network: Option<NetworkName>`        |
| `location::Country`     | `code`, ISO 3166 alpha-2                                          |
| `location::NetworkName` | `number: AsNumber`, the AS number; `name`                         |
| `location::AsNumber`    | the AS number, written `AS64512`                                  |
| `location::Place`       | `region: Option<String>`, `city: Option<String>`                  |

```rust
let locations = sniffer.locations();
let location = locations.locate(peer.address);
let country = location.country.map(|country| country.code).unwrap_or_default();
let is_public = locations.is_public(peer.address);
```

`special::is_public(impl Into<IpAddr>)` says whether an address is a public one, from the built-in IANA special-purpose registries, one per family.
It never changes with a list refresh; a `Locations` snapshot's `is_public` reads the special list that snapshot holds.

## Where a value came from

`source::Source` says which list or lookup gave a value: `origin` is `Origin::List(Provider)`, `Origin::Rdap` or `Origin::ReverseDns`, and `as_of` is when that list was downloaded or built into the .exe, or when that lookup answered.
`source::Provider` holds the catalogue entry's `key()` and `owner()`, so a source name can't drift from the list's own entry.
The app words a source in `wording::source`, and `source::Sourced<T>` pairs a `value` with its `source`.
`source::built_at()` is the date written into the .exe by `crates/engine/build.rs`, and it dates every built-in list.

| Type               | Values                                                                                                        |
| ------------------ | ------------------------------------------------------------------------------------------------------------- |
| `source::Origin`   | `List(Provider)`, `Rdap`, `ReverseDns`                                                                      |
| `source::Source`   | `origin: Origin`, `as_of: SystemTime`                                                                         |
| `source::Sourced`  | `value: T`, `source: Source`                                                                                  |
| `details::Located` | `country: Option<Sourced<Country>>`, `place: Option<Sourced<Place>>`, `network: Option<Sourced<NetworkName>>` |
| `location::Zone`   | An IANA time zone name, `as_str()`, such as `America/Chicago`                                                 |

`Sniffer::sightings_of(&addresses)` reads each address's place, country, network, organization and hostname, each beside its `Source`, from one read of each service, as [One read of a peer](#one-read-of-a-peer) says.
A device's maker comes with the IEEE list's source, in `Sighting`'s devices and `Neighbour::maker`.
A value no list or lookup matched is `None`, so it has no source.
`Sniffer::local_time(address)` gives a `local_time::PeerTime`: `zone: Sourced<Zone>`, the zone `Lists::zone` gives, and `time: Option<LocalTime>`, what that zone's clock reads now, which is `None` when the clock can't read the zone, and the method itself is `None` for an address with no zone.
`LocalTime` is `weekday: Weekday`, `hour`, `minute` and `utc_offset_minutes`, the offset with daylight saving time in it, and the seam is `local_time::ZoneClock`, whose `read(zone, at)` answers for one instant.
`Parts.zones` is the `ZoneClock`: `WindowsZoneClock` asks Windows' own ICU and loads `icu.dll` the first time it is asked, `NoZoneClock` reads nothing, and `ScriptedZoneClock::keeping(zone, utc_offset_minutes)` is the test's, which `TestEngine::zoning` takes.
`Lists::zone(address)` gives an address's IANA time zone as a `Sourced<Zone>`, the zone of the GeoNames place nearest to the point DB-IP City Lite gives for it, with GeoNames' `cities5000` as its `Provider` and the day that file was taken as its date, and `None` for an address whose row names no city, whose place a geofeed states, or that City Lite doesn't hold.

```rust
use sniffer_engine::source::Source;

let sightings = sniffer.sightings_of(&[address]);
if let Some(row) = sightings.rows.first() {
    if let (Some(country), Some(source)) = (&row.country, row.country_source) {
        let text = format!("{} {}", country.code, source);   // US from DB-IP dbip-country-lite, 2026-11-09
    }
    let organization_source: Option<Source> = row.organization_source;
}
```

## Connectivity

`connectivity::ConnectivityWatch::start(on_change) -> Option<Self>`, on Windows only, calls `on_change` with a `connectivity::Reach` at once and each time Windows' connectivity hint changes, until the watch is dropped: `Unknown`, `Offline`, `LocalOnly`, `Internet`, `CaptivePortal`, `Hidden`.
`connectivity::Link::from_reach` turns that into `Unsure`, `Down` or `Up`, and `Link::can_download` is true only for `Up`, so no list download or lookup starts until Windows reports the network.
Only `Down` shows a waiting lookup as `Offline`; `Unsure` shows it as pending.

## Your line

`Sniffer::line()` answers `line::Quality`, one read of the line service's state.
The service sends one ICMP echo a second to the saved target while a capture runs, and never to a peer, a player or any address from the peer table.
It starts with the other services, and sends nothing until the capture feed says a run started or resumed.

```rust
use sniffer_engine::line::Quality;

let line = sniffer.line();
let delay = line.delay.map(|delay| delay.last);   // None until the first answer
let target = sniffer.line_target();               // IpAddr, 1.1.1.1 by default
```

| Type                                         | Fields                                                                                                                                               |
| -------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `line::Quality`                            | `target: IpAddr`; `sent` and `lost`, this session's echoes and unanswered ones; `delay: Option<Delay>`; `jitter: Option<Duration>`; `log: Vec<Echo>`; `bookkeeping: Bookkeeping`, the counters `record` keeps and the app never reads |
| `line::Monitor`                              | `new(state, pinger)`, the line service's worker, which echoes the target through a `Pinger` and publishes each result to the `Quality` in `state`                |
| `line::Delay`                                | `last`, `smallest` and `largest`, the session's round-trip times                                                                                     |
| `line::Echo`                                 | `at: SystemTime`, `delay: Option<Duration>`; `None` is an unanswered echo                                                                            |
| `line::Pinger`                               | `echo(target, timeout, hop_limit) -> Reply`, the trait a test replaces, and `ping(target, timeout) -> Option<Duration>` over it                      |
| `line::Reply`                                | `Answered`, `HopLimitExceeded` or `Unreachable { kind }`, each with `from` and `delay`; `TimedOut`; `Failed { code }`, Windows' own code             |
| `line::Unreachable`                          | `Network`, `Host`, `Protocol` or `Port`, the part of the destination a router says it can't reach                                                    |
| `line::Quality::new(target)`               | a fresh state whose `delay` and `jitter` are `None`                                                                                                  |
| `line::DEFAULT_TARGET`                       | `1.1.1.1`, the target a notebook without one uses                                                                                                    |
| `line::ECHO_INTERVAL` / `line::ECHO_TIMEOUT` | 1 second between echoes and 4000 milliseconds to wait for one, Microsoft's `ping` default; a call waits for its time-out, so one echo runs at a time                                                  |
| `line::LOG_LIMIT`                            | 3,600, the latest results the log keeps, one hour at one a second                                                                                    |

`Reply::responder()` is the address that answered, and `Reply::delay()` the round-trip time Windows measured, whole milliseconds, so a reply from under a millisecond reads 0.
A `hop_limit` of `Some(n)` sets the IPv4 Time to Live, or the IPv6 Hop Limit, of that one echo, and `None` leaves the host's default.
The line sets none and counts only an `Answered` echo as answered, so a router's time exceeded or a refusal counts as lost.
`jitter` is the RFC 3550 section 6.4.1 estimate over consecutive answered round-trip times, and it is 0 from the first answer.
The line handles every run letter the capture sends, and a start or a resume records its first echo before the line counts the letter as handled, so `Need::Settled` waits for that echo.
`Sniffer::line_target()` reads the target saved in `Sniffer.sqlite`, and `StorageOnly::edit(Edit::from(SettingValue::LineTarget(target)))` saves a new one for the next `assemble`.
A front end that changes the target while a capture runs keeps the old one until it starts Sniffer again, as the saved adapter choice does.

## Settings

`setting::Setting` lists the settings a user can change by name: `CaptureAdapter`, `CaptureDevice`, `LineTarget` and `LookupsEnabled`, with `Setting::VARIANTS` in that order.
`name()` is the stable dotted name, such as `line.target`, `kind()` is `Kind::Adapter`, `Device`, `Address` or `Switch`, `default_text()` is the default as it prints, and `Setting::named(name)` finds one by its exact name.
`Setting::edit(text)` turns a value into the `storage::Edit` that saves it, or `None` when the text isn't of the setting's kind, and the app words what each kind takes.
`StorageOnly::setting(setting)` and `Stored::setting(setting)` give the saved value as it prints.
A new version adds settings and never renames or removes one.

## Pinging

`ping::Prober` sends the echoes `sniffer ping` asks for, and starts no service, thread or capture, so a ping waits for no list download and no Npcap check, as `StorageOnly` opens the notebook alone.
`Prober::open(pinger, clock)` takes the `line` and `clock` of the `Parts` a command builds, and `Prober::doorbell()` is the bell a Ctrl+C rings to wake a wait.

```rust
use sniffer_engine::ping::{DEFAULT_COUNT, DEFAULT_TIMEOUT, Prober, Request};

let pinging = Prober::open(parts.line, parts.clock);
let request = Request { target, count: DEFAULT_COUNT, timeout: DEFAULT_TIMEOUT };
let mut run = pinging.ping(request)?;                 // Err(NotOneHost(address)) sends nothing
while let Some(reply) = run.next(&is_interrupted) {   // blocks for one echo, and waits the interval first
    show(&reply);                                     // a line::Reply
}
let tally = run.tally();                              // sent, answered, lost(), smallest, largest, average()
```

| Type                      | Fields                                                                                                                                             |
| ------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ping::Request`       | `target: IpAddr`, `count: u32`, `timeout: Duration`                                                                                                |
| `ping::Ping`              | `next(is_interrupted) -> Option<line::Reply>`, which sends one echo and answers `None` once `count` echoes went or the check says to stop          |
| `ping::Tally`             | `sent`, `answered`, `smallest` and `largest` of the answers, `total`, the sum of their delays, `is_interrupted`; `lost()` and `average()`                                            |
| `ping::NotOneHost`        | the address `ping` refused: `0.0.0.0`, `::`, a multicast address or `255.255.255.255`                                                              |
| `ping::DEFAULT_COUNT`     | 4, Microsoft's `ping` default                                                                                                                      |
| `ping::DEFAULT_TIMEOUT`   | 4,000 milliseconds, Microsoft's `ping` default                                                                                                     |
| `ping::INTERVAL`          | 1 second, the time from one echo's send to the next, the line's `ECHO_INTERVAL`                                                                    |

`Ping::next` and `Trace::next` check the interrupt before every echo, and `Ping::next` again while it waits out the interval, so an interrupt ends a run before the next echo and never during one, which lasts at most the timeout.
Only a `line::Reply::Answered` counts as answered.
The waits go through the clock of the `Parts`, so a test steps them.

`Prober::trace(TraceRequest)` walks the route to an address the same way, and sends nothing to an address `ping` refuses:

```rust
use sniffer_engine::ping::{DEFAULT_MAXIMUM_HOPS, Step, TraceRequest};

let mut trace = pinging.trace(TraceRequest { target, maximum_hops: DEFAULT_MAXIMUM_HOPS, timeout })?;
let ending = loop {
    match trace.next(&is_interrupted) {   // sends the 3 probes of one hop, one after another
        Step::Hop(hop) => show(&hop),     // hop.number, and hop.replies, one line::Reply for each probe
        Step::Ended(ending) => break ending,
    }
};
```

| Type                         | Fields                                                                                                                        |
| ---------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `ping::TraceRequest`         | `target: IpAddr`, `maximum_hops: u8`, `timeout: Duration`; 0 hops ends at once with `OutOfHops`                               |
| `ping::Step`                 | `Hop(Hop)`, or `Ended(Ending)`, which every later call repeats                                                                |
| `ping::Hop`                  | `number: u8`, the hop limit its probes carried, and `replies`, one `line::Reply` for each probe sent, up to 3                 |
| `ping::Ending`               | `Reached`, `Unreachable { from, kind }`, `Failed { code }`, `OutOfHops` or `Interrupted`                                      |
| `ping::DEFAULT_MAXIMUM_HOPS` | 30, Microsoft's `tracert` default                                                                                             |
| `ping::PROBES_PER_HOP`       | 3, the round-trip times `tracert` shows for each hop                                                                          |

A hop ends the trace as `Reached` when any of its probes was answered by the target, as `Unreachable` when a router says the destination can't be reached, and as `Failed` when Windows could send none of its probes.
A hop is sent as three probes whatever the first one gets, and an interrupt cuts a hop short, so its `replies` can hold fewer than 3.

## The log

`log::Reader` reads `Sniffer.log`, which the engine writes, and starts no service, so it reads while another Sniffer holds the storage.
`Reader::open(folders, clock)` takes the `folders` and `clock` of the `Parts` a command builds, `Reader::read()` gives every whole line, at most `log::LOG_CEILING` bytes, and `Reader::follow(show, is_interrupted)` hands `show` each new run of lines, reading again every `log::FOLLOW_INTERVAL` until `is_interrupted` answers true or `Reader::doorbell()` rings.
Both answer a `log::Trouble`: `Folder` when there are no folders, `Unreadable` with Windows' words, or `Unwritable` when `show` failed.

## Storage

Storage keeps `Sniffer.sqlite` and `History.sqlite` in `%LOCALAPPDATA%\Sniffer`, through Windows' own `winsqlite3.dll`.
The first run after an upgrade moves a notebook left in `%APPDATA%\Sniffer`, with its write-ahead log and shared-memory file, into the local folder once, and a later start finishes a move that stopped part way, unless the local notebook has a write-ahead log of its own, which stays.
History records itself from the capture feed; a window only reads it.

### Reading its state

`Sniffer::choice()` gives the remembered adapter, `Sniffer::device_choice()` the remembered device, `Sniffer::rules()` gives the saved hide rules as a list of `hiding::Rule`, and `Sniffer::notes(peer)` gives one peer's label, note and lists, as `StorageOnly::notes` does.
`Sniffer::everyone()` and `Sniffer::history(peer)` read history while the other services run, as `StorageOnly::everyone` and `StorageOnly::history` read it alone.
A notebook that didn't open answers with the `Problem` that says why, never with an empty list.

```rust
let label = storage.notes(address)?.label.as_ref().map(|label| label.text.clone());
let rules = sniffer.rules()?;                      // Vec<hiding::Rule>
let choice = sniffer.choice();                     // the remembered adapter Choice
```

| Type                      | Fields                                                                                                                                                                                                                                                                                                                                                       |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `storage::LastSave`       | `Never`, or `At(SystemTime)`, when the notebook was last saved; `is_saved()` says which                                                                                                                                                                                                                                                                      |
| `storage::PeerNotes`      | `label: Option<String>`, `note: Option<String>`, `lists: BTreeSet<String>`                                                                                                                                                                                                                                                                                   |
| `storage::Problem`        | `NoFolders(FolderError)`, Windows named no AppData folder or a cache file had no name; `Held`, another Sniffer has the file; `Newer { found, known }`, a newer Sniffer's file; `Edit(EditError)`; `Corrupt { file, kept_as }`, an unreadable file kept under a new name; `Failed(ProblemFailure)`; `Stopped`; the app words it in `wording::storage_problem` |
| `storage::ProblemFailure` | `Database(DatabaseFailure)`, a SQLite failure; `Unreadable`, a file SQLite can't read; `File(FileFailure)`, a file error's kind and its `reason()`; `Foreign(String)`, another program's file; or `Refused(DatabaseFailure)`, an edit the storage refused                                                                                                                    |
| `storage::EditError`      | `EmptyListName`, `NotOnList`, `DuplicateRule`, `NoSuchRule`, `TooLong { kind, longest }`, `RuleNotReturned`, a stored rule SQLite didn't hand back, or `Failed(DatabaseFailure)` for a storage failure; the app words it in `wording::edit_error`                                                                                                                    |
| `storage::DatabaseFailure` | `Said(Message)`, SQLite's own words, or `Refused(DatabaseRefusal)`, a statement or a stored value Sniffer refused, such as `NulInSql` or `HalfPortTrail`; the app words it in `wording::storage_problem` |

### Commands

Every edit is saved the moment it is made.

| Method                                                    | Answer                                             |
| --------------------------------------------------------- | -------------------------------------------------- |
| `StorageOnly::edit(Edit)`                                 | `Ok(())`, or the `Problem`                         |
| `StorageOnly::everyone()`                                 | every peer's summary and seen counts               |
| `StorageOnly::history(peer)`                              | one peer with its joins and seen counts            |
| `StorageOnly::notes(peer)`                                | one peer's label, note and lists                   |
| `Sniffer::everyone()`, `Sniffer::history(peer)`           | the same history while the other services run      |
| `Sniffer::sessions_before(peer)`                          | how many sessions it appeared in before this run, or the `Problem` |
| `Sniffer::notes(peer)`                                    | the same label, note and lists                     |
| `Sniffer::rules()`                                        | the saved rules, or the `Problem`                  |
| `Sniffer::hide(targets, confirmations)`                   | each rule's `hiding::Outcome`, or a `HideError`    |
| `Sniffer::turn_rule_off(RuleId)`                          | `Ok(())`, or the `Problem`                         |
| `Sniffer::remove_rule(RuleId)`                            | `Ok(())`, or the `Problem`                         |

`storage::Edit` is one of `Label { peer, text }`, `Note { peer, text }`, where a missing or whitespace-only text clears it; `AddToList { list, peer }`, `RemoveFromList { list, peer }`; and `Set(Vec<SettingValue>)`, which saves every value it holds in one transaction, or none of them.
`storage::SettingValue` is one of `Adapter(Choice)`, `Device(DeviceChoice)`, `Mirroring(Mirroring)`, `LineTarget(IpAddr)`, `Lookups(bool)` and `Alert { kind, is_enabled }`, and `Edit::from(value)` is the `Set` of that one value.
A rule is added or turned on only through `Sniffer::hide`, and turned off or removed only through `turn_rule_off` or `remove_rule`, so the storage service is the one owner of the rule book.

```rust
use sniffer_engine::storage::Edit;

storage.edit(Edit::Label { peer: address, text: Some("Sam".to_owned()) })
    .map_err(|problem| problem.to_string())?;
let everyone = storage.everyone()
    .map_err(|problem| problem.to_string())?;
```

`StorageOnly::edit`, `everyone` and `history` block until storage answers, so a window calls them off its own thread.
A request dropped unanswered reads as `Problem::Stopped`.

| Type                   | Fields                                                                                                                                                                                                                                             |
| ---------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `storage::PeerSummary` | `address`, `first_seen`, `last_seen`, `sniffs`, how many of your sessions it was in; `join_count`; `rejoins()`; `seen: SeenCounts`, its sessions in each rolling period |
| `storage::PeerHistory` | `summary: PeerSummary`; `joins: Vec<StoredJoin>`; `last_rejoin()`, `stayed()`, `latest_session()` |
| `storage::StoredJoin`  | `sniff`, `first`, `last`, `sent: Traffic`, `received: Traffic`, `sent_peaks: Peaks`, `received_peaks: Peaks`, `gaps: Option<Spread>`, `remote_ports: Option<PortTrail>`, `local_ports: Option<PortTrail>`                                          |
| `storage::SeenCounts`  | `day`, `week`, `month`, `year`, `all_time`, the sessions whose last packet is inside each rolling period; the app words them in `wording::seen`                                                                                                               |

Choosing an adapter in a window calls both `StorageOnly::edit(Edit::from(SettingValue::Adapter(choice)))`, to remember it, and `Sniffer::choose(choice)` for the capture, since `assemble` copies the saved choice into the capture only once, at start.
Choosing a device does the same with `SettingValue::Device(choice)` and `Sniffer::choose_device(choice)`.

### Alert switches

`alerts::AlertKind` names the four alerts, `NewPeer`, `ListedPeer`, `NewDevice` and `LineLoss`, and `AlertKind::VARIANTS` lists them in that order, each with a `word()` such as `new-peer`, which `AlertKind::parse` reads back.
`alerts::AlertSettings` says which are on: `is_enabled(kind)`, `has_any()` and `with(kind, is_enabled)`, and every alert is off in a notebook that has never saved one.
`SettingValue::Alert { kind, is_enabled }` saves one switch the moment it is made, as a `settings` row named `alert-` and the kind's word, with the value `on` or `off`, and a row Sniffer can't read as `on` or `off` reads as off.
`StorageOnly::alert_settings()` reads the saved `AlertSettings`, and `alerts::switch_of` and `alerts::switch_word` turn an `on` or `off` word into a `bool` and back.

```rust
use sniffer_engine::alerts::AlertKind;
use sniffer_engine::storage::{Edit, SettingValue};

storage.edit(Edit::from(SettingValue::Alert { kind: AlertKind::LineLoss, is_enabled: true }))
    .map_err(|problem| problem.to_string())?;
let is_on = storage.alert_settings().is_enabled(AlertKind::LineLoss);
```

### Moving a notebook

`StorageOnly::export()` gives every label, note and list as one `storage::Export`, the file's text and its `storage::Contents`, and `StorageOnly::import(file, is_replace)` merges one back and answers an `storage::ImportReport`.
An export is valid by construction: the engine reads its own text back as an import would, and answers `storage::ExportFailure::Refused` with the `ImportFailure` that import would give, such as a notebook larger than an import takes, or `ExportFailure::Notebook` with the notebook's problem.
A file is JSON with `format` `sniffer-notebook` and `version` 1, then `labels`, `notes` and `lists` keyed by address as text, as [storage.md](../reference/storage.md) says.
An import's file is untrusted: `NotebookFile::read_limited(reader)` bounds its size and names the entry it refuses.
`NotebookFile::write()` prints one back.
An import is one transaction, it never removes an entry, and `is_replace` makes the file win where both hold one and they differ, while an identical value, and a list entry already present, counts as kept.
`storage::AddressList::read(reader)` reads one IPv4 or IPv6 address per line, skips blank lines and names the line it refuses, while `AddressList::check(reader)` keeps reading and collects every refused line number in `refused_lines()`.
`storage::ListName::parse(list)` answers the same `EditError` the notebook would, so a front end refuses a bad list name before it reads a file.
`StorageOnly::add_to_list(list, addresses)` adds every address of an `AddressList` to that list in one transaction, counts an address named twice once, and answers a `storage::Counts` of the addresses added and the ones already on the list.
`StorageOnly::check_import(&file, is_replace)` and `StorageOnly::check_add_to_list(&list, &addresses)` answer the same `ImportReport` and `Counts` from the published `Stored` snapshot without changing the notebook.

```rust
use std::fs::File;
use sniffer_engine::storage::{AddressList, ListName, NotebookFile};

let export = storage.export().map_err(|failure| failure.to_string())?;
std::fs::write(path, export.text()).map_err(|error| error.to_string())?;
let labels = export.contents().labels;
let file = NotebookFile::read_limited(File::open(path).map_err(|error| error.to_string())?)
    .map_err(|refusal| refusal.to_string())?;
let report = storage.import(file, false).map_err(|problem| problem.to_string())?;
let added = report.labels.added;
let friends = ListName::parse("Friends").map_err(|error| error.to_string())?;
let addresses = AddressList::read(File::open(list_path).map_err(|error| error.to_string())?)
    .map_err(|refusal| refusal.to_string())?;
let counts = storage.add_to_list(friends, addresses).map_err(|problem| problem.to_string())?;
```

| Type                     | Values                                                                                                                                                                                                                                |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `storage::NotebookFile`  | `labels: BTreeMap<IpAddr, String>`, `notes`, and `lists: BTreeMap<IpAddr, BTreeSet<String>>`; `read`, `read_limited`, `write`, `FORMAT` and `VERSION`                                                                                 |
| `storage::Export`        | `text()`, the file to write, and `contents()`, a `storage::Contents` of its `labels`, `notes` and `lists`, the list entries it holds                                                                                                 |
| `storage::ExportFailure` | `Notebook`, the notebook's `Problem`, or `Refused`, the `ImportFailure` a later import of the text would give; the app words it in `wording::export_failure`                                                                         |
| `storage::ImportReport`  | `labels`, `notes` and `lists`, each a `storage::Counts`                                                                                                                                                                               |
| `storage::Counts`        | `added`, `kept` and `replaced`                                                                                                                                                                                                        |
| `storage::ImportFailure` | why a file is refused: `TooBig`, `Unreadable`, `NotJson`, `Missing`, `NotObject`, `WrongFormat`, `WrongVersion`, `Newer` or `Entry`, which names the address and what is wrong with it; the app words it in `wording::import_failure` |
| `storage::AddressList`   | `read`, `check`, `addresses` and `refused_lines`; `storage::AddressListFailure` is `TooBig`, `Unreadable`, `NotText`, `Line`, which names the line, or `TooMany`; the app words it in `wording::address_list_failure`                   |

`PeerSummary::rejoins()` counts the joins after the first in each sniff, which the session model adds when a peer leaves and comes back, so it is 0 without a report.
`PeerSummary::seen` counts a session in the last 24 hours, the last 7 days, the last 30 days, the last 365 days or all time when the peer's last packet in it falls inside that period, rolled back from the moment of the read, so a session with two joins counts once.
`last_rejoin()` gives the first packet of the latest stay after a leave, `stayed()` adds each stay's last packet minus its first, and `latest_session()` gives the peer's newest sniff's `Times`.
`PeerHistory::times()` returns an `Overview` that puts the peer's newest sniff's times in `last_session` and every join's times in `all_time`, so a front end reads both sides from one value.
A `StoredJoin`'s `sent` and `received` carry the packet sizes saved for that join, and `sizes` is `None` for a join saved before Sniffer kept them.
A saved join keeps the spread of its latest 64 received gaps in `gaps`, and that is `None` for a join with fewer than two received packets or one saved before this layout.
A `History.sqlite` that a development build left at layout 6 or 7 without the gap columns gets them when it opens, and its earlier joins read `gaps` as `None`.

## Limits on the peer table

The peer table admits an address only once a device on the captured adapter sends to it, and holds at most `peers::PEER_LIMIT`, 20,000, which is the largest value Session-Sniffer's setting for disconnected players takes, and 20,709,904 bytes measured at that size.

| `Snapshot` field                                                 | Meaning                                                                                                       |
| ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `packets_before_console_sent`, `addresses_before_console_sent`   | packets from addresses before the console sent to them, with the distinct addresses, counted but never listed |
| `left_out`                                                       | packets to new addresses left out once the table is full                                                      |
| `unread_ipv6`                                                    | IPv6 UDP packets the reader can't name as a peer, counted but never listed                                    |
| `unread_teredo`                                                  | UDP 3544 packets whose peer the reader can't read, counted but never listed                                   |

```rust
let capture = sniffer.capture();
let (packets, addresses) = (capture.packets_before_console_sent, capture.addresses_before_console_sent);
let left_out = capture.left_out;
```

## Recording a session

`sniffer.record(PATH, create)` creates the file through `create`, starts the recorder, and returns a `recorder::Recording`.
The recorder creates the file exclusively, writes the first line and flushes it before it takes any packet, and removes the file when the recorder cannot start, so a failed start leaves no name taken and a kill after the start leaves a readable file.
It writes every `Feed` item, the kernel's statistics when they change and once more on a pause or a close, and an end line.
Its published state is `recorder::Progress { datagrams, notes, closed, failure }`.
It publishes that state on the statistics tick, on a note, on a failure, when a run closes and when the recording ends.
`Progress::failure` is a `recorder::RecordingFailure { reason: Message }`, why the file could not be written.
`Note::new(text)` takes any non-empty line, folded to one line; the analyser reads notes that use the words of `recording::Marker`'s variants, `home`, `joining`, `playing`, `idle`, `party on` and `party off`, to mark what was happening.
`recording::typed_count(note)` reads a note of `count` and a whole number as the players you counted.
`Recording::note(text)` takes one note a front end read itself, as `Note::new` folds it, and says whether the recorder took it: an empty line or a finished recording takes none.
`Sniffer::left_behind()` counts the letters the capture service left behind when its queue was full, and a front end adds it to `Recording::left_behind()` to say how many packets a recording missed.
`Recording::finish(self)` stops the capture, waits for the capture to deliver every close, finishes the recorder, and returns the last `Progress` or a `recorder::RecordingError`.
`RecordingError` is `Create { path, reason: Message }`, `Start(StartError)`, `Stopped(Stopped)`, `StillRunning(thread)` or `Failed(RecordingFailure)`.
`Failed` carries why the recorder could not write the file, `Stopped` says the recorder thread panicked, and `StillRunning` names the thread that didn't end within its 30-second deadline, so a recording that failed is never reported saved.
`recording::entries(reader)` reads a recording back, and its `recording::ReadError` is `NotARecording`, `Newer { found, known }`, `Unreadable { line }`, `TooLong { line }`, `Cut { line }`, `Run { named, open }` or `Failed(Message)`, the reader's own text.
The app writes every sentence for these, so the engine reports a kind and never the words a person reads.

```rust
let recording = sniffer
    .record(path, |path| Ok(Box::new(std::fs::File::create_new(path)?)))
    .map_err(|error| word_the_recording_error(error))?;
let is_taken = recording.note("joining");
let written = recording.progress().datagrams;
let saved = recording.finish().map_err(|error| word_the_recording_error(error))?;
```

A recording is analysed into a Markdown report, the same `sniffer analyse` prints, through `analysis::gather(input, name, &locate)`, and the app writes it in `wording::report`; [recording.md](../guides/recording.md) describes the report, and [recording-format.md](../reference/recording-format.md) the file.
`Series::syns` holds the time of each TCP SYN a peer sent, in microseconds, and `Facts::can_hold_syns` says whether the recording's version can hold one, which `recording::Entries::can_hold_syns` tells once the first line is read.
`analysis::lobbies(&facts, numbers, input)` reads the recording again through the session model and gives one `analysis::LobbyStretch` for each lobby, with `since`, `players`, the count it held longest while live, and `typed: Vec<TypedCount>`, each `count` note's `at`, `typed`, and Sniffer's `players` and `no_direct_link` then.
`Facts::section(prose)` writes the session numbers in the format `Numbers::read` reads back, and asks `prose` for each sentence in it, an `analysis::numbers::Prose`.
`Prose` names each sentence of that format by value: an `Evidence`, `Of { sample, sources, source }`, `Answers`, `AfterSilence` or `PartyChat`, or an `Unmeasured`, `Nothing(Sample)`, `NoAnswer`, `NoGoodbye`, `NoStreamGap`, `NoPartyChat` or `NoRelaySign`.
A `Sample` is `Gaps` or `BurstLengths`, and a `Source` is `RelayStreams` or `CompanyAddresses`, where the sample came from.
`Facts::pauses` holds each `analysis::Pause { start, length }`, in microseconds, and `Series::one_way(direction)` gives an `analysis::OneWay { packets, bytes, sizes, gaps }`, one direction's totals with the `Spread` of its packet sizes and of its gaps.

## The session model

The session model says who each peer is and what it is doing, from numbers measured in a recording.
It starts only when given numbers, so without a report every peer is unmeasured.

```rust
use sniffer_engine::session::Numbers;
use sniffer_engine::sniffer::{Parts, Sniffer};

let text = std::fs::read_to_string(report_path).map_err(|error| error.to_string())?;
let numbers = Numbers::read(&text).map_err(|refusal| refusal.to_string())?;
let sniffer = Sniffer::assemble(Parts::windows(), Some(numbers)).map_err(word_start_error)?;
```

`Need::Settled` waits until the session model has recorded every feed item the capture had delivered, so a reader that waits for it reads the session the frame's feed made.
`assemble` starts storage first, then the session, which takes over the feed's history route, so each rejoin reaches history in order, and starts it before any capture run, so it can't miss one.
`Sniffer::sightings` joins each peer's session state, and a row's `session` field says its `kind`, `state`, `rejoins`, `first_seen`, `last_seen`, `last_rejoin` and `stayed`.

```rust
let sightings = sniffer.sightings();
for row in &sightings.rows {
    let Some(session) = row.session else { continue };
    // session.kind, session.state, session.rejoins, session.first_seen,
    // session.last_seen, session.last_rejoin, session.stayed
}
```

| Type                         | Values                                                                                                                                                                                                                                                                                          |
| ---------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `session::Kind`              | `Unconfirmed`, `Player`, `Relay`, `Service`                                                                                                                                                                                                                                                     |
| `session::State`             | `Joined`, `Left`, `Paused`, `NoDirectLink`                                                                                                                                                                                                                                                      |
| `session::Member`       | `address`, `kind`, `state`, `times: Times` with its `rejoins`, `latest: Join`, `earlier: &[Join]`                                                                                                                                                                                               |
| `session::Join`              | `first_packet`, `last_packet`, `sent: Traffic`, `received: Traffic`                                                                                                                                                                                                                             |
| `sightings::SessionSighting` | `kind`, `state`, `rejoins`, `first_seen`, `last_seen`, `last_rejoin: Option<SystemTime>`, `stayed: Duration`                                                                                                                                                                                    |
| `times::Times`               | `rejoins`, `first_seen`, `last_seen`, `last_rejoin: Option<SystemTime>`, `stayed: Duration`                                                                                                                                                                                                     |
| `times::Overview`           | `last_session: Option<Times>`, `all_time: Option<Times>`                                                                                                                                                                                                                                        |
| `session::Lobby`             | `since`, the first packet of the lobby's first player, `players`, the players that are joined, and `no_direct_link`, the addresses of the lobby with no direct link                                                                                                                                                                                             |
| `session::Stay`              | what one datagram did to a peer's stay: `Started` a new stay after a leave, `Kept` the stay it was in, or `Outside` any stay, a goodbye or a first packet after a leave                                                                                                                              |
| `session::RelayStream`       | `gap` and `lasts`, each a `Measured<Duration>`, the relay stream numbers the session model reads                                                                                                                                                                                              |
| `session::Phase`             | `Idle`, `Live`, `Paused`, `Closed`                                                                                                                                                                                                                                                              |
| `session::Owner`             | `Unlisted`, `Company`, `PartyHost`; an `Owners` implementation says which an address is, `analysis::NetworkOwners` reads the company networks from the AS list built into the .exe, as `analysis::owner` does for `sniffer analyse`, and `EveryAddressUnlisted` says `Unlisted` for all         |
| `session::Numbers`           | one accessor per number, each a `Measured<T>` with `amount()`, `samples()` and `how()`                                                                                                                                                                                                          |
| `session::Refusal`           | why a report can't be used, naming the number: `NoSection`, `NoRecording`, `Unreadable(Message)`, the line; `Unknown(Message)` and `Repeated(Message)`, the name; `Missing`, `NotMeasured { number, why }`, `NoSamples` or `Contradicts(Contradiction)`; the app words it in `wording::session::refusal` |

## Lookups

The lookups service looks up each public address the capture feeds it, by RDAP through IANA's bootstrap files, and by reverse DNS through Windows in the `in-addr.arpa` or `ip6.arpa` zone, keeps the answers in `%LOCALAPPDATA%\Sniffer\Cache\lookups`, retries a failure that may pass after 1 minute, doubling up to 6 hours, and waits while the PC is offline.
A final failure, such as an address no registry lists, is not retried.
These two are the only calls that ever send a peer's address anywhere.
`Sniffer::assemble` reads the saved `lookups.enabled` switch once, and while it is off the service sends no RDAP request and no DNS query, and answers every address with `Lookup::Failed(LookupFailure::Off)`.
`StorageOnly::edit(Edit::from(SettingValue::Lookups(false)))` saves the switch for the next `assemble`, and it is on by default.

```rust
use sniffer_engine::lookups::{Lookup, ResolvedHostname};

let answered = sniffer.answers(address);   // Option<Answered>: answers, place, the lookups problem and owner
if let Some(answered) = answered {
    let answers = answered.answers;
    if let Lookup::Found(registration) = &answers.registration {
        // registration.organization, registration.first_address, registration.last_address,
        // registration.name,
        // registration.country, registration.abuse, registration.remarks
    }
    if let Lookup::Found(ResolvedHostname::Verified(name)) = &answers.hostname {
        // a name whose forward lookup returns the address
    }
}
```

| Type                        | Values                                                                                                                                                                   |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `sniffer::Answered`         | `answers: Answers`; `place: Option<Place>`, from the lists; `problem: Option<LookupProblem>`; `owner: Owner`, from the built-in AS list                                  |
| `lookups::Answers`          | `registration: Lookup<Registration>`, `hostname: Lookup<ResolvedHostname>`                                                                                               |
| `lookups::SourcedAnswers`   | `registration: Lookup<Sourced<Registration>>`, `hostname: Lookup<Sourced<ResolvedHostname>>`, each with the date it was kept                                             |
| `lookups::Lookup<T>`        | `Pending(Pending)`; `Offline`, shown as "Not looked up, offline"; `Failed(LookupFailure)`, a final failure; `Nothing`, no record; `Found(T)`, which `found()` lends |
| `lookups::Pending`          | `Queued { host }`; `InFlight { host }`; `Retrying { reason: LookupFailure, host }`, shown with ", trying again"                                                          |
| `lookups::Host`             | `Open`; `Spaced { until }`, waiting to ask that host again; `Refused { count, until }`, waiting out that host's refusals                                                 |
| `lookups::LookupFailure`    | The kind of a failed lookup, such as `Fetch(FetchError)` for an RDAP download that failed, `NoRegistry` or `Hostname(HostnameFailure)`; the app words each kind in `wording::lookup_failure` |
| `lookups::HostnameFailure`  | The kind of a DNS failure: `DifferentQuestion`, `NoResult`, `Refused(STATUS)`, `Record(STATUS)` or `TimedOut(DURATION)`; the app words it in `wording::lookups::hostname_failure` |
| `lookups::Registration`     | `first_address`, `last_address`, the address block; `name`, the block's name; `organization`; `country`; `abuse`, the abuse contact's address; `remarks`                 |
| `lookups::ResolvedHostname` | `Verified(String)`, `Unverified(String)`                                                                                                                                 |

`lookups::LookupInputs { system, network, folders, special, is_enabled }` is what `LookupService` starts from: the `LookupSystem` that answers reverse DNS, the `Network` for RDAP, the cache folders, the special-address registry, and whether lookups are on.
`Need::Addresses(addresses)` asks for peers the capture hasn't fed, such as one picked from history, and waits until each public one is looked up; after it, `Sniffer::answers(address)` is `None` only for an address that isn't public.
`Answers::is_settled()` says neither the registration nor the hostname is still queued or in flight.
`Answered::problem` is a `LookupProblem`, the kind of why Sniffer can't keep its lookup answers, such as a cache folder it couldn't use; the app words it in `wording::lookup_problem`.

## IP types and lists

`Sniffer::lists()` answers `lists::Report`, the lists screen's values from one read of the lists service's state: `statuses`, `problem` and `trial`.
It loads the built-in data at once, then downloads and refreshes every list in [ip-data.md](../reference/ip-data.md), on its own schedule; a list that fails keeps its last good copy.
`Need::Lists` and `Need::Refreshed` wait for it.

```rust
use sniffer_engine::lists::ip_types::{Classification, IpType, Matched};

let sightings = sniffer.sightings_of(&[address]);                  // the lists and the RDAP and DNS answers so far, in one read each
let Some(row) = sightings.rows.first() else { return };
let classification = &row.classification;
let typing = classification.typing();
// typing.ip_type: IpType, typing.matched: Matched, typing.is_stale: bool
// typing.is_location_unreliable(): true for Mobile and Relay
let is_final = matches!(classification, Classification::Known(_));                   // Provisional while lookups wait
```

| Type                       | Values                                                                                                                                      |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `ip_types::IpType`         | `Local`, `GameServer`, `Relay`, `Vpn`, `Satellite`, `Hosting`, `Mobile`, `Education`, `Isp`, `Unknown`                                    |
| `ip_types::Matched`        | `List(name)`, `Company { name, network }`, `Network { owner, network }`, `Hostname`, `Registration`, `Nothing`: whose data decided the type |
| `ip_types::Classification` | `Known(Typing)`, or `Provisional(Typing)` until RDAP and reverse DNS answer                                                                 |
| `ip_types::LookupAnswers`  | the trait `classify_on` reads RDAP and reverse DNS answers through: `hostname(address)` and `registered(address)`                           |

`Report::statuses` holds each list's `ListStatus { key, owner, records, age, is_stale, is_fetching, error: Option<Failure>, credit }`, for a lists screen, with `Age` one of `NotDownloadedYet`, `BuiltIn`, `Updated(SystemTime)` or `Unknown` when a list's file outlived the ledger entry that dated it.
`Need::Lists` waits until the built-in data is in, `Need::Refreshed` until no download is waiting to start, and `Report::problem` holds a `ListsProblem`: `Unwatched`, `Folder(FolderError)`, `Ledger(LedgerProblem)`, `Unreadable(Failure)` or `Many`, which the app words in `wording::lists_problem`.
`LedgerProblem` is `Read(UnreadLedger)`, `Save(Message)`, `Unreadable(UnreadLedger)`, a save refused because the read failed, or `Held`; `UnreadLedger` is `File(Message)`, `UnknownVersion(N)` or `NoVersion`.
`folders::FolderError` is `Unnamed`, a cache file with no name, or `Windows(Message)`, Windows' own words for a folder it couldn't name.
`lists::credits()` gives each owner and credit their license asks for, for an About screen.
`Need::Tried { key, from }` fetches one list once from another address, and `Report::trial` holds the last outcome.
`Trial.outcome` is `Result<usize, lists::Failure>`, and `Failure` names the kind of refusal; the app words each one in `wording::list_failure` and each `ParseError` in `wording::lists::parse_error`.
`ParseError::NotJson { offset }` and `TooDeep { offset, deepest }` name where a JSON list stops being readable, and `NotText(Message)` carries the decoder's own words.
`ParseError::GeoIp` carries a `location::GeoIpError`: `Unreadable(Message)`, `Loops`, a search tree that loops, `BuiltInUnreadable` or `WrongDatabase { found, expected }`, which the app words beside the rest of `ParseError`.
`Failure::kind()` gives its `FailureKind`, which the ledger keeps, and a failure read back from the ledger is `Failure::Recorded(FailureKind)`, with `FailureKind::Unknown` for a ledger an older Sniffer wrote; the app words a kind in `wording::list_failure` too.
`Failure::Saved { list, reason }` is a kept list that can't be read back, and its `SavedFailure` is `File(Message)`, `Unparsed(ParseError)` or `Empty`.
`Failure::Fetch(FetchError)` is a download that failed: `Stack`, `LeftHttps`, `Interrupted` and `Unsaved` carry Windows' or the server's own words as a `Message`, `Unreachable` carries an `http::Unreached`, Windows' words or `NoStatusCode` or `NoNetwork`, and `Short { promised, sent }` is a body whose length isn't the one its `Content-Length` promised.
A `Sighting`'s place is a city from an operator geofeed or a region and city from DB-IP City Lite, `Answered::place` gives the same for one address, a `Sighting`'s owner is the class `analysis::owner` gives its network and `Answered::owner` gives the same for one address, and a device's maker comes from the IEEE list.
`Datagram::sender_hardware` carries the frame's sender, the console for `Sent` and the router for `Received`, `Datagram::local_hardware` the device on the PC's side, and `devices::Devices`, which `sniffer.sightings().devices` lists, keeps the devices that send.
`Sniffer::neighbours` adds the devices Windows names without capturing and merges them by hardware address, as [Local devices](#local-devices) says.

`lookups::AnswerSet` implements `ip_types::LookupAnswers`; a lookup that will retry after no answer at all reads as still waiting, so that type stays provisional, while a final failure, or a reverse DNS lookup a server answered with a failure (`HostnameFailure::Record`), reads as nothing and lets the type settle.

## Hiding peers

Hiding only changes what a window lists: hidden peers are still captured, counted, recorded and kept in history.
Rules are kept in `Sniffer.sqlite` through `Sniffer::rules()`, saved the moment they change, in the order they were added.
`Sniffer::rules()` refuses with the notebook's `Problem` when the notebook didn't open, so a window can't read an empty rule list as no rules.
A saved rule Sniffer can't read is skipped and counted with the notebook's other bad rows.
Each rule keeps its number for life, a number is never reused, and a rule keeps whether it is on.
`hiding::Target` parses a rule's kind and pattern, through `Target::parse(kind, text)`, `Target::from_entry` and `entry` for `kind:pattern`, and `pattern` gives the pattern alone, so the command line, the saved row and `sniffer rules --json` share one grammar, and the app words a rule in `wording::rule_target`.
A rule is one of `Target::Address`, `Block`, `Network`, `Organization`, `Type`, `Country(Country)` or `Port { port, protocol }`, and `RuleBook::sort` matches the last two against `Observed::country`, the code of the country the sighting shows, and `Observed::ports`, the ports kept for the peer.

`Sniffer::hide(targets, confirmations)` is the one way to hide, and `crates/engine/src/hiding.rs` owns all of it.
It refuses a confirmation of no given target, then each target in turn that would hide a Game server network without its own confirmation, then a confirmation of a target that warns of nothing.
An approved target keeps its rule when that rule is on, turns it on when it is off, and adds a rule otherwise, and the storage service writes the whole plan in one SQLite transaction and publishes it once, so a failure partway changes no rule.
A plan that only keeps rules writes nothing and publishes nothing.

```rust
use sniffer_engine::hiding::{HideError, Refusal, Target};

match sniffer.hide(vec![Target::Block(block)], &confirmations) {
    Ok(outcomes) => { /* AlreadyOn, TurnedOn or Added, each with the rule's number */ }
    Err(HideError::Refused(Refusal::Unconfirmed { target, networks })) => { /* say a Game server network carries relays and players, and ask for target among the confirmations */ }
    Err(HideError::Refused(Refusal::Stray(target))) => { /* a confirmation that confirms no rule that warns */ }
    Err(HideError::Unsaved(problem)) => { /* the notebook's Problem; no rule changed */ }
}
let rules = sniffer.rules()?;              // Vec<hiding::Rule>
let sightings = sniffer.sightings();       // rows carry hidden_by: Option<Rule>
```

| Type                | Values                                                                                                                 |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `block::NotASubnet` | the error of `Subnet::try_from(text)` for text that isn't an address, or an address and a prefix length                |
| `hiding::Target`    | `Address(IpAddr)`, `Block(Subnet)` of either family, `Network(AsNumber)`, `Organization(String)`, `Type(IpType)` |
| `hiding::RuleKind`  | `Address`, `Block`, `Network`, `Organization`, `Type`                                                                  |
| `hiding::Rule`      | `id: RuleId`, `target`, `is_on`                                                                                        |
| `hiding::RuleBook`  | the storage service owns the one instance that sorts a sightings read                                                  |
| `hiding::Outcome`   | `AlreadyOn(RuleId)`, `TurnedOn(RuleId)` or `Added(RuleId)`                                                             |
| `hiding::Refusal`   | `Unconfirmed { target, networks }`, with the `CompanyNetwork`s it would hide, or `Stray(target)`                       |
| `hiding::HideError` | `Refused(Refusal)`, or `Unsaved(Problem)`                                                                              |
| `lists::Observed`   | `address: IpAddr`, `network`, `organization`, `classification`, `classification_source`                                |

## One read of a peer

`Sniffer::sightings()` reads the capture, lookups, lists and session once each, reads storage for the rules and then for the labels and notes, and joins the snapshots into one `sightings::Sightings`.
From the capture it keeps the peer table and the devices of that one read, shared and not copied, so every row's traffic comes from the same snapshot.
The rules it sorts by come from the storage service's published notebook, so no caller builds a rule book.
It looks up an address's country, place, network and tunnel flag in the lists once, and a later read takes them from the engine's memory until the lists publish a change, which each published state counts in a revision that `View::read_revised` hands the reader beside its value.
It classifies an address the same way, and does it again only when the lists change or the lookups' answers for that address change.
The memory holds only the addresses of the last read, so it never grows past the peers shown.
`Sightings` holds `rows: Vec<Sighting>`, `devices: Vec<DeviceSighting>`, `is_measured`, `lobby: Option<session::Lobby>` and `problems`, and a `Sighting` carries everything a window shows about one peer.
`Sighting` has `address`, `traffic: Option<TrafficSighting>` with `sent`, `received`, `sent_rates`, `received_rates`, `remote_ports`, `local_ports`, `received_gaps`, `hops: Option<HopTrail>` and `last_packet`, `country`, `place`, `network`, `classification` and the list that matched, `is_tunnel`, true for a 6to4 or Teredo address by the IANA IPv6 special registry, `organization` by the one rule the column and a hide rule use, `hostname`, `label`, `note`, `seen_before: Option<u64>`, the sessions it appeared in before this run, `hidden_by: Option<Rule>`, `session: Option<SessionSighting>`, the live kind, state, rejoins and times, and `process: Option<ProcessName>`, the program behind the peer on this PC's own traffic.
Each of `country`, `place`, `network`, `classification`, `organization` and `hostname` has a `*_source: Option<Source>` beside it, and `DeviceSighting.maker` is an `Option<Sourced<String>>`.
`DeviceSighting` pairs each local device with its maker, so no list of makers is zipped back by position.
`Sightings::lobby` is `Session::lobby()`, the current lobby's `since`, `players` and `no_direct_link`, and is `None` without a session model or before a player joined.
`Sightings::is_measured` says whether a session model runs, so a row with no session is `New` when measured and `Unmeasured` when not.
`Sniffer::sightings_of(&[IpAddr])` joins the same facts for named addresses, with no capture and no hide rule, for `sniffer type`.

```rust
let sightings = sniffer.sightings();
for row in &sightings.rows {
    let state = row.session.map(|session| session.state);   // None when the model hasn't seen the peer
    let hidden = row.hidden_by.as_ref().map(|rule| rule.id); // Some when a kept rule hides the peer
}
```

## Alerts

`Sniffer::alerts(&sightings)` answers the `alerts::Alert`s that happened since its last call, in the order they happened, so each reaches a front end once.
It takes the `Sightings` the front end already read, so no peer is joined twice, and it answers an empty list while no alert is switched on, as [Alert switches](#alert-switches) says.

| Alert                                      | Comes when                                                                                              | Carries                                                                                  |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| `NewPeer { address }`                      | the peer table first keeps an address and no hide rule hides it                                         | the address                                                                              |
| `ListedPeer { address, lists }`            | the same, and the address is on at least one of your lists                                              | the address and the names of its lists, in order                                         |
| `NewDevice { hardware, addresses, maker }` | a hardware address shows in the console network's neighbour reading after the first reading             | the hardware address, its addresses and its maker's name if a list names it              |
| `LineLoss { target, at, lost, sent }`      | an echo gets no answer right after an answered one                                                      | the target, the lost echo's time, and the lost and sent counts when `alerts` was called  |

- A peer is new the first time this run's table keeps its address, so history isn't read, and a peer a hide rule hides raises no alert, now or later.
- `ListedPeer` comes beside `NewPeer` for the same address when both are on, and each answers to its own switch.
- The first neighbour reading of a run is the devices already there, so only a device that shows up after it is new, and a device that leaves and returns isn't told twice.
- Neighbours are read only while `NewDevice` is on and a capture runs on a console adapter, never on this PC's own adapter.
- A line loses packets at an echo with no answer after an answered echo, so a line that never answered has no start to tell, and one that loses again after answering again is told again.
- No alert has a threshold: each is a fact, and the numbers it carries are counts the line or the table already held.

```rust
use sniffer_engine::alerts::Alert;
use sniffer_engine::watch::Watcher;

let sightings = sniffer.sightings();
for alert in sniffer.alerts(&sightings) {
    match alert {
        Alert::NewPeer { address } => println!("new peer {address}"),
        Alert::ListedPeer { address, lists } => println!("{address} is on {lists:?}"),
        Alert::NewDevice { hardware, .. } => println!("new device {hardware:02X?}"),
        Alert::LineLoss { lost, sent, .. } => println!("{lost} of {sent} echoes lost"),
    }
}
```

## The watch view

`watch::Watcher::look(&sniffer, recording)` reads one `watch::View`, everything `sniffer watch` shows: `now`, the capture's `Snapshot`, the `Sightings`, whose rows carry each peer's country and network, the `line` once an echo was sent, the watched device's `maker`, and, given a `Recording`, its `RecordingProgress`, the recording's `Progress` and the datagrams left behind.
`RecordingProgress::of(&recording, &sniffer)` counts those datagrams once, the recorder's and the capture's together, for the watch view and for `sniffer record`'s last line.
`arp_warnings` holds the ARP warnings this `Watcher` has not handed over yet, so each one reaches a view once, and the revision moves when one arrives.
`alerts` holds the `alerts::Alert`s that `Sniffer::alerts` answered for this look, which are the ones that happened since the last look, so each reaches a view once, and the revision moves when one arrives even when nothing else on the screen changed.
Each view carries a `watch::Revision`, which moves exactly when what the view shows changes, so a front end renders a view only when its revision moved since the one it last showed.
The revision compares what the watch shows, not the state behind it: kernel drops but not the packets the kernel received, the line's delay in whole milliseconds and its jitter in tenths of one, `line::tenths_of_a_millisecond`, its sent count only once an echo was lost, a hidden peer's address, type, tunnel flag and rule but not its traffic, a peer's tunnel flag, owner, note and seen-before count, and each rate at the view's `now`.
`Watcher` reads `Sniffer::sessions_before` for each address the first time a view shows it, and fills the row's `seen_before`, so the count stays at the sessions before this run while the current run saves; when the notebook can't answer, the row has no mark and the next view asks again, so a notebook held for a moment hides the mark for one view, not for the whole watch.
A peer's last packet is a time, so `now` moving on alone, which changes only how long ago it reads, keeps the revision; until Npcap is ready, only Npcap's state, the watched device and the recording count, as nothing else shows.
Each `Watcher` counts its own revisions, so two front ends that watch at once each keep their own.

```rust
let mut watcher = Watcher::default();
let view = watcher.look(&sniffer, None);
if shown != Some(view.revision) {
    shown = Some(view.revision); // render the view
}
```

## The setup check

`Sniffer::check()` reads the capture's snapshot, the adapter list and, once a capture ran, the sightings and the devices on the adapter's network, and answers `check::Check`: the problems in the setup, and whether players show, from real state only.
It changes nothing, so no adapter, hotspot or sharing setting moves.
A front end starts the capture it wants checked first, as `sniffer check --for N` does with `Need::Started`, and waits through `Need::Notebook` and `Need::Lists`, since the check reads the hide rules and the lists.
`Check::findings` lists each problem in the order Sniffer reads the setup: Npcap, the adapter list, console sharing, the adapter you chose, the capture, the console, then the peers.
An empty list means Sniffer found nothing wrong.
The engine words no finding: `wording::check` in the program does, and gives each its Windows setting and its fix.

```rust
use sniffer_engine::check::{Finding, Players};

let check = sniffer.check();
for finding in &check.findings {
    match finding {
        Finding::Npcap(problem) => { /* Missing, Broken or Outdated(version) */ }
        Finding::SharingOff { has_internet, hotspot } => { /* no Mobile Hotspot or Internet Connection Sharing adapter, and what Windows says about starting Mobile Hotspot */ }
        Finding::OnlyServers(servers) => { /* servers.types counts each server type, servers.hidden the peers a rule hides */ }
        _ => {}
    }
}
let players = check.players;               // NotCaptured, Shown(count) or NoneShown
let signal = check.signal;                 // Absent, Percent(0..=100), NeedsLocation or Unreadable(Message)
```

| Type                   | Values                                                                                                                                                                                                                                               |
| ---------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `check::Check`         | `findings: Vec<Finding>`, `players: Players`, `signal: Signal`                                                                                                                                                                                       |
| `check::Players`       | `NotCaptured`, no capture ran; `Shown(count)`, the shown peers that aren't settled servers; `NoneShown`, the list is empty, hidden or only servers                                                                                                   |
| `check::Finding`       | `Npcap(Defect)`; `AdaptersUnlisted(ListFailure)`; `SharingOff { has_internet, hotspot: Tethering }`; `WrongAdapter(WrongAdapter)`; `AdapterWentAway(CaptureAdapter)`; `CaptureFailed(Fault)`; `NoConsoleSeen(NoConsole)`; `UnreadTraffic`; `DeviceFilter`; `EveryPeerHidden(Vec<HidingRule>)`; `OnlyServers(Servers)` |
| `check::WrongAdapter`  | `Unknown(AdapterId)`, `NoAddress(AdapterId)`, or `NotConsole { chosen, console }`, when you chose an adapter and another is the one the console joins                                                                                                  |
| `check::NoConsole`     | `adapter`, `has_captured`, `connected: Vec<Neighbour>` Windows names on its network, the `problems` reading them, and `packets_before_console_sent`                                                                                                   |
| `check::UnreadTraffic` | `teredo` and `ipv6`, the packets Sniffer counts but can't name a peer for                                                                                                                                                                            |
| `check::DeviceFilter`  | `hardware`, the one device you chose, `other_packets` left out, and `can_tell_devices_apart`                                                                                                                                                         |
| `check::HidingRule`    | `rule: Rule` and `peers`, how many peers it hides                                                                                                                                                                                                    |
| `check::Servers`       | `types: Vec<(IpType, usize)>`, the shown peers by settled type, and `hidden`, the peers a rule hides                                                                                                                                                 |

Console sharing is off when no adapter holds Mobile Hotspot's or Internet Connection Sharing's address, and `has_internet` is false when no adapter reaches the internet either.
`hotspot` is what `Parts.survey` read for the connection that reaches the internet, as [The uplink](#the-uplink) says.
The console is missing without a capture when Windows names no device on a console adapter, and with a capture when no peer was kept, no device sent, and no unread, other-device or hardware-less packet crossed.
A peer is a server when its IP type is `GameServer`, `Relay` or `Hosting` and the type is `Classification::Known`, so a provisional type never counts.
The traffic, device, hidden and server problems are looked for only when `players` is `NoneShown`.

### The uplink

`uplink::Survey` is the trait a system implements, with the one method `read(&self) -> Uplink`, and `Sniffer::check` calls it once for each check.
`uplink::WindowsSurvey` takes the connection that reaches the internet from `NetworkInformation::GetInternetConnectionProfile`.
It reads Mobile Hotspot's capability with `NetworkOperatorTetheringManager::GetTetheringCapabilityFromConnectionProfile`, and whether Windows' no-connections timeout is on with `IsNoConnectionsTimeoutEnabled`.
For a Wi-Fi connection, it reads the `wlanSignalQuality` of the interface that connection uses with `WlanQueryInterface`.
`uplink::NoSurvey` reads nothing, for tests and a platform with no such reading, and `test_support::ScriptedSurvey::showing(uplink)` is the test's, which `TestEngine::surveying` takes.

| Type                | Values                                                                                                                                                        |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `uplink::Uplink`    | `hotspot: Tethering`, `signal: Signal`                                                                                                                        |
| `uplink::Tethering` | `NoInternet`; `Read { capability: Capability, is_timeout_on }`; `Unreadable(Message)`                                                                         |
| `uplink::Capability` | `Enabled`, `GroupPolicy`, `Hardware`, `Operator`, `Sku`, `RequiredAppMissing`, `UnknownCause`, `SystemCapability`, one for each value Windows defines, and `Unlisted(i32)` for a newer one |
| `uplink::Signal`    | `Absent`, for a wired connection; `Percent(u8)`, the percentage Windows gives; `NeedsLocation`, Windows refused while location access is off; `Unreadable(Message)` |

## Small types

| Type                           | What it is                                                                                                                                        |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `libpcap::Linktype`            | `Linktype(i32)`, the link type Npcap reports for an adapter, with `ETHERNET`, `NULL` and `LINUX_SLL`, which `FrameReading::of` reads a frame by   |
| `microseconds::Microseconds`   | `Microseconds::of(count)`, a time in whole microseconds, shown as seconds with six decimals and read back from that text, or `Unreadable`          |
| `http::HostName`               | a lowercase domain name, which an `http::HttpsAddress` holds as its host                                                                          |
| `gaps::Ring`                   | the ring of recent gaps inside `Gaps::Many`, so that a `Gaps` stays 64 values at most                                                             |
| `lock::Recovered`              | `recovered()`, which takes a lock's guard even when the thread that held it panicked |
