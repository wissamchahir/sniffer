# Engine API

`sniffer_engine` is everything a front end needs, and `crates/app` is a working front end built on its public types.
The services behind it are in [Architecture](architecture.md).
The types and their fields are in the code, so this page holds what a front end can't see there: the order things happen in and what must stay true.

## The shape

A front end starts the engine, waits for a change, reads what it shows, and acts through intents.

- `Sniffer::assemble(Parts::windows(), None)` starts one thread per service, and `Sniffer::stop` stops them.
- `Sniffer::wait(longest)` returns after any service publishes or after `longest`, and `Sniffer::now()` gives the `Moment` on the engine's clock, so a front end's times agree with the engine's.
- A read, such as `Sniffer::capture`, `Sniffer::lists`, `Sniffer::sightings` or `Sniffer::line`, takes one snapshot and never blocks a service.
- An intent, such as `Sniffer::choose`, `Sniffer::pause` or `Sniffer::hide`, is queued and handled in order.
- No method hands out a service's handle or takes a closure over its state.
- A `Sniffer` holds one wake channel, which can't be shared between threads.
  A front end on its own event loop calls `wait(Duration::ZERO)` from its own timer, and moves `Sniffer::doorbell()` to another thread to wake a wait with `Doorbell::ring()`, as Ctrl+C does.

`Parts` holds the operating system pieces, and `Parts::windows()` gives the real ones.
Its fields are public so tests and previews can build fake ones.
`Parts::offline(capture)` runs the engine on the capture it is given and nothing else, as the benchmark replays a recording.
`replay::Replay` is that capture: it lists one adapter, described by the caller, and plays the datagrams it was given into each run it opens.
`Replay::new` plays them as fast as the engine takes them, for the benchmark.
`Replay::as_recorded` plays each one at its recorded offset from the first run's start and dates it from that start, so rates and last packets read as they did live.
A run it opens after a pause skips the datagrams the pause missed, as a live capture does.
`Parts.owners` is the one `session::Owners` the whole `Sniffer` asks, so a session's peer kind, each sighting's owner and `Answered.owner` always agree.
`assemble` takes `Some(numbers)` to start the session model, or `None` to leave every peer unmeasured.
It fails with `service::StartError { thread, failure }` when a thread can't start or a service stops before `assemble` joins its feeds.
No engine error implements `std::error::Error`, so a front end maps each one to words itself, as `wording::start_failure` does.
A failure that another system reports carries a `message::Message`.
`Message::Code` holds an operating system error code, and `Message::Kind` holds an `io::ErrorKind` the engine names itself.
`Message::Text` holds the words a library, a file or a panic gave, unchanged, and `wording::said` turns any of the three into text.

## Stopping

`Sniffer::died()` answers the first service that stopped, so a front end stops waiting on an engine whose service died.

`Sniffer::stop` stops the capture first, so its last feed reaches every subscriber, then the session, lookups and lists, the line, and storage last.
Each service handles every queued command and event, and each finish waits up to 30 seconds for its thread.
When more than one problem applies, `stop` reports `StopError::Save` first, then `StillRunning`, then `Service`.
`Sniffer::stop_within(longest)` waits `longest` for each service instead.
`StorageOnly` starts the storage service alone, for a command that reads or writes the notebook and starts no capture, lookups or lists.
Its `edit`, `everyone`, `history`, `import` and `add_to_list` block until storage answers, so a window calls them off its own thread.

## Waiting until it's ready to read

`Sniffer::ready(needs, deadline, is_interrupted)` is the one wait a command makes before it reads, and it answers one `Readiness`: `Ready`, `Stopped(Why)`, `Late(Need)` or `Interrupted`.

| `Need`          | Ready when                                                                                         |
| --------------- | -------------------------------------------------------------------------------------------------- |
| `Started`       | The capture answered a start, and a refusal counts because the snapshot says why                   |
| `Settled`       | The Npcap check and adapter list finished, and the session and line handled every feed the capture sent |
| `Failed`        | The capture's run failed                                                                           |
| `Notebook`      | The notebook can be read                                                                           |
| `Lists`         | The built-in lists are loaded                                                                      |
| `Refreshed`     | No list download is waiting to start                                                               |
| `Tried`         | One trial fetch of a list from an address has answered                                             |
| `Addresses`     | Each public address in it is looked up, and an address that isn't public is skipped                |

The engine meets the needs in the order of the table whatever order the caller names them in, and stops at the first that isn't ready.
`CAPTURE_PATIENCE`, 30 seconds, bounds `Started` and `Settled` from when each wait begins, so a blocked Npcap call ends as `Late`.
An interrupt wins over a stopped service, so an interrupted command says nothing.

## Capture

`Sniffer::capture()` answers a `capturing::Snapshot`, and its `has_ended`, `can_start` and `start_refusal` answer what a front end does next.
The engine reports a kind for every refusal and failure and never the words a person reads.

- `Sniffer::ready(&[Need::Started(choice)], ..)` sets the choice when one is given and starts a run on it with an empty peer list.
- `Sniffer::choose(choice)` sets the adapter for the next start without restarting a run.
  `assemble` copies the saved choice into the capture once, so a front end saves a choice through `StorageOnly::edit` and calls `choose` too.
- `Sniffer::choose_device`, `choose_process` and `choose_mirroring` set which device, which program and which mirroring the capture counts, without restarting a run.
- `Sniffer::adapters()` gives each adapter its `adapter::Medium`, read from the physical medium that `GetIfTable2` reports.
  An 802.3 medium is `Ethernet`, a native 802.11 or wireless LAN medium is `WiFi`, and every other medium is `Other`.
  An adapter with no interface row, such as a replay's, keeps `Unread`.
  `assemble` copies the saved device choice and mirroring once, as it does the adapter.
- `Sniffer::pause()` closes the run, and `Sniffer::resume()` opens a new one on the paused adapter.
  Each resume starts a new run, so the feed sends `Paused(old)` and then `Resumed(new)`.
- While paused, no packet is read or counted, and a packet during the pause is never seen later.
- A pause with reason `Adapter` or `Process` ends on its own when the adapter or process comes back, and a pause with reason `You` ends only when you resume.
  A pause during an adapter pause changes its reason to `You`.
- A capture that fails mid-run sends `Paused` and keeps its peers, but its state is `Failed`, so `resume` answers `NotPaused`.
  When the adapter list next changes, it reopens on its adapter if the list holds it, and otherwise pauses with reason `Adapter`.
- A resume while the paused adapter is missing answers `NoAdapter` and keeps the capture paused.
- `Sniffer::stop_capture()` closes the run without waiting for an answer, and the next start opens a run with an empty peer list.
- A stop while paused closes the paused run, so the feed sends `Closed`.

`DeviceChoice` and `ProcessName` narrow what counts, and a new choice applies to the packets after it and never clears the table.

- With a device chosen, a datagram is kept only when `Datagram.local_hardware` equals it, in either direction.
  A datagram with no hardware address is left out, and `Snapshot::can_tell_devices_apart` turns false.
- With a process chosen on this PC's own traffic, a datagram whose owner isn't that process is counted in `other_processes` and never reaches the feed or the table.
  A console run ignores the choice, because a console's packets have no process on the PC.
- The capturing service reads the process owners once a second while a this-PC run is open or paused.
  A datagram that leaves from a port no process owns starts one more reading, once for each such port until the next reading of the second.
  A failed reading keeps the last good one and sets `process_failure`.

### The feed

`capturing::Feed` is the ordered stream of every packet the peer table admits: `Started`, `Resumed`, `Datagram`, `Paused` and `Closed`.

- A `Closing` holds the run's number and the last kernel statistics, so a pause or a close keeps the last second's counts.
- A run that is created and fails to open is announced as started and then closed, so a recording of a failed start still names its run.
- Each change to the capture names the transitions it made, and the feed sends exactly those.
- Packets from addresses before the console sent to them, and packets left out of a full table, never reach the feed.
- `Sniffer::record` subscribes before `Need::Started` starts the capture, so the recorder always hears the run's `Started`.
- `Subscription::History` hears the feed in batches of at most 64, goes out as soon as the capture service has nothing left to read, and never holds a lone packet back.
- `Subscription::Peers` carries one address when the table first keeps a peer, and `Subscription::Syns` carries each TCP SYN a peer sends to the console from an address the table holds.

## Peers

- A peer table admits an address only once a device on the captured adapter sends to it, and holds at most `peers::PEER_LIMIT`.
- A rate counts the packets whose `Datagram.time` falls in one whole second, never the time Sniffer handled them, and `Rates::at(now)` gives the last whole second that ended before `now`.
- A tie between two peak seconds keeps the earlier one.
- Gaps are between packets received from the peer, by each packet's own time, and keep the latest 64.
- `HopTrail` is live only and never stored in history.
- Each peer keeps its packets received and sent in each second of capture time for its latest `charts::PEER_SECONDS`, and `Sniffer::peer_seconds` reads them as a `Timeline`.
- A peer's seconds move only when it sends or receives, so a peer who left keeps them as they were, and a return adds the quiet seconds between, up to the limit.
- `SessionSighting::stay_started` is the second of capture time when the peer's present stay began, or its last stay for a peer who left.
- `TrafficSighting::first_packet` is the capture time of the earliest packet this capture holds for the peer, and `last_packet` is the latest.
  The session's clock runs on the same packet times and resumes as the capture's, so this second matches the peer's seconds.
- `Timeline::since` drops the seconds before a stay, so a peer who returns starts a new chart.
- `Sniffer::busiest_received` gives the most packets any of the given peers received in one second of the span its chart shows.
  That span starts no earlier than `Shown::since`, and ends at the second `Until::Now` names or at the peer's last packet with `Until::LastPacket`.
  The rows then share one scale without the window reading every peer.

## Charts

`Sniffer::charts` reads the capture's packets received and sent in each second, and the session's joined players in each second, each for its latest `charts::SESSION_SECONDS`.
Each `Timeline` ends at its clock's current second, so a quiet second counts no packets and keeps the players of the second before.
Capture time starts at the first packet of a capture and stops at a pause.
A resume starts it again at once, from where it stopped, as the session model's clock does, so a pause adds no seconds.
The capture's clock and the session's clock each hear only the packets the peer table keeps.
The players are the count `Lobby.players` gives, and `players` is `None` without session numbers.
A new capture starts every timeline over.
Each `line::Echo` holds the second of capture time it was sent in, read from the capture's clock.
`Quality::capture_echoes` gives the echoes of the current capture, so the Ping chart shares the time axis of the other two.

## Saving the peer table

`export::csv` and `export::json` write the rows `sniffer watch` shows, in its order, with hidden peers left out, from one column list, so a new column is one line in the engine.

- A value the row doesn't hold is an empty field in CSV and `null` in JSON, and a measured zero stays 0.
- Times are RFC 3339 UTC, and `session_stayed_seconds` is a raw number of seconds.
- CSV follows RFC 4180 with CRLF line ends and a header row.
- A CSV field that starts with `=`, `+`, `-` or `@` gets a leading `'`, so a hostile hostname or label can't run as a spreadsheet formula.
- JSON writes every number with all its digits.
- `export::csv_with` and `export::json_with` write only the `export::Fields` asked for, in the order asked, under the engine's own names.
  `Fields::named` leaves out a name the engine doesn't write and a name given twice, and `csv` and `json` are the same writers with `Fields::all()`.
- `export::csv_with` and `export::json_with` also write each address through a function the caller passes, so the window can cover addresses while Hide addresses is on.
- `export::json_row` is the one writer of a row, so every `--json` output writes a value as `watch --save FILE.json` does.
- `storage::SavedFile` first deletes the parts a killed run left beside the file, and only those whose lock it can take.
  `Policy::Replace` replaces the path so a reader sees the old file or the new one, and `Policy::KeepExisting` publishes with a hard link, so the file system refuses a path already taken.

## Where a value came from

Every value from a list or a lookup comes with a `source::Source`: an origin, which is a list's provider, RDAP or reverse DNS, and the `as_of` time the list or answer is from.
A value no list or lookup matched is `None` and has no source.
`Country::name` gives the English name that the built-in DB-IP Country Lite file holds for the country's code, whichever list gave the code.
The engine reads the names from that file on the first call, and a code the file doesn't name has no name.
`source::built_at()` is the build date written by `crates/engine/build.rs`, and it dates every built-in list.
`Lists::zone(address)` gives the IANA zone of the GeoNames place nearest to the point DB-IP City Lite gives, and `Sniffer::local_time` reads that zone's clock through `Parts.zones`, which loads `icu.dll` on first use.

## Dates, times and numbers

`Sniffer::formats()` gives a `formats::Formats`, which writes every date, time, count and size the app and the window show.
It joins the saved `formats.clock`, `formats.dates`, `formats.numbers` and `formats.zone` settings with the region that `Parts.locale` reads once when the engine starts.
It also holds `privacy.addresses` and `privacy.own-addresses`, and `formats::Addresses` covers an address, a block or a hostname while one is hidden.
On Windows, `formats::WindowsLocale` reads the user's Region settings through `GetLocaleInfoEx`: the short and long date patterns, the short time pattern, the month and weekday names, the AM and PM designators, and the decimal separator, the thousands separator and the grouping.
It converts an instant to the PC's own time zone through `FileTimeToSystemTime` and `SystemTimeToTzSpecificLocalTime`.
Every style, the Windows ones included, is a Windows date or time pattern, and `formats::Pattern` writes it in Rust, so the tests run on any system.
A month name uses its genitive form when the pattern also holds a numeric day, as Windows does.
A custom date pattern holds at least a day, a month or a year, and no time.
It holds at most 79 characters, because `LOCALE_SSHORTDATE` and `LOCALE_SLONGDATE` allow 80 with the terminating null.
`StorageOnly::formats(locale)` gives the same to a command that opens only the storage.
A source's `as_of` is a calendar day, so `Formats::calendar_date` writes it in the chosen style without moving it to the PC's time zone.
Without Windows, `formats::FallbackLocale` writes year-month-day dates, a 24-hour clock and commas between thousands, in UTC.
`text::age` writes how long ago a packet came in its largest whole unit, such as 2 min, and `text::stay` writes how long a peer stayed in its two largest units, such as 3 min 56 s, so the terminal and the window write them the same way.

Each thread keeps its own current `Formats`, and `text::grouped`, `text::size`, `text::date`, `text::local_date` and `text::date_time` write with it.
A command sets them with `formats::speaking` for as long as it holds the engine or the storage, because the app writes every line on the command's own thread.
The window sets them with `formats::adopt` on its own thread whenever a format setting changes.

## Local devices

- `sniffer.neighbours(&adapter)` merges the neighbour table rows, the Mobile hotspot clients and the captured devices by hardware address, and works while no capture runs.
- It never sends an ARP request, ping or scan.
- A multicast address, the broadcast address, the all-zero address and the PC's own hardware addresses are never devices.
- `arp::Watch` resets with each start, keeps its warnings through a pause and a resume, and reports `AddressMoved` and `HardwareHoldsTwo` through `Sniffer::arp_warnings`.

## Connectivity, your line and pinging

- `connectivity::Link::can_download` is true only for `Up`, so no list download or lookup starts until Windows reports the network.
  Only `Down` shows a waiting lookup as offline, and `Unsure` shows it as pending.
- The line service sends one ICMP echo every 4 seconds to the saved target while a capture runs, and one a second once the table has kept a peer.
  It never sends one to a peer, a player or any address from the peer table, and sends nothing until the feed says a run started or resumed.
- Only an `Answered` echo counts as answered, so a router's time exceeded or a refusal counts as lost.
  `jitter` is the RFC 3550 section 6.4.1 estimate, and it is 0 from the first answer.
- A start or a resume records its first echo before the line counts the run letter as handled, so `Need::Settled` waits for that echo.
- A changed line target applies to the next `assemble`, as a changed adapter choice does.
- `ping::Prober` sends the echoes `sniffer ping` asks for and starts no service, thread or capture.
  `Ping::next` and `Trace::next` check the interrupt before every echo, so an interrupt ends a run before the next echo and never during one.
- A hop of a trace is sent as three probes whatever the first gets, and ends the trace as `Reached`, `Unreachable` or `Failed`.
- `log::Reader` reads `Sniffer.log` without a service, so it reads while another Sniffer holds the storage.

## Settings

`setting::Setting` lists the settings a user can change by name, and a new version adds settings and never renames or removes one.
`Setting::edit(text)` turns a value into the `storage::Edit` that saves it, or `None` when the text isn't of the setting's kind.
`Sniffer::is_lookups_enabled`, `alert_settings`, `columns`, `line_target`, `choice`, `device_choice` and `mirroring` read the saved values, so a window shows them while it runs a `Sniffer`.
A window keeps its own choices, such as its theme, as `SettingValue::Window` pairs of `WindowWord`s, and `Sniffer::window_choices` reads them back.
`effects::motion` says whether Windows asks apps to animate, from `SystemParametersInfoW` with `SPI_GETCLIENTAREAANIMATION`, the switch Settings > Accessibility > Visual effects > Animation effects turns.
It answers `Motion::Animated` or `Motion::Reduced`, or a `Message` when Windows refuses the call.
On any other system it answers `Motion::Animated`.
`effects::text_scale` reads the size Settings > Accessibility > Text size sets, from `UISettings.TextScaleFactor`.
It answers a `TextScale`, a percent from 100 to 225, the range Microsoft Learn gives for that factor, or a `Message` when Windows refuses the call.
`TextScale::scaled` gives the whole number of points a size becomes at that scale.
`effects::TextScaleWatch` listens to `UISettings.TextScaleFactorChanged`, and its `changed` answers the new scale once after each change.
On any other system the scale is `TextScale::NORMAL`, 100 percent, and the watch never reports a change.
The engine stores each pair under its name and never reads its meaning, and `sniffer settings` doesn't list them.

## Storage

- Every edit is saved the moment it is made, and `Edit::Set` saves every value it holds in one transaction or none.
- A notebook that didn't open answers with the `Problem` that says why, never with an empty list.
- A request dropped unanswered reads as `Problem::Stopped`.
- A rule is added or turned on only through `Sniffer::hide`, and turned off or removed only through `turn_rule_off` or `remove_rule`, so storage owns the rule book.
- An export is valid by construction: the engine reads its own text back as an import would.
- An import's file is untrusted, and `NotebookFile::read_limited` bounds its size and names the entry it refuses.
  An import is one transaction and never removes an entry, and `ImportMode::Replace` makes the file win where both hold one and they differ.
- A notebook file holds `format`, `version`, then `labels`, `notes` and `lists` keyed by address, then `saved_lists`.
  `saved_lists` is an array of every saved list in the user's order, each an object with its `name` and its `color` word, so an empty list, the colors and the order survive an export.
  A file without `saved_lists`, as files written before it are, reads with no saved lists, and its import makes each list from its members as before.
  The part only adds to version 1, and an older Sniffer skips it and still imports the members.
  An import refuses a `saved_lists` that isn't an array with `ImportFailure::SavedListsNotOrdered`.
  It refuses a bad entry with `ImportFailure::SavedList`, which names the entry's place and its `SavedListProblem`, such as a name that is empty, too long or given twice, or an unknown color.
- An import makes each list in `saved_lists` that the notebook lacks, after the notebook's own lists and in the file's order, with the file's color.
  A list the notebook already has keeps its place, and keeps its color unless `ImportMode::Replace` gives it the file's.
  `ImportReport::saved_lists` and `Contents::saved_lists` count the lists, apart from `lists`, which counts list entries.
- `StorageOnly::check_import` and `check_add_to_list` answer the same report without changing the notebook.
- A `StorageOnly` can't open a notebook that a running `Sniffer` holds, so a front end that runs a `Sniffer` uses its notebook intents instead.
- `Sniffer::edit`, `Sniffer::import` and `Sniffer::everyone` queue their command at once and answer a `Pending`, and `Pending::wait` blocks until storage answers, so a window waits off its own thread.
- `Sniffer::notebook_file`, `check_import` and `export` read storage's snapshot and never wait for a command.
- `Sniffer::saved_lists` reads the saved lists in the user's order, and a list stays saved when it holds nobody.
  `Edit::MakeList` adds an empty list at the end, and `Edit::MoveList` moves a list to a new place.
- Each saved list has a `ListColor`, a new list takes the next of the six in turn, and `Edit::ColorList` changes it.
- `Edit::RenameList` renames a list and keeps its people, place and color.
- `Edit::AddToList` and `Edit::RemoveFromList` change several peers in one transaction, and a removal refuses them all when one isn't on the list.
- `Edit::DeleteList` deletes a list and takes everyone off it, and their labels, notes and other lists stay.
- `Sniffer::list_attention` reads each saved list's `Attention` by name.
  An `Attention` says whether the list is muted and whether it is marked unseen, and holds `seen_through`, the latest arrival the user has seen in it.
  `Edit::MuteList` mutes or unmutes a list, and `Edit::MarkList` with `Mark::Unseen` marks it unseen.
  `Mark::Seen` clears that mark and moves `seen_through` forward to its time, and never back.
  With no time, `Mark::Seen` only clears the mark and leaves `seen_through` as it was.
  `seen_through` keeps every microsecond, so an arrival read again after a restart compares equal to the one the user saw.
  A list keeps its attention through a restart and a rename, and attention stays out of a notebook file, because it belongs to this PC.
- `Sniffer::edit_together` saves several edits in one transaction or none, as one step to undo.
- `Sniffer::undo` reverses the last step that changed a label, a note or a list, one step at a time, and does nothing when no step is left.
  Storage reads each edit's inverse from the notebook in the edit's own transaction, so a front end never builds one.
  A deleted list comes back with its people, its color and its place, and the steps last until the engine stops.
- An edit that changes nothing, `Edit::Set`, `Edit::MuteList` and `Edit::MarkList` leave no step to undo, and a deleted list Undo brings back keeps its mute and marks.
- History records itself from the feed, and a window only reads it.
- `PeerSummary::seen` counts a session once for each period its last packet falls inside, so a session with two joins counts once.
- A `History.sqlite` a development build left without the gap columns gets them when it opens.

## Recording

`Sniffer::record(path, create)` creates the file exclusively, writes the first line and flushes it before it takes any packet, and removes the file when the recorder can't start.
A failed start leaves no name taken, and a kill after the start leaves a readable file.
The recorder writes every `Feed` item, the kernel's statistics whenever they differ from the last statistics line, and an end line.
It compares them every second and again on a pause or a close.
`Recording::finish` stops the capture, waits for every close to reach the recorder, and returns the last `Progress` or a `RecordingError`, so a recording that failed is never reported saved.
`Sniffer::left_behind()` counts the letters the capture service left behind, and a front end adds it to `Recording::left_behind()` to say how many packets a recording missed.
The format is in [Recording format](recording-format.md).

`analysis::gather` analyses a recording into the report `sniffer analyse` prints, and `Facts::section(prose)` writes the session numbers in the format `Numbers::read` reads back, asking `prose` for each sentence.

## The session model

The session model says who each peer is and what it is doing, from numbers measured in a recording.
It starts only when given numbers, and `assemble` starts it after storage and before any capture run, so it can't miss a run and each rejoin reaches history in order.
It stops its clock on `Paused` and starts it on `Resumed`, so a relay stream's gaps never span a pause.
`Need::Settled` waits until it recorded every feed item the capture delivered.

## Lookups

The lookups service asks RDAP through IANA's bootstrap files and reverse DNS through Windows for each public address, and these two are the only calls that ever send a peer's address anywhere.

- It retries a failure that may pass after 1 minute, doubling up to 6 hours, and waits while the PC is offline.
  A final failure, such as an address no registry lists, isn't retried.
- It reads the saved `lookups.enabled` switch once, and while it is off sends no RDAP request or DNS query and answers every address with `LookupFailure::Off`.
- `Need::Addresses` asks for peers the capture hasn't fed, and after it `Sniffer::answers(address)` is `None` only for an address that isn't public.
- A lookup that will retry after no answer at all reads as still waiting, so an IP type stays provisional, while a final failure, or a reverse DNS lookup a server answered with a failure, lets the type settle.

## Lists

The lists service loads the built-in data at once, then downloads and refreshes every list in the catalogue on its own schedule, and a list that fails keeps its last good copy.
It downloads and refreshes DB-IP's city file only while the saved `columns.city`, `columns.region` or `columns.zone` switch is on, and reads the switches once when it starts.
The three switches are off by default, and turning them off again keeps a city file already downloaded.
`Lists::is_loading_cities` is true while a switch is on and the city file isn't loaded, and the app then shows each place cell as `Loading`.
`Need::Lists` waits for the built-in data, and `Need::Refreshed` for no download waiting to start.
`Failure::kind()` gives the `FailureKind` the ledger keeps, and a failure read back from the ledger is `Failure::Recorded`.
`lists::credits()` gives each owner and credit its license asks for.

## Hiding peers

Hiding changes only what a window lists, and hidden peers are still captured, counted, recorded and kept in history.

- Each rule keeps its number for life, a number is never reused, and a rule keeps whether it is on.
- `hiding::Target::parse` is the one grammar, shared by the command line, the saved row and `sniffer rules --json`.
- `Sniffer::hide(targets, confirmations)` is the one way to hide.
  It refuses a confirmation of no given target, then each target that would hide a Game server network without its own confirmation, then a confirmation of a target that warns of nothing.
- `Sniffer::warnings(&[Target])` answers each given target that would hide a Game server network, with those networks, in the order given, and saves nothing.
  A front end asks it before `hide` to name every warned target in one question.
- Storage writes a whole plan in one transaction and publishes it once, so a failure partway changes no rule, and a plan that only keeps rules writes nothing.

## One read of a peer

`Sniffer::sightings()` reads storage for the rules and the capture for its peers, then the lookups, the lists, storage for the labels and notes, and the session, and joins them into one `Sightings`.
Every row's traffic comes from the same snapshot of the peer table, whose chunks are shared and not copied.
`Sniffer::table_time()` is the moment of the pause while a capture is paused and now otherwise, and every rate in a read is at that time.
The engine remembers each address's place, network and type until the lists publish a change or the lookups' answers for that address change, and remembers only the addresses of the last read, so the memory never grows past the peers shown.
`Sniffer::sightings_of(&[IpAddr])` joins the same facts for named addresses with no capture and no hide rule, for `sniffer type`.

## Alerts

`Sniffer::alerts(&sightings)` answers the alerts that happened since its last call, in order, so each reaches a front end once, and an empty list while no alert is switched on.

- A peer is new the first time this `Sniffer`'s table shows its address, so history isn't read.
  A peer a hide rule hides raises no alert while the rule hides it, and raises one once the rule goes.
- `ListedPeer` comes beside `NewPeer` for the same address when both are on, and each answers to its own switch.
- `ListedPeer` and `ListedRejoin` name only the peer's lists that aren't muted, and stay silent when all of them are.
- `ListedRejoin` tells a listed peer that comes back to the session after a goodbye, and holds how long it was away.
  It stays silent when the peer was away for less than `SHORTEST_LEAVING_SILENCE`, because that peer reconnected and never left.
  [Measurements](measurements.md) gives that time and its source.
- The first neighbour reading of this `Sniffer` is the devices already there, so only a device that shows up after it is new.
- Neighbours are read only while `NewDevice` is on and a capture runs on an adapter other than this PC's own.
- A line loses packets at an echo with no answer after an answered echo, so a line that never answered has no start to tell.
- No alert has a threshold, and every alert is off in a notebook that has never saved one.
- `AlertSettings` also holds, for each kind, a switch for each `Delivery`: the sidebar mark, the system notification, the taskbar badge and the sound.
  Every delivery of a kind is on until you turn it off, and `delivers` answers whether a kind is on and reaches you that way.
- `AlertSettings::volume` is the sound's `Volume`, a percent from 0 to 100 of the sound file's own level, and 100 until you change it.
  No source gives a level louder than the file, so the volume stops there.
- `toast::show` sends a notification with Windows' own sound, for the command line.
  `toast::show_opening` sends a silent one and keeps its tag, and `toast::activated` hands each tag of a notification you selected over once, so a window opens what it names.
  Windows keeps 20 notifications for each app in the notification center and drops the oldest first.
  `toast::show_opening` listens only to the 20 newest, so it drops the oldest listener past them.
- `sound::play` plays the sound Windows plays for a notification, read from `HKEY_CURRENT_USER\AppEvents\Schemes\Apps\.Default\Notification.Default\.Current`, at the alert volume, and plays nothing at 0 or when you chose no sound.
  `sound::scaled` scales each 8-bit or 16-bit PCM sample by the volume, and a wave in any other format plays at its own level.
  On the PC on 2026-12-03, that sound was `C:\WINDOWS\media\Windows Notify System Generic.wav`, a 248,092-byte 16-bit stereo PCM wave at 48 kHz.
- `badge::show` puts a count on the window's taskbar button as an overlay icon through `ITaskbarList3::SetOverlayIcon`, and takes it off for no count.
  `badge::pixels` draws the count's digits and plus sign 3 by 5 dots each on a 16 by 16 icon, twice as large when they fit.

## The watch view

`watch::Watcher::look` reads one `View` with a `Revision` that moves exactly when what the view shows changes, so a front end renders a view only when its revision moved.
The revision compares what the watch shows and not the state behind it.

- It holds kernel drops but not the packets the kernel received, the line's delay in whole milliseconds and its jitter in tenths of one, and each rate at the view's `now`.
- It holds a hidden peer's address, type, tunnel flag and rule but not its traffic.
- `now` moving on alone, which changes only how long ago a last packet reads, keeps the revision.
- Until Npcap is ready, only Npcap's state, the watched device and the recording count move it.
- Each `Watcher` counts its own revisions, and ARP warnings and alerts reach a view once.
- A notebook held for a moment hides a row's seen-before mark for one view, not for the whole watch.

## The setup check

`Sniffer::check()` answers the problems in the setup from real state only, and changes nothing, so no adapter, hotspot or sharing setting moves.
A front end starts the capture it wants checked first and waits through `Need::Notebook` and `Need::Lists`, since the check reads the hide rules and the lists.
`Check::findings` lists each problem in the order Sniffer reads the setup: Npcap, the adapter list, console sharing, the adapter you chose, the capture, the console, then the peers.
The traffic, device, hidden and server problems are looked for only when no players show, and a peer counts as a server only when its type is known, so a provisional type never counts.
`uplink::Survey` reads the connection that reaches the internet once for each check, through `NetworkInformation`, `NetworkOperatorTetheringManager` and `WlanQueryInterface`.
