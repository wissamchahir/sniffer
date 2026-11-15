# Architecture

How Sniffer is built, for developers who change it.
What each part does for the user is in the concepts and reference docs, listed in [the index](../README.md).
Every public type an interface builds on is in [engine-api.md](engine-api.md).

## Rules

The design keeps these, and a change that breaks one is refused.

- Capture only listens, and never sends, spoofs or redirects traffic.
- Sniffer never looks up usernames.
- Labels, lists, notes and history stay on the PC.
- Only RDAP and reverse DNS lookups see a peer's address.

## Crates

| Crate            | Folder          | Owns                                                                                         |
| ---------------- | --------------- | -------------------------------------------------------------------------------------------- |
| `sniffer-engine` | `crates/engine` | Capture, peers, storage, lookups, lists and IP types, the session model, recording, analysis |
| `sniffer`        | `crates/app`    | The command-line program, `sniffer.exe`, built only on the engine's public types             |

On any system but Windows, `sniffer.exe` only says that it runs on Windows 11, and every test still runs.
Windows-only code sits in `windows.rs` files, kept thin, behind a trait the tests replace.
Capture takes `npcap::NpcapLibrary`, which only a successful detection makes, so no `wpcap.dll` call can run before Sniffer has loaded the Npcap it found.

## Stack

| Layer             | Built with                                                           |
| ----------------- | -------------------------------------------------------------------- |
| Language          | Rust                                                                 |
| Capture           | Npcap, through direct `wpcap.dll` bindings                           |
| Packet reading    | `etherparse`                                                         |
| IP lookups        | `maxminddb`                                                          |
| Unpacking lists   | Gzip, through <https://crates.io/crates/flate2> and its zlib-rs backend |
| Storage           | SQLite, the copy that comes with Windows, `winsqlite3.dll`           |
| Downloads         | Windows' own HTTP stack, WinHTTP, through the `windows` crate        |
| Reverse DNS       | Windows' `DnsQueryRaw`                                               |
| Console sharing   | Windows Mobile Hotspot or Internet Connection Sharing, set up by you |

## Services

Each part of the engine is a service: one thread that owns its state, takes commands, and publishes snapshots of its state.

```text
                    Npcap
                      │
                      ▼
               capture thread, one per run
                      │ datagrams
                      ▼
              ┌───────────────┐   Feed: Started, Resumed, Datagram, Paused, Closed
              │   capturing   │──────────┬───────────┬───────────┬────────────┐
              │  peer table   │          ▼           ▼           ▼            ▼
              └───────────────┘       storage     lookups     session     recorder
                      │                  │           │           │            │
                      ▼                  ▼           ▼           ▼            ▼
              ┌──────────────────────────────────────────────────────────────────┐
              │ Changes: every service rings it when its state changes            │
              └──────────────────────────────────────────────────────────────────┘
                      │
                      ▼
              sniffer.exe joins the services' snapshots in one read and prints a frame
```

The lists service also subscribes to the feed, and uses only a capture's start and end, to keep large downloads out of a capture.
The line service subscribes to a run's start, resume, pause and close alone, never to its datagrams, so no peer's address can reach it.

### The service model

`crates/engine/src/service.rs` holds the model every service follows.

- A service implements `Service`: its `Command`, `Event` and `State` types, a `THREAD` name, and `begin`, `command`, `event`, `due`, `wake` and `end`.
- `service::start` runs it on its own thread, named after `THREAD`, reads every `Moment` from the clock `Changes` holds, and returns a `Handle`.
- A test builds `Changes` with a clock it can advance, so a wait for a period needs no real time.
- The thread calls `begin`, then takes queued commands first, asks `due(now)` once for the batch with the loop's moment, waits for one event until that time, drains every event already waiting, and calls `wake` when the time came; a batch whose `due` is not a future time ends after a second, so a flood can't hold the timer back.
- A service's events wait in a queue of at most 32,768 letters, and a full queue leaves the newest letter behind and counts it, so a service slower than the capture can't grow its queue without a number that shows it.
- A letter can carry a batch, and then the queue counts each packet in it: the backlog, the ceiling and the count left behind are in packets, so the history route's batches of up to 64 hold no more than single packets would.
- A service asked to finish handles every command and event already queued, then runs `end`.
- `Publisher::update` changes the state under a lock and rings `Changes`, `Publisher::update_if` rings only when the state would change, and a reader gets a shared snapshot, so reading never blocks a service.
- The peer table shares its peers with a snapshot in chunks of 16, so a datagram that arrives while a reader holds a snapshot copies its peer's chunk and not the table.
- The device list is shared with a snapshot whole, so only a device that sends for the first time while a reader holds a snapshot copies the list.
- Rings in a burst merge into one, so a reader wakes once for many changes.
- `Handle::stop` asks the thread to stop at once and waits for it; `Handle::finish` drains what was already queued and runs `end`, waiting up to 30 seconds for the thread to end; dropping a `Handle` only asks.
- A `finish` that runs past its deadline answers `service::FinishError::StillRunning` with the thread's name, and does not join that thread.
- A service that panics still runs `end`, and when a service thread ends, even by a panic, it rings `Changes`, and `Handle::is_running` turns false.
- Every worker thread is a `service::Worker`, which names the thread and gives the worker a `Stop`, and dropping it asks the worker to stop and joins it, so a service's workers end before its `finish` returns.
- `Mailbox::spawn` starts a worker that delivers exactly one answer, or the `lost` answer it was given when the worker panics; `lookups-fetch` answers many jobs, so it sends one `Reply` per job instead.
- A stopping lists service asks its `lists-download` and every `lists-trial` to stop before it joins any of them, so their last reads end together.
- Windows can't cut short a synchronous WinHTTP read, which can take up to 30 seconds, so a worker ends at its next read and `finish` can wait that long.

### Threads

| Thread           | Started by                         | Does                                                                                                        |
| ---------------- | ---------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `capturing`      | `Sniffer::assemble`                | Checks Npcap, finds the adapter, runs captures, and keeps the peer table                                    |
| `capture`        | `capturing`, once per run          | Reads packets from Npcap, waking at least once a second                                                     |
| `storage`        | `Sniffer::assemble`, `StorageOnly` | Saves labels, lists, notes, hide rules, the adapter choice and history                                      |
| `lookups`        | `Sniffer::assemble`                | Asks RDAP and reverse DNS about each public peer, and keeps the answers                                     |
| `lookups-fetch`  | `lookups`                          | Makes the RDAP requests, one at a time                                                                      |
| `dns-timeout`    | `lookups`, while a query waits     | Cancels each DNS query Windows hasn't answered in 10 seconds, one thread for every waiting query            |
| `lists`          | `Sniffer::assemble`                | Loads the lists, refreshes the ones that are due, and answers IP types                                      |
| `lists-download` | `lists`, once per refresh          | Downloads and checks one list                                                                               |
| `lists-trial`    | `lists`, once per trial            | Fetches one list once from another address, and keeps nothing                                               |
| `line`           | `Sniffer::assemble`                | Pings your line's target once a second while a capture runs, and keeps the session's delay, jitter and loss |
| `session`        | `Sniffer::assemble`                | Turns the feed into each peer's kind and state, from an analyser's numbers                                  |
| `recorder`       | `Sniffer::record`                  | Owns its file and the recording, writes each item of the feed, and finishes after the capture's last close  |

Windows also calls Sniffer back on its own threads: when an adapter's address changes, when the internet connection comes or goes, and when a DNS answer arrives.
Each callback only sends an event to its service, and a panic inside one can't end the process.
A DNS query Windows doesn't answer within 10 seconds is cancelled, the point where Windows' own client stops querying.
A watch dropped inside its own callback cancels on a new thread, and when that thread can't start, Windows keeps the callback until the process ends.

## From a packet to a row

1. Npcap applies the capture filter: IPv4 UDP, a datagram's first fragment only, not port 53 or 123, and only packets that cross the adapter's network boundary, plus every IPv6 UDP packet outside ports 53 and 123.
2. The capture thread reads each frame into a `Datagram`: its direction, both addresses, both ports and its size, and, for a Teredo packet, the peer its tunnel carries and how its address was read.
3. `capturing` counts packets from addresses before your console sent to them, with their distinct addresses, packets left out once the table holds 20,000 peers, and the IPv6 and Teredo packets it can't name as peers, and records the rest in the peer table.
4. It rings `Changes`, announces each peer's address once when the table first keeps it, and sends each datagram it kept on its feed.
5. `sniffer watch` reads a snapshot each second, adds each peer's country and network from the data built into the .exe, and prints the frame when its text changes.

## Where the engine keeps state

| State                                                          | Kept in                                 | Survives a restart |
| -------------------------------------------------------------- | --------------------------------------- | ------------------ |
| The peer table and the session model                           | Memory                                  | No                 |
| Your line's delay, jitter and loss                             | Memory                                  | No                 |
| Labels, lists, notes, hide rules, choice and the line's target | `Sniffer.sqlite`                        | Yes                |
| History                                                        | `History.sqlite`, saved every 5 seconds | Yes                |
| Downloaded lists, RDAP and DNS answers                         | `%LOCALAPPDATA%\Sniffer\Cache\`         | Yes                |

Where each file lives is in [storage.md](../reference/storage.md).
