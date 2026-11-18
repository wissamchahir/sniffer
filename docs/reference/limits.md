# Limits

What the beta can't do, and how far its capture was measured.
Where each number comes from is in [measurements.md](measurements.md).

## What Sniffer sees

| Limit                              | Because                                                                                                                                                                                                                                           |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| An IPv6 peer needs one private end | Sniffer lists an IPv6 UDP peer only when one end is link-local or unique-local and the other is public                                                                                                                                            |
| Some Teredo packets only counted   | UDP port 3544 tunnels IPv6; Sniffer reads the peer from a public Teredo address, counts a native global address, drops other tunnel packets, and reads a non-IPv6 payload as ordinary; a received origin indication names the relay, not a peer   |
| UDP only                           | TCP carries the store, logins and updates, not the game's peers, so Sniffer reads only a peer's SYN, to record that it tried                                                                                                                                                                                   |
| No ports 53 and 123                | They carry DNS and NTP                                                                                                                                                                                                                            |
| IPv4 fragments only                | A fragmented IPv4 datagram counts once, from its first fragment, which carries its ports. The reader refuses an IPv6 fragment, so Sniffer counts it as neither a peer nor a packet Sniffer can't read                                             |
| Packet sizes are IP packet sizes   | Each packet's size is its IPv4 total length or its IPv6 payload length plus 40, header included, so a fragmented IPv4 datagram counts once at its first fragment's size                                                                           |
| No VLAN-tagged frames              | The reader refuses them                                                                                                                                                                                                                           |
| One adapter at a time              | A capture runs on one adapter                                                                                                                                                                                                                     |
| Ethernet and raw IP links only     | Any other link type, like Npcap's loopback adapter, stops the capture                                                                                                                                                                             |
| No packet contents kept            | Sniffer reads each packet's addresses, ports, size and time, and a Teredo packet's inner addresses, and keeps no payload                                                                                                                          |
| Promiscuous mode off by default    | Sniffer opens the adapter with promiscuous mode off, so it sees only frames addressed to or sent by the PC's adapter, and a console on the same Wi-Fi that does not share through the PC shows nothing, until `sniffer choose --mirror on` turns it on for a switch's mirror port |

An IPv6 session between two public addresses shows none of its players, a Teredo session shows only the peers whose inner packets name an address Sniffer can read, and a relayed session shows the relay as one row and none of its players behind it.

## Peers

A capture keeps at most 20,000 peers, and counts the packets to new addresses it leaves out after that.
The most peers one console met in a measured session was 192, in 900.4 seconds of GTA Online, so a game never nears the limit, which bounds memory against strangers.
Past 20,000 peers, a left-out address's replies are counted with the packets from before your console sent.
A capture also keeps at most 20,000 devices, and leaves out the devices past that.
An address joins only once your console, or the one device you chose, sends to it, so strangers' packets never fill the table.
Sniffer counts the packets that arrive from an address before your console sends to it, and the distinct addresses they came from, up to the same 20,000 addresses.
With a device chosen, Sniffer counts the packets from every other device as one number, and the frame shows that number when it isn't 0.
Each direction keeps its smallest and largest packet size and its byte total, so the average is that byte total divided by its packet count; a direction with no packet has no sizes.
A peer's time between packets covers its latest 64 received gaps, and a join with fewer than two received packets has none.
In the two PS5 recordings of 2026-11-17 those 64 gaps covered 3.47 to 39.68 seconds of a peer, median 22.8 seconds, in the 900.4-second one, and 3.26 to 230.07 seconds, median 19.28 seconds, in the 1,114.4-second night one, so the spread describes a peer's last few seconds to minutes, not its whole session, and its quartiles use the nearest-rank method of [measurements.md](measurements.md#spreads).
At 20,000 peers the table held 15,272,112 bytes, and 15,292,112 bytes with one snapshot, measured on a Windows 11 machine with 8 logical cores on 2026-11-18 with `cargo test --workspace --locked -p sniffer-engine --test memory -- --ignored --nocapture measures_the_memory_each_peer_holds`, which uses the counting allocator in `crates/engine/tests/memory.rs`.
`keeps_the_measured_memory_of_each_peer_and_a_full_table` runs in every test run on Windows and fails above 774 bytes a peer, above 16,035,717 bytes at 20,000 peers, and above 21,000 bytes for one snapshot of them, 5% over the measured values.
Each peer keeps the first 8 ports it used between its first and last, shows `and more` for any beyond them, so a stranger that sends from all 65,536 ports cannot grow one peer's memory past those 8.
The most any measured peer used between its first and last was 5.

## Snapshots

A window reads the peer table without blocking the capture, and the read never makes the capture copy the whole table.
The table keeps its peers in chunks of 16, in the order they joined, and a snapshot shares every chunk.
So a packet that arrives while a window holds a snapshot copies only the 16 peers around its own, and a new peer copies the map of addresses once.
The local devices are shared with a snapshot too: a packet from a known device copies nothing, and a new device copies the list of devices once, which `a_snapshot_shares_the_devices_and_copies_them_only_for_a_new_device` counts with the counting allocator in `crates/engine/tests/memory.rs`.
On a Windows 11 machine with 8 logical cores on 2026-11-14, in five release runs, one snapshot of a full table of 20,000 peers took 37 to 58 µs, and one read that copies every peer into a list took 2.08 to 2.78 ms, measured with `cargo test --workspace --locked --release -- --ignored --nocapture snapshot_benchmark`.
In the same runs 200,000 packets took 11.95 to 15.17 ms alone, and 12.93 to 21.75 ms while a reader in a tight loop took 6 or 7 snapshots and copied every peer from each.
Before the chunks, on 2026-11-11, one snapshot under a packet copied the whole table in 1.93 ms, and that read took 5.58 ms.
One `Sniffer::sightings()` over 20,000 peers that were only sent to keeps the table of its capture read, shared, and copies no peer.
On a Windows 11 machine with 8 logical cores on 2026-11-14 it allocated 45,921,824 bytes in 40,023 allocations, against 78,547,080 bytes in 80,039 before it shared the table, moved each place into its row and sized its sort, in a throwaway release probe that counts the calling thread's allocations.
In five rounds interleaved with the old join it took 90.5 to 95.7 ms, median 92.7 ms, against 106.9 to 138.8 ms, median 119.4 ms.

## Hostile packets

No packet can make the packet reader panic, since it returns nothing for a frame it cannot read, and the tests and the fuzz target say so.
The property tests in `crates/engine/src/datagram.rs` read 1,024 arbitrary byte strings of up to 2,048 bytes as Ethernet and as raw IP, and 256 generated IPv4 frames and 1,024 mangled IPv6 and Teredo frames with up to 8 changed bytes and a cut end, and a frame that reads always names a public peer.
One 30-minute campaign of the `datagram` fuzz target ran 29,239,131 inputs at 16,234 a second on a macOS 27 machine with 10 logical cores on 2026-11-14 at `94050849`, reached `cov: 1076` and `ft: 1390`, peaked at 433 MB, and found no crash, measured with `cargo +nightly fuzz run datagram --fuzz-dir fuzz -- -max_total_time=1800 -timeout=10 -print_final_stats=1` on a copy of the 22 committed seeds.
The campaign proves only the packet reader.
The other readers of a stranger's bytes, the JSON, list, DNS answer, recording and address block readers, have fuzz targets too, listed in [testing.md](../development/testing.md#fuzzing), and no campaign of theirs is measured here yet.

## Throughput and kernel drops

Measured on a Windows 11 machine with 8 logical cores and Npcap 1.88 on 2026-11-18 at `Fix the flood measurement running the engine on a frozen clock`, with `cargo test --workspace --locked --release -- --ignored --nocapture measures_throughput_and_kernel_drops_under_a_flood`, in five runs.
Each cell gives the median run, with the lowest and the highest in brackets.

| Traffic                                  | Sent each second             | Handled each second          | Kernel drops | Largest backlog                                                             |
| ---------------------------------------- | ---------------------------- | ---------------------------- | ------------ | --------------------------------------------------------------------------- |
| Strangers your console never answered    | 114,320 (110,144 to 118,653) | 114,320 (110,144 to 118,653) | 0            | 0 to 4 packets, in the capture                                              |
| A new peer in every packet, up to 20,000 | 105,354 (49,163 to 105,557)  | 105,354 (49,163 to 105,557)  | 0            | 15,913 to 18,674 letters, in lookups, with the session at 0 packets         |
| Peers already in the table               | 100,405 (50,675 to 122,841)  | 100,405 (50,675 to 122,841)  | 0            | 90,573 to 117,809 letters, in storage, with the session at 0 to 391 packets |

Three threads sent 64-byte UDP packets from 127.0.0.1 to 127.0.0.2 through Npcap's loopback adapter for 10 seconds each, and the run reported every second until 10 seconds after the blast.
Each run used Sniffer's own kernel filter from `crates/engine/src/capture.rs` and the whole engine on the system clock, with a history folder, the session model on the synthetic report from the session tests, the recorder writing a real file, the lists service offline, lookups unplugged and a process reading that names no process, and read every service's queue once a second.
Npcap's loopback adapter carries raw IP behind a 4-byte header and reports link type 0, which Sniffer refuses for a real capture, so the test strips that header and tells the reader the frame is raw IP; the table measures that rewritten path, not an adapter Sniffer would capture.
The backlog is the number of letters waiting in a service's queue, and every service returned to zero within the 10 seconds after the blast.
The machine was shared with other work, and the run that sent about half as many packets as the others did so on both peer shapes.
In every run Sniffer handled every packet sent, so the sending threads, not Sniffer, set the rate, which was 128,857 to 140,900 packets a second on 2026-11-08.
The lookups backlog is the 20,000 new peers waiting for their lookups, and it drained by the sixth second in four runs and by the fifteenth in the slow one.
The storage backlog lasted one or two seconds in each run, and it counts the session's letters to storage, which no ceiling holds back, besides packets.
The session model kept up with the known-peer shape, since it keeps each peer's next deadline in an index instead of reading every peer to schedule a wake.
In every run no service left a letter behind, while on 2026-11-08 storage left 8,732 behind in the known-peer shape.
On a real adapter, and at a console under a real game, the ceiling and the kernel drops are unmeasured.

Each service's queue holds at most 32,768 letters.
The ceiling is the next power of two above the largest backlog measured to drain, 13,662 packets at `b881449`, and above the 20,000-peer limit, so one packet from every peer fits in a burst; at the measured 48 bytes a letter, it caps a queue at 1,572,864 bytes.
Only the capture service's queue reserves its 32,768 slots at start; every other service's queue grows as letters come, and what holds it to the ceiling is the count of packets waiting, which leaves a packet behind past 32,765.
A letter left behind is one Sniffer did not handle, so a session that falls this far behind can miss a peer's packet in that run's history, while each queue keeps its last 3 letters for a run's start, pause, resume and close, which packets cannot fill.
The 3 is the most run letters one command sends, which the capture service's code fixes: a start refused while a run is open sends that run's close, the new run's start and its close, and every other command sends fewer, so no command's letters arrive in part.

Measured on a Windows 11 machine with 8 logical cores on 2026-11-08 at commit `4c5be52`, whose rebased form is `fa818e7`, with the same test, across its three shapes:

| Service    | Largest backlog | Letters left behind |
| ---------- | --------------- | ------------------- |
| Peer table | 458             | 0                   |
| Storage    | 0               | 0                   |
| Lookups    | 405             | 0                   |
| Lists      | 0               | 0                   |
| Session    | 32,768          | 766,347             |
| Recorder   | 255             | 0                   |

The session's queue held the ceiling and left 766,347 letters behind in the known-peer shape before the deadline index landed, while every other queue drained; that shape sent 83,496 packets a second and the kernel dropped none.

Sniffer hands each packet to every service through a queue of at most 32,768 letters, so an overload shows as that service's backlog and as a count of the letters it left behind, like the kernel's drop count; a service that keeps up leaves none behind.
The history route, to storage or to the session, gets packets that waited behind each other in letters of up to 64, and its backlog and its count left behind count the packets in them, so its queue still holds at most 32,765 packets, at 88 bytes each in a batch, about 2.9 MB.
Npcap's drop count covers only its own buffer and resource limits, so `kernel drops 0` does not mean no packet was lost before it.

## Sessions

The GTA Online recordings of 2026-11-17 measure Goodbye size and Sends before an answer, so `sniffer watch --numbers` runs their reports.
They have no note, so they measure no Stream gap or Stream lasts, and their reports name no relay.
The recording of this PC's own traffic measures no number, because no player left during it, so `sniffer analyse --save` saves no file for it.
While capturing live, Sniffer reads the company lists from the AS list built into `sniffer.exe`, as `sniffer analyse` does, so a newer downloaded AS list changes a peer's Network column but not its kind until the next build of Sniffer.

## IP types

A peer's type stays provisional until its RDAP and reverse DNS lookups finish; a lookup that will retry after no answer at all keeps it provisional.
A reverse DNS lookup that a server answered with a failure counts as finished with no name, so its type settles.
Which peers show as the wrong type, and why, is in [ip-types.md](../concepts/ip-types.md).

## Storage

- Only one Sniffer at a time can use your storage, so while `watch` or `record` runs, `label`, `note`, `list`, `export`, `import`, `peer`, `history`, `choose`, `types`, `rules` and `unhide` refuse to run.
- History keeps one entry per join, so a peer that leaves and comes back in one capture has two entries, and without a report the session model counts no rejoin.
- History keeps each join's ports from layout 7 on, and a join saved by an earlier Sniffer shows no ports.
- Hide rules come only from `sniffer types`, and only `sniffer unhide KIND RULE` removes one.
- Labels show in `watch` and `record`, and not in `types`.
- The beta has no retention, size cap or backup for your notebook and history.
- A cache file longer than the most its source can write is reported and left unread: a kept answer at most the RDAP answer's ceiling, a list file at most that list's size ceiling, and the ledger at most every list's ceiling together.
- A notebook export or import file is at most 67,108,864 bytes, a label and a list name at most 256 bytes, a note at most 16,384 bytes, and a plain text list at most 20,000 addresses.
- An import file also holds at most 2,097,152 values, so the tree it parses into takes no more memory than the file.
- An import merges and never removes, so a notebook entry the file doesn't hold stays on the PC, even with `--replace`.

## Everything else

- The beta is a command-line program, with no window.
- Ctrl+C stops a command through the same shutdown as the end of a run, so it drains and saves what it holds, while a crash loses up to the last second of a recording and up to the last 5 seconds of history.
- A hardware address never crosses a router, so Sniffer names the maker only of devices on the PC's side, never a peer's.
- A link layer with no hardware address can't tell devices apart, so a chosen device counts none of its packets and `watch` says so.
- Npcap hands packets over in batches of up to 1 second, so a new peer's row can wait for the next frame, and the packets of the last second before a pause or a stop can be left unread; the measured delays are in [measurements.md](measurements.md#capture).
- The line's delay is an ICMP echo's round trip to its target, not a game packet's round trip, and a target that blocks ICMP reads as every echo lost.
- The City column says `Unknown` until DB-IP City Lite is downloaded, and wherever City Lite's country differs from the country shown, and a device shows no maker until the IEEE OUI list is downloaded.
- The Time zone and Local time lines read `Unknown` until DB-IP City Lite is downloaded, and for an address City Lite names no city for, since a point with no city is not a city's, and wherever a geofeed states the place.
- A peer's zone is that of the nearest GeoNames place of 5,000 people or more in the country City Lite names, so a peer near the edge of a zone can get the next one, and a peer behind a VPN or a relay gets the zone of where its address is placed, not of where the player sits.
- The Local time line comes from Windows' own time zone rules, so a zone newer than the PC's Windows shows its zone and no local time: `America/Coyhaique` and `Asia/Urumqi`, 164 of the 70,042 places of the built-in file, were unknown to Windows 11 25H2 build 26200.8457 on 2026-11-15.
- `sniffer devices` lists what Windows has learned recently, not a scan, so a device that has never exchanged a packet with this PC is missing, and a neighbour entry Windows drops disappears.
- `sniffer devices` reads the Mobile Hotspot client list through the connection profile Windows uses for the internet, so a PC with no internet profile names those clients from the neighbour table only.
- A Mobile Hotspot client whose host names are not addresses shows `Unknown` in the Address column until the neighbour table names its address.
- From 19 January 2038, Npcap's 32-bit packet times turn negative, and Sniffer will drop every packet without a word.
