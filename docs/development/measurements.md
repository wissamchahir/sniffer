# Measurements

Every number Sniffer uses comes from a real capture, a measurement or a published source.
A number that comes from none is a defect, so every row that still says it is chosen is in [Numbers still to source](#numbers-still-to-source), with the job that sources it.
`measurement` in `crates/engine/src/testing.rs` reads a value from this page by its row's first cell, so a test of a number fails when the page and the code differ.

## Capture

| Number                                                    | Value                                                    | From                                                                                                                                                                                                  |
| --------------------------------------------------------- | -------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The oldest Npcap Sniffer runs on                          | 1.86                                                     | Npcap's changelog, since 1.84 and 1.85 can freeze in admin-only mode, which 1.86 fixed                                                                                                                |
| Peers a capture keeps | 20,000 | The largest value Session-Sniffer's setting for disconnected players takes in its wiki. A real session stays far under it: one console met 192 peers in the 900.4-second GTA Online recording `gta-2026-11-17.txt` and 75 in the 1,114.4-second `gta-night-2026-11-17.txt`, both recorded on 2026-11-17, counted with the measuring script `measure.py` as the distinct remote addresses. So the limit only bounds memory against strangers, which the memory row below measures |
| Gaps a peer keeps | 64 | Each gap is 4 bytes, so 64 are 256 bytes a peer. The latest 64 received gaps of the 163 peers with that many in `gta-2026-11-17.txt` covered 3.47 to 39.68 seconds, median 22.8, and of the 62 in `gta-night-2026-11-17.txt` 3.26 to 230.07 seconds, median 19.28, measured with `measure.py` on 2026-11-18, so the spread covers a peer's latest 3 to 230 seconds, not its whole session; the limits page says it too |
| Memory of 20,000 peers | 16,232,096 bytes, and 16,252,096 bytes with one snapshot | Measured on a Windows 11 machine with 8 logical cores on 2026-12-03 with `cargo test --workspace --locked -p sniffer-engine --test memory -- --ignored --nocapture measures_the_memory_each_peer_holds`, after each `Peer` grew by 8 bytes to hold its first packet time. At 1,000 peers the same test measured 821,344 bytes, and `keeps_the_measured_memory_of_each_peer` measured from 821,344 bytes alone to 821,836 bytes in runs of more tests on the same day. One snapshot of 20,000 peers took 20,000 bytes in `keeps_the_measured_memory_of_a_full_table_and_one_snapshot`. `keeps_the_measured_memory_of_each_peer` and `keeps_the_measured_memory_of_a_full_table_and_one_snapshot` run in every test run on Windows and fail above 822 bytes a peer, above 17,043,700 bytes and above 21,000 bytes for the snapshot |
| Seconds the capture's charts keep | 600 | The prototype's top charts, which cover up to 10 minutes (`TOTALS` in its `feed.rs`), a length the maintainer decided on 2026-12-03 for the Panels design, not a measurement |
| Seconds a peer's chart keeps | 120 | The prototype's details chart, which covers up to 2 minutes (`DETAIL_SECONDS` in its `spark.rs`) and holds the rows' 48 seconds too, a length the maintainer decided on 2026-12-03 for the Panels design, not a measurement |
| Memory of 20,000 peers' full chart seconds | 20,480,000 bytes | Measured on a Windows 11 machine with 8 logical cores on 2026-12-03 with `cargo test --release -p sniffer-engine --test memory -- --ignored --nocapture measures_the_memory_of_every_peer_with_full_seconds`, 1,024 bytes a peer for 120 seconds of 8 bytes in a `VecDeque` that grows to 128, on top of the table above |
| Ports left out                                            | 53 and 123                                               | DNS and NTP                                                                                                                                                                                           |
| A first fragment                                          | Fragment offset 0                                        | RFC 791                                                                                                                                                                                               |
| How often `watch` and the statistics refresh              | 1 second                                                 | Chosen                                                                                                                                                                                                |
| How soon `watch` and the window show a new peer | 100 milliseconds after the last frame at the earliest | Jakob Nielsen, *Usability Engineering* (1993), chapter 5: 0.1 second is about the limit for a user to feel that the system reacts at once, so a new peer shows that soon and a frame never comes sooner |
| How Npcap hands packets to Sniffer | In batches after the first packet: immediate mode until a read holds a packet, then at most 1 second, the statistics interval, or 16,000 bytes, the minimum copy libpcap's `pcap-npf.c` sets with immediate mode off | Npcap's internals guide calls a large minimum copy the low-CPU setting for sniffers. Measured on a Windows 11 machine with 8 logical cores and Npcap 1.88 on 2026-11-18, with a PS5 in a GTA Online lobby of 27 to 33 peers, `sniffer watch` used 3.03 to 5.02% of one core, median 3.97%, in 5 runs in immediate mode, and 0.66 to 1.80%, median 1.42%, in 6 interleaved runs in batches, with 0 Npcap drops in all; the capture thread woke 184 to 331 times a second against 36 to 75. Reading with `pcap_dispatch` instead of `pcap_next_ex` saved nothing more: 1.14 to 2.75%, median 1.66%, in 6 runs. Sniffer reads with `pcap_dispatch` all the same, one buffer a call, so the packets of one buffer reach the capturing service in one letter. A packet reached Sniffer a median of 163 ms after Npcap stamped it, at most 764 ms, against under a millisecond in immediate mode, and every gap and rate is counted from Npcap's stamp. The first packet doesn't wait for a batch: measured on the same machine on 2026-11-26, with 1,000 datagrams a second flowing, the first packet was read 0.4 to 14.5 ms after the capture opened in 5 runs, against about 130 ms for the first 127 datagrams of a 16,000-byte batch, and `watch` showed it 0.201 to 0.234 s after the start in 4 runs, against 0.309 to 0.341 s with immediate mode off |
| The packet rate Sniffer captures without a drop | About 222,000 datagrams a second | Measured on a Windows 11 machine with 8 logical cores and Npcap 1.88 from 2026-11-26 to 2026-11-27, with 64-byte UDP datagrams sent to the VirtualBox Host-Only adapter, 5 runs at each rate: 0 dropped up to 221,646 a second, the first drop at 227,910 a second, and at most 236,082 counted a second. Npcap sets the ceiling: Sniffer's capture thread read every packet Npcap gave it and its queue left none behind, while `dumpcap` on the same adapter received every datagram. [Rivals](rivals.md#packets-dropped) gives the runs and the command |
| What Packet Monitor sees of a console's forwarded traffic | Both ways, on the console's adapter and on the adapter with internet | Measured on a Windows 11 machine on 2026-11-26, with a PS5 on Ethernet in a GTA Online session shared over Wi-Fi by WinNAT, with `pktmon filter add GTA -t UDP -p 6672`, `pktmon start --capture --pkt-size 128`, 15 seconds, `pktmon counters` and `pktmon stop`. The Ethernet adapter counted 2,485 packets from the console and 2,252 to it, and `pktmon etl2txt` held lines such as `203.0.113.30.6672 > 192.168.50.10.6672: UDP, length 73`, with the peer's address changed here to a documentation address. An address filter, `pktmon filter add PS5 -i 192.168.50.10`, caught only the console's own sent packets, 2,751 in 20 seconds, and none of the replies. So Packet Monitor sees what Npcap sees, given a port filter |
| How often the processes are read again                    | 1 second                                                 | Chosen, the interval `watch` already refreshes at, so a program that starts or stops shows in the next frame |
| A rate's whole second                                     | 1 second                                                 | Chosen: a rate is the count inside one whole second of the packets' own time, so no shorter window, average or smoothing is guessed                                                                   |
| A high rate's cut-off                                     | None                                                     | No source gives one, so Sniffer shows each peer's factor over the mean of the peers that spoke in the last whole second and the user decides what is high |
| How long a command waits for the capture service to start | 30 seconds                                               | Chosen, so a blocked Npcap call fails with a message instead of hanging                                                                                                                               |
| How long a test waits for one step | 60 seconds, `PATIENCE` in `testing/wait.rs` | Chosen, the one deadline every engine and app test wait shares, so only a stuck step ends a test |
| How long the flood test drains                            | 10 seconds after the blast                               | Chosen, so the backlog measured at the end has time to clear                                                                                                                                          |
| The load measurement's deadline                           | 60 seconds                                               | Chosen, above the 1.7 seconds the slowest measured shape took to handle what reached it, so a stuck run still ends                                                                                    |
| A benchmark replay's deadline                             | 60 seconds                                               | Chosen, the load measurement's deadline, so a stuck replay ends instead of hanging                                                                                                                    |
| Peers in one shared chunk of the peer table | 16 | Chosen: a snapshot shares each full chunk of 16 peers with the table, and a datagram to a peer in a shared chunk copies that chunk alone |
| Datagrams a benchmark replay keeps ahead of the engine | 16,382 | Chosen: half the capture queue's ceiling of 32,765 datagrams, so the service's other letters, which count toward that ceiling, always find room; windows of 64, 1,000 and 16,000 replayed `gta-2026-11-17.txt` in the same time on an Apple M1 Pro on 2026-11-18 |

How fast the capture was measured to run is on [the limits page](https://sniffer.rs/docs/reference/limits).

## Ports

| Number                                     | Value | From                                                                                        |
| ------------------------------------------ | ----- | ------------------------------------------------------------------------------------------- |
| Ports kept between a side's first and last | 8 | Measured in the PS5 recordings of 2026-11-17 with `measure.py`: the most remote ports any peer used between its first and last was 5, by one peer with 7 ports in all, among 192 peers in `gta-2026-11-17.txt`, and 1 among 75 in `gta-night-2026-11-17.txt`; no peer's local port ever changed, so the 8 holds every measured peer, and a stranger that sends from 65,536 ports shows `and more` |
| Times a port that only switched came back after another port | 1 | Measured in the PS5 recordings of 2026-11-17: the two addresses that switched ports returned to a port once, one with 17345, 6672, 17345, 6672 and the other with 12700, 12535, 12700, while a third address returned to each of 1043 and 6672 thousands of times; a port that returned more than once counts as a player |
| Ports tracked to count the players of one address | 4 | Chosen, one more than the two players measured at one address, with a port that has not proven itself replaced by a new one |

## Spreads

| Number | Value | From |
| --- | --- | --- |
| The lower quartile, median and upper quartile of every gap and size | The value at rank ceil(N × P / 100) of the N values sorted from least to greatest, with P 25, 50 and 75 | The nearest-rank method, as Wikipedia's [Percentile](https://en.wikipedia.org/wiki/Percentile#The_nearest-rank_method) article gives it: the smallest value that at least P percent of the values are at or below, so each is a value that was measured, never an average of two. `analysis.rs` computes it and `summarizes_by_the_nearest_rank_five_numbers` pins it |

## Services

| Number                                           | Value          | From                                                                                                                                                                                                  |
| ------------------------------------------------ | -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A service's queue ceiling                        | 32,768 letters | Chosen: the next power of two above the largest backlog measured to drain, 13,662 packets at `b881449` in [the limits page](https://sniffer.rs/docs/reference/limits), and above the 20,000-peer limit, so one packet from every peer fits |
| Letters a queue keeps for a run's start, pause, resume and close | 3 letters | The most run letters one command sends, counted from the capture service: a start refused while a run is open sends the old run's close, the new run's start and its close, and `the_most_run_letters_one_command_sends_is_what_each_queue_reserves` pins it, so one command's letters always arrive whole; see [the limits page](https://sniffer.rs/docs/reference/limits) |
| Packets in one history letter                    | At most 64     | Measured on a Windows 11 machine with 8 logical cores on 2026-11-15: one letter to history cost about 325 ns of a known-peer packet, so at 64 a letter it costs about 5 ns, under 1% of the packet; with it `measures_the_most_datagrams_the_capture_service_handles` took a known-peer packet from 973 to 765 ns at the median of ten interleaved runs at high priority (from 966,751 / 1,027,608 / 1,515,321 to 1,188,327 / 1,306,929 / 1,684,207 a second, lowest / median / highest), faster in all ten pairs |
| Memory one queued letter takes                   | 48 bytes       | Measured in the hardening flood at `8dd76e7`, the growth per datagram a service falls behind                                                                                                          |
| How long a stop waits for one service            | 30 seconds     | Chosen, the same patience as a capture start, so a handler that never returns fails with a message instead of hanging                                                                                 |
| How often a draining service checks its queue    | 1 millisecond  | Chosen, so a drain waits a millisecond between checks while another thread still holds letters, and the wait costs almost nothing                                                                     |
| Threads that load the lists at start | One per logical processor, as Windows counts them through Rust's `available_parallelism` | Measured on a Windows 11 machine with 4 cores and 8 logical processors on 2026-11-18, in 5 runs each of the lists loaded together, interleaved with 5 of them loaded on one thread in a build of the same day: the first frame of `sniffer watch` came 0.347 to 0.449 seconds after launch, median 0.389, against 0.612 to 0.714, median 0.664, and the peak working set was 93.6 to 94.0 MB, median 93.8, against 78.9 to 79.5 MB, since several lists are parsed at once |

## Your line

| Number                                 | Value              | From                                                                                                  |
| -------------------------------------- | ------------------ | ----------------------------------------------------------------------------------------------------- |
| The target of your line's echoes       | 1.1.1.1            | Chosen, Cloudflare's public resolver, so the address is public and answers ICMP without a name lookup |
| How often `watch` and the line refresh | 1 second           | Chosen, the interval `watch` already refreshes at; the line sends an echo at most once in it, and an echo that waits longer holds the next one back until it ends, so two never run at once |
| How often the line echoes before the capture meets a peer | 4000 milliseconds | How long one echo waits for its answer, the row below, so an idle capture never holds a line result older than one echo's wait. Measured on a Windows 11 machine with 8 logical cores and Npcap 1.88 on 2026-11-19 with `crates/benchmark/rivals.ps1`: `sniffer watch` with no traffic used less processor than tshark only with the echo slowed, as [Rivals](rivals.md) shows. The first peer brings the next echo to one second after the last |
| How long one echo waits for its answer | 4000 milliseconds  | Microsoft's `ping` page, whose `/w` time-out defaults to 4000 milliseconds; a call without an event or routine returns after its time-out, so no echo overlaps the next, [`IcmpSendEcho2`](https://learn.microsoft.com/en-us/windows/win32/api/icmpapi/nf-icmpapi-icmpsendecho2) and [`Icmp6SendEcho2`](https://learn.microsoft.com/en-us/windows/win32/api/icmpapi/nf-icmpapi-icmp6sendecho2) |
| Results the line keeps                 | 3,600, one hour    | Chosen, one result for each second of an hour                                                         |
| The echo's payload                     | 32 bytes of zeroes | Microsoft's `ping` page, whose default data size is 32 bytes                                          |
| The echo reply's spare room            | 8 bytes and an `IO_STATUS_BLOCK` | Microsoft's [`IcmpSendEcho2`](https://learn.microsoft.com/en-us/windows/win32/api/icmpapi/nf-icmpapi-icmpsendecho2) and [`Icmp6SendEcho2`](https://learn.microsoft.com/en-us/windows/win32/api/icmpapi/nf-icmpapi-icmp6sendecho2) pages: the reply buffer holds the reply, the request's bytes, 8 bytes for an ICMP error message, and, on the IPv6 page, an `IO_STATUS_BLOCK`; Sniffer leaves all of it for both |

## Pinging

| Number                                            | Value             | From                                                                                                                                                                 |
| ------------------------------------------------- | ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Echoes `sniffer ping` sends                       | 4                 | Microsoft's `ping` page, whose `/n` count defaults to 4                                                                                                              |
| How long `sniffer ping` waits for an answer       | 4000 milliseconds | Microsoft's `ping` page, whose `/w` time-out defaults to 4000 milliseconds                                                                                           |
| Time between `sniffer ping` echoes                | 1 second          | The line's own interval above, and the default of Linux's `ping`, whose manual waits one second between packets, <https://man7.org/linux/man-pages/man8/ping.8.html> |
| Hops `sniffer traceroute` tries                   | 30                | Microsoft's `tracert` page, whose maximum number of hops defaults to 30                                                                                              |
| Probes `sniffer traceroute` sends for each hop    | 3                 | Microsoft's `tracert` page, whose output shows three round-trip times for each hop                                                                                   |
| How long `sniffer traceroute` waits for an answer | 4000 milliseconds | Microsoft's `tracert` page, whose `/w` time-out defaults to 4000 milliseconds                                                                                        |

## Session numbers

Every time and count behind a peer's kind and state comes from an analyser's report of a real recording, never from the code, as [the recording page](https://sniffer.rs/docs/guides/recording) says.

| Number                 | Measured so far                                                                                                                           |
| ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| Goodbye size           | 67 bytes, from 143 players in the GTA Online recording of 2026-11-17 and 35 in the night recording                                        |
| Sends before an answer | 8 packets, from 171 addresses that answered in the day recording, and 4 packets, from 61 in the night recording                           |
| Party hosts            | AS8075, Microsoft's network, and Sony's AS33353 and AS25562                                                                               |
| Away before a rejoin alert | 13,680 milliseconds, the shortest silence before a goodbye in 385 goodbyes of the PS5 recordings of 2026-11-17 to 26 |
| Every other one        | Not yet, since it needs a console recording with the notes the recording page lists                                                             |

A player joins on one packet each way, which is the meaning of joined and not a count, as [the peers page](https://sniffer.rs/docs/concepts/peers) says.

The `listed-rejoin` alert tells a return only when the peer was away for at least the rejoin time above, from the last packet before its goodbye to its first packet each way after it.
Before 384 of the 385 goodbyes, the peer had sent nothing for 13.68 seconds or more, and 261 of those silences lasted 15 to 16 seconds.
The one goodbye with no silence before it came from 104.142.185.192 in `gta-lobby-switch-2026-11-18.txt`, whose other flow kept playing, so it was back after 0.61 seconds and never left.
That reconnect is in `crates/engine/tests/recordings/reconnect.recording` as 203.0.113.22, and the alert stays silent on it.
The three rejoins in the recordings came back after 164.75, 172.75 and 236.36 seconds, each with the 201-byte join packets.
The one at 236.36 seconds, in the same recording, is in `crates/engine/tests/recordings/rejoin.recording` as 203.0.113.21, and the alert tells it.

The party hosts are the three networks of the `party-host` table, which the built-in network tables take from [`xbox.json`](../../crates/engine/src/platforms/xbox.json) for Microsoft's AS8075 and [`playstation.json`](../../crates/engine/src/platforms/playstation.json) for Sony's AS33353 and AS25562.
Microsoft's party host network is AS8075, which Microsoft's peering page names as its global network for Microsoft online services and Azure, checked on 2026-11-08.
PlayFab Party, the GDK's voice and networking service, hosts its relays on Azure, so the analyser counts AS8075 as a party host.
Sony's two networks are in the table because they are Sony Interactive Entertainment's, as the RDAP records in the `source` field of their rows in `playstation.json` show, and those records prove the holder's name only: no source says Sony hosts party chat there, and the recordings hold no Sony party chat.
Two addresses in AS33353 played as players in the recordings of 2026-11-17 and 18, so [the peers page](https://sniffer.rs/docs/concepts/peers) counts a Sony or Microsoft address as a player once it answers on the game's port, and the rest of AS33353 and AS25562 stays a party host until a source or a recording says otherwise.

## Lists

| Number                                 | Value                                     | From                                                                            |
| -------------------------------------- | ----------------------------------------- | ------------------------------------------------------------------------------- |
| How often each list refreshes          | Once its server's lifetime has passed, an hour after its last answer when it gives none or a shorter one, or each month for DB-IP | Each server's `Cache-Control` answer, recorded on 2026-11-18, as [the IP data page](https://sniffer.rs/docs/reference/ip-data) says, and DB-IP's new file each month |
| A list's size ceiling                  | 4 times its size                          | Sizes measured on 2026-11-15, and the factor chosen                             |
| How often Sniffer checks for due lists | Every hour                                | Chosen                                                                          |
| The largest download during a capture  | 5 MB                                      | Chosen, and a list whose size ceiling would pass it waits until no capture runs |
| A list refused for shrinking           | Under half the records of the copy in use | Chosen                                                                          |
| Opening the city file                  | 0.4361 ms, memory-mapped                  | Measured on a Windows 11 machine with 8 logical cores on 2026-11-14, the median of five runs of `measures_the_open_of_a_geoip_file` in a release test build, on the 126,873,350-byte file; reading it whole and counting its 14,288,137 networks took 648.2402 ms |
| Memory after opening the city file     | 9,265,152 bytes of working set            | Measured on a Windows 11 machine with 8 logical cores on 2026-11-14, the median of five runs of `measures_the_open_of_a_geoip_file` in a release test build, on the 126,873,350-byte file; read whole it was 135,512,064 bytes |
| Memory after 100,000 city lookups      | 70,995,968 bytes of working set           | Measured on a Windows 11 machine with 8 logical cores on 2026-11-14, the median of five runs of `measures_the_open_of_a_geoip_file` in a release test build, on the 126,873,350-byte file, for 100,000 IPv4 addresses spread 42,949 apart; read whole it was 135,577,600 bytes |
| Counting a daily GeoIP file's networks | 24.0596 ms and 15.2141 ms                 | Measured on a Windows 11 machine with 8 logical cores on 2026-11-14, the median of five runs of `measures_the_open_of_a_geoip_file` in a release test build, for origin-asn and the old user-country of 2026-11-11, paid by `sniffer lists` and a refresh, not by a launch |
| Unpacking the city file                | 0.6601 s with zlib-rs, 1.1115 s with miniz_oxide | Measured on a Windows 11 machine with 8 logical cores on 2026-11-14, the median of five interleaved runs in a release test build, unpacking the 60,125,343-byte DB-IP City Lite download to 126,873,350 bytes in 8 KiB writes; the lowest and highest were 0.6478 and 0.7630 s for zlib-rs, 0.9145 and 1.2600 s for miniz_oxide, so zlib-rs is 40.6% faster |
| The size of `sniffer.exe`              | 16,278,528 bytes                          | Measured on a Windows 11 machine with 8 logical cores on 2026-11-19 from `cargo build --release --locked --target x86_64-pc-windows-msvc`, with flate2's zlib-rs backend, the built-in country file packed with gzip and the network file kept as it is, as [Building](building.md) says; it was 22,262,784 bytes on 2026-11-18 and 12,881,408 bytes on 2026-11-14 |
| The widest block a list may hold       | /8 for IPv4 and /12 for IPv6              | IANA's widest allocation to one registry, in its IPv4 address space and IPv6 unicast address assignments registries |
| Retries after a failed download        | 1 minute, doubling up to 6 hours          | Chosen, and the server's `Retry-After` on a refusal, from RFC 9110              |
| A list counts as stale                 | Once its refresh is due and the latest check failed | RFC 9111, section 4.2: a response is stale once its age passes its freshness lifetime; Sniffer marks it only when a check couldn't renew it, so it counts no misses |
| Hosting networks' share of a country   | Under 1%, or up to 3% on brianhama's list | Sniffer's own choice, unmeasured as of 2026-11-15, over APNIC's counts          |
| IEEE names that are not makers         | IEEE Registration Authority and Private   | The IEEE OUI registry uses them for assignments, not device makers              |

### Each list's measured size

Each list's measured size is the `Bytes::of` value in its row of `crates/engine/src/lists/catalogue.rs`, and the 4 times ceiling above uses it.
All were measured on 2026-11-15 with the script below, and 17 of them had drifted from their earlier measurement, the largest Google's VPN feed, up 10%.
A size is a dated measurement, since each owner updates its list, and PIA's list changes size between two requests.
A page entry has a size for its page and a size for the file behind it.
A checksummed entry has a size for its file and one for its checksum.
DB-IP City Lite's unpacked size was measured by unpacking its download.
The network-tables size is that of the copy built into the .exe, since its address serves no file yet, and a test fails when the two differ.
`crates/engine/check-list-sizes.sh` downloads every list again with GET, on macOS, Linux or Git Bash with `curl`, and prints its live size beside the size in its row, so anyone can re-measure them.

## Lookups

| Number                                                           | Value                                                                            | From                                                                                                                                   |
| ---------------------------------------------------------------- | -------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| A JSON document's deepest nesting                                | 512                                                                              | Chosen: a real list, answer or notebook never nests near 512, so it bounds a hostile document without refusing a real one              |
| The RDAP bootstrap file's ceiling                                | 22,516 bytes                                                                     | 4 times IANA's file, measured at 5,629 bytes                                                                                           |
| The RDAP IPv6 bootstrap file's ceiling                           | 5,904 bytes                                                                      | 4 times IANA's IPv6 file, measured at 1,476 bytes                                                                                      |
| An RDAP answer's ceiling                                         | 73,904 bytes                                                                     | 4 times the largest answer measured, 18,476 bytes from RIPE                                                                            |
| Time between two LACNIC requests | 6 seconds | LACNIC's [RDAP slides](https://ftp.registro.br/pub/gter/gter41/07-RDAP-LACNIC.pdf) of May 2016, read on 2026-11-18: "10 per minute and 1000 per hour, whichever is violated first"; one request each 6 seconds keeps under both, since 1000 an hour allows one each 3.6 seconds |
| RIPE's pause after it answers 429                                | Until midnight UTC                                                               | RIPE's docs, since RIPE sends no `Retry-After`                                                                                         |
| How long an RDAP answer is kept | An hour, until the hourly check | No registry gives a lifetime: ARIN, RIPE NCC, APNIC, LACNIC and AFRINIC sent no `Cache-Control`, `Expires` or `ETag`, checked from a Mac on 2026-11-18, and APNIC's `Last-Modified` is the answer's own time, so an answer is asked again once the hour that a list with no lifetime waits has passed |
| How long a hostname is kept | Its DNS record's lifetime, at most 24 hours | RFC 2181 for the record's lifetime, and 24 hours chosen as the ceiling against a record that claims years |
| Retries after a failed lookup                                    | 1 minute, doubling up to 6 hours                                                 | Chosen, and the registry's `Retry-After` on a refusal, from RFC 7480                                                                   |
| A DNS query's timeout                                            | 10 seconds                                                                       | Windows' DNS client stops querying after 10 seconds, from Microsoft's DNS client resolution timeouts                                   |
| How long one peer's hostname walk can hold another peer's        | 10 seconds, one DNS query's timeout                                              | A walk yields to the next peer after each forward query, and Windows' DNS client stops querying after 10 seconds                       |
| The longest hostname, and label                                  | 253 and 63 characters                                                            | DNS's limits                                                                                                                           |
| Characters stripped from registry text                           | Every Unicode format control (Cf) and the line and paragraph separators (Zl, Zp) | Unicode Character Database, General_Category, Unicode 16.0                                                                             |

## Storage and downloads

| Number                                 | Value                                                                                                            | From                                                                                                                           |
| -------------------------------------- | ---------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| How often history is saved             | Within 5 seconds of a change                                                                                     | Chosen                                                                                                                         |
| The longest line in a recording        | 16,384 bytes                                                                                                     | Chosen, so a note holds several pages of text while an endless line stays bounded, and a note is cut at 16,351 bytes           |
| The longest cache file name            | 255 characters                                                                                                   | Microsoft's page on the maximum path length                                                                                    |
| The longest cache file Sniffer reads   | A kept answer 73,904 bytes, a list file its own size ceiling, and the ledger every list's ceiling together       | The RDAP answer's ceiling, the list's size ceiling above, and one ledger line per list                                          |
| An RDAP request's budget               | 30 seconds                                                                                                       | Microsoft's `WinHttpSetTimeouts` receive default, applied to the whole request, so a registry that trickles packets still ends |
| An HTTP date's year window             | 1900 to 9999, and a two-digit year more than 50 years ahead reads as the most recent past year                   | RFC 9110 section 5.6.7 for the two-digit rule, and the year window chosen                                                      |
| A list request's budget                | 1 hour                                                                                                           | Chosen, so the largest list at its 280,688,636-byte ceiling finishes at 0.62 Mbit/s                                            |
| A Windows HTTP stage's patience        | 30 seconds, or the request's shorter budget                                                                      | Microsoft's `WinHttpSetTimeouts` page gives sending and receiving 30 seconds by default, and 30 seconds is chosen for resolving and connecting, where the page gives no limit for resolving and 60 seconds for connecting, and the request's own budget when shorter |
| The wait for a whole response head     | 30 seconds, or the request's shorter budget                                                                      | The same patience as a Windows HTTP stage, applied to the head in place of Microsoft's 90-second receive-response default     |
| The periods a peer's seen counts cover | The last 24 hours, the last 7 days, the last 30 days, the last 365 days, and all time, rolled back from the read | Chosen by the maintainer on 2026-11-11, since a calendar week or month starts on a different day in each country               |
| A notebook label's length              | 256 bytes                                                                                                        | Chosen, so a label fits one table column while a hostile import stays small                                                    |
| A notebook list name's length          | 256 bytes                                                                                                        | Chosen, so a list name fits one peer's line while a hostile import stays small                                                 |
| A notebook note's length               | 16,384 bytes                                                                                                     | The recording's longest line, which already holds a note cut at 16,351 bytes                                                   |
| A notebook, address list or report file | 67,108,864 bytes                                                                                                | Chosen: 4,096 notes at the longest note, so a real notebook fits while a hostile file stays bounded                            |
| A parsed notebook's values             | 2,097,152 values                                                                                                 | The notebook file limit of 67,108,864 bytes divided by the 32 bytes one `Json` value takes, so an import's tree takes no more memory than its file |
| A plain text address list              | 20,000 addresses                                                                                                 | The peer limit a capture keeps                                                                                                 |
| An address line in a plain text list   | 64 bytes                                                                                                         | Chosen: the longest IPv6 address in text is 45 characters, so 64 holds one address with room to spare                          |
| The log's size                         | 1,048,576 bytes, and the oldest half goes when a line would pass it                                              | Windows' own Application event log, whose maximum size defaults to 1 megabyte, in Microsoft's [EventLogService policy page](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-eventlogservice#specifymaximumfilesizeapplicationlog) and [Eventlog key page](https://learn.microsoft.com/windows/win32/eventlog/eventlog-key) |
| How often `sniffer logs --follow` reads the log again | 1 second                                                                                          | Chosen, the interval `watch` already refreshes at                                                                              |

## IP types

Every mobile and fixed-line word and domain in `crates/engine/src/lists/network-tables.json` cites in its `source` field the DNS answer or registry record that holds it.
`crates/engine/check-network-tables.sh` reads each row's source again with `curl` and `jq`, and prints every row whose source no longer says what the row holds.
The 1% and 3% hosting caps are Sniffer's own choice, unmeasured as of 2026-11-15, since the recordings hold no home or mobile peer on a network ipverse calls hosting.

### Sources the recordings judged

Each source below waited for a PS5 recording, and none joins Sniffer, because none types a peer that no other source types without also typing peers wrongly.
The counts come from six recordings of GTA Online made on a PS5 on 2026-11-17, 2026-11-18 and 2026-11-26, which hold 395 peers that answered the console.
Sniffer's own `sniffer type --json` typed each peer on 2026-11-26, and a source's label counts as wrong when Sniffer matched that peer to another type by a list, a company, a hostname or a registration, or when the peer's hostname or registry name holds a fixed-line word of `network-tables.json`.

| Source | Peers it types | Typed wrongly | Typed by no stronger source | Why it stays out |
| --- | --- | --- | --- | --- |
| The mobile networks known as mobile only by their name: AS51207, AS42863, AS20978, AS16232, AS16299, AS57513, AS38999, AS21928, AS26615, AS60339, AS265540 and AS36522 | 0 | 0 | 0 | No peer sits on them |
| The networks whose samples left doubt: AS6167, AS22085 and AS20365 | 0 | 0 | 0 | No peer sits on them |
| NVIDIA's GeForce NOW address list, `ipranges.nvidiangn.net/v1/ips`, read on 2026-11-26 | 0 | 0 | 0 | No peer sits in it |
| Game companies' networks: Roblox AS22697, Activision AS40551 and AS14588, Demonware AS60229, Epic Games AS4356, Nintendo AS11278 and AS152877, Electronic Arts AS33572 and AS7060, Riot AS62830, Bandai Namco AS207421 and Behaviour AS393304 | 0 | 0 | 0 | No peer sits on them |
| ipverse's business category, as an Organization type | 23 | 6 | 18 | Four of the six are Take-Two's game servers, one is a Kcell mobile line and one is an FTTH line, and no source names any of the 17 others a business line |
| ipverse's government category | 0 | 0 | 0 | No peer sits on it |
| Satellite networks with no users in APNIC's counts: AS12440, AS44795, AS201935 and AS44703 | 0 | 0 | 0 | No peer sits on them |
| The Hamachi and Radmin blocks, 25.0.0.0/8 and 26.0.0.0/8 | 0 | 0 | 0 | No peer sits in them |
| The hosting cap band, a hosting network between 1% and 3% of its country's users | 0 of 8 peers on hosting networks | 0 | 0 | No peer sits in the band, so the 1% and 3% caps stay unmeasured |
| A peer's hop count | 395 | Not judged | Not judged | The received hop counts run from 42 to 56, from 111 to 115 and from 237 to 246, and no peer has a known line type to judge them against |

## Numbers still to source

Each row names the number as the tables above give it, and the job that replaces its choice with a source, a capture or a measurement.
The jobs are `sourcing-intervals` for times and how often, `sourcing-size-bounds` for byte and item limits, `sourcing-list-limits` for the list ceiling, shrink and capture limits, `sourcing-retry-backoff` for the doubling wait after a failure, `sourcing-line-target` for the line's target and history, `sourcing-hosting-caps` for the hosting caps and the `wireless` rules, `sourcing-test-deadlines` for the waits only tests use, and `sourcing-refresh-and-retry` for the refresh, kept-answer and stale times.

| Number | Job |
| --- | --- |
| How often `watch` and the statistics refresh | sourcing-intervals |
| How often the processes are read again | sourcing-intervals |
| A rate's whole second | sourcing-intervals |
| How long a command waits for the capture service to start | sourcing-intervals |
| How long a test waits for one step | sourcing-test-deadlines |
| How long the flood test drains | sourcing-test-deadlines |
| The load measurement's deadline | sourcing-test-deadlines |
| A benchmark replay's deadline | sourcing-test-deadlines |
| Peers in one shared chunk of the peer table | sourcing-size-bounds |
| Datagrams a benchmark replay keeps ahead of the engine | sourcing-size-bounds |
| Ports tracked to count the players of one address | sourcing-size-bounds |
| A service's queue ceiling | sourcing-size-bounds |
| Letters a queue keeps for a run's start, pause, resume and close | sourcing-size-bounds |
| How long a stop waits for one service | sourcing-intervals |
| How often a draining service checks its queue | sourcing-intervals |
| The target of your line's echoes | sourcing-line-target |
| How often `watch` and the line refresh | sourcing-intervals |
| Results the line keeps | sourcing-line-target |
| A list's size ceiling | sourcing-list-limits |
| How often Sniffer checks for due lists | sourcing-refresh-and-retry |
| The largest download during a capture | sourcing-list-limits |
| A list refused for shrinking | sourcing-list-limits |
| Retries after a failed download | sourcing-retry-backoff |
| Hosting networks' share of a country | sourcing-hosting-caps |
| A JSON document's deepest nesting | sourcing-size-bounds |
| How long a hostname is kept | sourcing-refresh-and-retry |
| Retries after a failed lookup | sourcing-retry-backoff |
| How often history is saved | sourcing-intervals |
| The longest line in a recording | sourcing-size-bounds |
| An HTTP date's year window | sourcing-size-bounds |
| A list request's budget | sourcing-intervals |
| A Windows HTTP stage's patience | sourcing-intervals |
| The periods a peer's seen counts cover | sourcing-intervals |
| A notebook label's length | sourcing-size-bounds |
| A notebook list name's length | sourcing-size-bounds |
| A notebook, address list or report file | sourcing-size-bounds |
| An address line in a plain text list | sourcing-size-bounds |
| How often `sniffer logs --follow` reads the log again | sourcing-intervals |
| The `wireless` word rules of the IP types | sourcing-hosting-caps |
