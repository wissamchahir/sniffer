# Measurements

Every number Sniffer uses, and where it comes from.
A number comes from a real capture, a measurement or a published source.
A number that comes from none is a defect, and every row below that still says it is chosen is in [Numbers still to source](#numbers-still-to-source), with the job that sources it.

## Capture

| Number                                                    | Value                                                    | From                                                                                                                                                                                                  |
| --------------------------------------------------------- | -------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The oldest Npcap Sniffer runs on                          | 1.86                                                     | Npcap's changelog, since 1.84 and 1.85 can freeze in admin-only mode, which 1.86 fixed                                                                                                                |
| Peers a capture keeps | 20,000 | The largest value Session-Sniffer's setting for disconnected players takes in its wiki. A real session stays far under it: one console met 192 peers in the 900.4-second GTA Online recording `gta-2026-11-17.txt` and 75 in the 1,114.4-second `gta-night-2026-11-17.txt`, both recorded on 2026-11-17, counted with the measuring script `measure.py` as the distinct remote addresses. So the limit only bounds memory against strangers, which the memory row below measures |
| Gaps a peer keeps | 64 | Each gap is 4 bytes, so 64 are 256 bytes a peer. The latest 64 received gaps of the 163 peers with that many in `gta-2026-11-17.txt` covered 3.47 to 39.68 seconds, median 22.8, and of the 62 in `gta-night-2026-11-17.txt` 3.26 to 230.07 seconds, median 19.28, measured with `measure.py` on 2026-11-18, so the spread covers a peer's latest 3 to 230 seconds, not its whole session; the limits page says it too |
| Memory of 20,000 peers | 15,272,112 bytes, and 15,292,112 bytes with one snapshot | Measured on a Windows 11 machine with 8 logical cores on 2026-11-18 with `cargo test --workspace --locked -p sniffer-engine --test memory -- --ignored --nocapture measures_the_memory_each_peer_holds`; `keeps_the_measured_memory_of_each_peer_and_a_full_table` runs in every test run on Windows and fails above 774 bytes a peer, above 16,035,717 bytes and above 21,000 bytes for the snapshot |
| Ports left out                                            | 53 and 123                                               | DNS and NTP                                                                                                                                                                                           |
| A first fragment                                          | Fragment offset 0                                        | RFC 791                                                                                                                                                                                               |
| How often `watch` and the statistics refresh              | 1 second                                                 | Chosen                                                                                                                                                                                                |
| How Npcap hands packets to Sniffer | In batches: immediate mode off, at most 1 second, the statistics interval, or 16,000 bytes, libpcap's own minimum copy | Npcap's internals guide calls a large minimum copy the low-CPU setting for sniffers. Measured on a Windows 11 machine with 8 logical cores and Npcap 1.88 on 2026-11-18, with a PS5 in a GTA Online lobby of 27 to 33 peers, `sniffer watch` used 3.03 to 5.02% of one core, median 3.97%, in 5 runs in immediate mode, and 0.66 to 1.80%, median 1.42%, in 6 interleaved runs in batches, with 0 Npcap drops in all; the capture thread woke 184 to 331 times a second against 36 to 75. Reading with `pcap_dispatch` instead of `pcap_next_ex` saved nothing more: 1.14 to 2.75%, median 1.66%, in 6 runs. A packet reached Sniffer a median of 163 ms after Npcap stamped it, at most 764 ms, against under a millisecond in immediate mode, and every gap and rate is counted from Npcap's stamp |
| How often the processes are read again                    | 1 second                                                 | Chosen, the interval `watch` already refreshes at, so a program that starts or stops shows in the next frame |
| A rate's whole second                                     | 1 second                                                 | Chosen: a rate is the count inside one whole second of the packets' own time, so no shorter window, average or smoothing is guessed                                                                   |
| A high rate's cut-off                                     | None                                                     | No source gives one, so Sniffer shows each peer's factor over the mean of the peers that spoke in the last whole second and the user decides what is high |
| How long a command waits for the capture service to start | 30 seconds                                               | Chosen, so a blocked Npcap call fails with a message instead of hanging                                                                                                                               |
| How long a test waits for one step                        | 5 seconds, five statistics intervals                     | Chosen, so a slow machine still sees five ticks before a test gives up                                                                                                                                |
| How long the flood test drains                            | 10 seconds after the blast                               | Chosen, so the backlog measured at the end has time to clear                                                                                                                                          |
| The load measurement's deadline                           | 60 seconds                                               | Chosen, above the 1.7 seconds the slowest measured shape took to handle what reached it, so a stuck run still ends                                                                                    |
| A benchmark replay's deadline                             | 60 seconds                                               | Chosen, the load measurement's deadline, so a stuck replay ends instead of hanging                                                                                                                    |
| Datagrams a benchmark replay keeps ahead of the engine | 16,382 | Chosen: half the capture queue's ceiling of 32,765 datagrams, so the service's other letters, which count toward that ceiling, always find room; windows of 64, 1,000 and 16,000 replayed `gta-2026-11-17.txt` in the same time on an Apple M1 Pro on 2026-11-18 |

How fast the capture was measured to run is in [limits.md](limits.md).

## Ports

| Number                                     | Value | From                                                                                        |
| ------------------------------------------ | ----- | ------------------------------------------------------------------------------------------- |
| Ports kept between a side's first and last | 8 | Measured in the PS5 recordings of 2026-11-17 with `measure.py`: the most remote ports any peer used between its first and last was 5, by `203.0.113.31` (7 ports in all), among 192 peers in `gta-2026-11-17.txt`, and 1 among 75 in `gta-night-2026-11-17.txt`; no peer's local port ever changed, so the 8 holds every measured peer, and a stranger that sends from 65,536 ports shows `and more` |
| Times a port that only switched came back after another port | 1 | Measured in the PS5 recordings of 2026-11-17: the two addresses that switched ports returned to a port once, `203.0.113.32` (17345, 6672, 17345, 6672) and `203.0.113.33` (12700, 12535, 12700), while `203.0.113.34` returned to each of 1043 and 6672 thousands of times; a port that returned more than once counts as a player |
| Ports tracked to count the players of one address | 4 | Chosen, one more than the two players measured at one address, with a port that has not proven itself replaced by a new one |

## Spreads

| Number | Value | From |
| --- | --- | --- |
| The lower quartile, median and upper quartile of every gap and size | The value at rank ceil(N × P / 100) of the N values sorted from least to greatest, with P 25, 50 and 75 | The nearest-rank method, as Wikipedia's [Percentile](https://en.wikipedia.org/wiki/Percentile#The_nearest-rank_method) article gives it: the smallest value that at least P percent of the values are at or below, so each is a value that was measured, never an average of two. `analysis.rs` computes it and `summarizes_by_the_nearest_rank_five_numbers` pins it |

## Services

| Number                                           | Value          | From                                                                                                                                                                                                  |
| ------------------------------------------------ | -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A service's queue ceiling                        | 32,768 letters | Chosen: the next power of two above the largest backlog measured to drain, 13,662 packets at `b881449` in [limits.md](limits.md), and above the 20,000-peer limit, so one packet from every peer fits |
| Letters a queue keeps for a run's start, pause, resume and close | 3 letters | The most run letters one command sends, counted from the capture service: a start refused while a run is open sends the old run's close, the new run's start and its close, and `the_most_run_letters_one_command_sends_is_what_each_queue_reserves` pins it, so one command's letters always arrive whole; see [limits.md](limits.md) |
| Packets in one history letter                    | At most 64     | Measured on a Windows 11 machine with 8 logical cores on 2026-11-15: one letter to history cost about 325 ns of a known-peer packet, so at 64 a letter it costs about 5 ns, under 1% of the packet; with it `measures_the_most_datagrams_the_capture_service_handles` took a known-peer packet from 973 to 765 ns at the median of ten interleaved runs at high priority (from 966,751 / 1,027,608 / 1,515,321 to 1,188,327 / 1,306,929 / 1,684,207 a second, lowest / median / highest), faster in all ten pairs |
| Memory one queued letter takes                   | 48 bytes       | Measured in the hardening flood at `8dd76e7`, the growth per datagram a service falls behind                                                                                                          |
| How long a stop waits for one service            | 30 seconds     | Chosen, the same patience as a capture start, so a handler that never returns fails with a message instead of hanging                                                                                 |
| How often a draining service checks its queue    | 1 millisecond  | Chosen, so a drain waits a millisecond between checks while another thread still holds letters, and the wait costs almost nothing                                                                     |
| Threads that load the lists at start | One per logical processor, as Windows counts them through Rust's `available_parallelism` | Measured on a Windows 11 machine with 4 cores and 8 logical processors on 2026-11-18, in 5 runs each of the lists loaded together, interleaved with 5 of them loaded on one thread at `e69c1a5d`: the first frame of `sniffer watch` came 0.347 to 0.449 seconds after launch, median 0.389, against 0.612 to 0.714, median 0.664, and the peak working set was 93.6 to 94.0 MB, median 93.8, against 78.9 to 79.5 MB, since several lists are parsed at once |

## Your line

| Number                                 | Value              | From                                                                                                  |
| -------------------------------------- | ------------------ | ----------------------------------------------------------------------------------------------------- |
| The target of your line's echoes       | 1.1.1.1            | Chosen, Cloudflare's public resolver, so the address is public and answers ICMP without a name lookup |
| How often `watch` and the line refresh | 1 second           | Chosen, the interval `watch` already refreshes at; the line sends an echo at most once in it, and an echo that waits longer holds the next one back until it ends, so two never run at once |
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

Every time and count behind a peer's kind and state comes from an analyser's report of a real recording, never from the code, as [recording.md](../guides/recording.md) says.

| Number                 | Measured so far                                                                                                                           |
| ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| Goodbye size           | 67 bytes, from 143 players in the GTA Online recording of 2026-11-17 and 35 in the night recording                                        |
| Sends before an answer | 8 packets, from 171 addresses that answered in the day recording, and 4 packets, from 61 in the night recording                           |
| Party hosts            | AS8075, Microsoft's network, and Sony's AS33353 and AS25562                                                                               |
| Every other one        | Not yet, since it needs a console recording with the notes recording.md lists                                                             |

A player joins on one packet each way, which is the meaning of joined and not a count, as [peers.md](../concepts/peers.md) says.

The party hosts are the three networks of the `party-host` table in [`network-tables.json`](../../crates/engine/src/lists/network-tables.json): Microsoft's AS8075 and Sony's AS33353 and AS25562.
Microsoft's party host network is AS8075, which Microsoft's peering page names as its global network for Microsoft online services and Azure, checked on 2026-11-08.
PlayFab Party, the GDK's voice and networking service, hosts its relays on Azure, so the analyser counts AS8075 as a party host.
Sony's two networks are in the table because they are Sony Interactive Entertainment's, as the RDAP records in the table's `source` field show, and those records prove the holder's name only: no source says Sony hosts party chat there, and the recordings hold no Sony party chat.
Two addresses in AS33353 played as players in the recordings of 2026-11-17 and 18, so [peers.md](../concepts/peers.md) counts a Sony or Microsoft address as a player once it answers on the game's port, and the rest of AS33353 and AS25562 stays a party host until a source or a recording says otherwise.

## Lists

| Number                                 | Value                                     | From                                                                            |
| -------------------------------------- | ----------------------------------------- | ------------------------------------------------------------------------------- |
| How often each list refreshes          | Once its server's lifetime has passed, an hour after its last answer when it gives none or a shorter one, or each month for DB-IP | Each server's `Cache-Control` answer, recorded on 2026-11-18, as [ip-data.md](ip-data.md) says, and DB-IP's new file each month |
| A list's size ceiling                  | 4 times its size                          | Sizes measured on 2026-11-15, and the factor chosen                             |
| How often Sniffer checks for due lists | Every hour                                | Chosen                                                                          |
| The largest download during a capture  | 5 MB                                      | Chosen, and a list whose size ceiling would pass it waits until no capture runs |
| A list refused for shrinking           | Under half the records of the copy in use | Chosen                                                                          |
| Opening the city file                  | 0.4361 ms, memory-mapped                  | Measured on a Windows 11 machine with 8 logical cores on 2026-11-14, the median of five runs of `measures_the_open_of_a_geoip_file` in a release test build, on the 126,873,350-byte file; reading it whole and counting its 14,288,137 networks took 648.2402 ms |
| Memory after opening the city file     | 9,265,152 bytes of working set            | Measured on a Windows 11 machine with 8 logical cores on 2026-11-14, the median of five runs of `measures_the_open_of_a_geoip_file` in a release test build, on the 126,873,350-byte file; read whole it was 135,512,064 bytes |
| Memory after 100,000 city lookups      | 70,995,968 bytes of working set           | Measured on a Windows 11 machine with 8 logical cores on 2026-11-14, the median of five runs of `measures_the_open_of_a_geoip_file` in a release test build, on the 126,873,350-byte file, for 100,000 IPv4 addresses spread 42,949 apart; read whole it was 135,577,600 bytes |
| Counting a daily GeoIP file's networks | 24.0596 ms and 15.2141 ms                 | Measured on a Windows 11 machine with 8 logical cores on 2026-11-14, the median of five runs of `measures_the_open_of_a_geoip_file` in a release test build, for origin-asn and the old user-country of 2026-11-11, paid by `sniffer lists` and a refresh, not by a launch |
| Unpacking the city file                | 0.6601 s with zlib-rs, 1.1115 s with miniz_oxide | Measured on a Windows 11 machine with 8 logical cores on 2026-11-14, the median of five interleaved runs in a release test build, unpacking the 60,125,343-byte DB-IP City Lite download to 126,873,350 bytes in 8 KiB writes; the lowest and highest were 0.6478 and 0.7630 s for zlib-rs, 0.9145 and 1.2600 s for miniz_oxide, so zlib-rs is 40.6% faster |
| The size of `sniffer.exe`              | 22,262,784 bytes                          | Measured on a Windows 11 machine with 8 logical cores on 2026-11-18 from `cargo build --release --locked --target x86_64-pc-windows-msvc`, with flate2's zlib-rs backend, after the built-in country file became DB-IP's 8,515,063-byte Country Lite for IPv4 and IPv6; it was 12,881,408 bytes on 2026-11-14 with the 2,600,366-byte IPv4 `user-country`, and the rest of the growth is other changes since, not measured apart |
| The widest block a list may hold       | /8 for IPv4 and /12 for IPv6              | IANA's widest allocation to one registry, in its IPv4 address space and IPv6 unicast address assignments registries |
| Retries after a failed download        | 1 minute, doubling up to 6 hours          | Chosen, and the server's `Retry-After` on a refusal, from RFC 9110              |
| A list counts as stale                 | Once its refresh is due and the latest check failed | RFC 9111, section 4.2: a response is stale once its age passes its freshness lifetime; Sniffer marks it only when a check couldn't renew it, so it counts no misses |
| Hosting networks' share of a country   | Under 1%, or up to 3% on brianhama's list | Sniffer's own choice, unmeasured as of 2026-11-15, over APNIC's counts          |
| IEEE names that are not makers         | IEEE Registration Authority and Private   | The IEEE OUI registry uses them for assignments, not device makers              |

### Each list's measured size

Each size was measured from the address in `crates/engine/src/lists/catalogue.rs`, and the 4 times ceiling above uses it.
All were measured on 2026-11-15 with the script below, and 17 of them had drifted from their earlier measurement, the largest Google's VPN feed, up 10%.
A size is a dated measurement, since each owner updates its list, and PIA's list changes size between two requests.
A page entry has a size for its page and a size for the file behind it.
A checksummed entry has a size for its file and one for its checksum.
DB-IP City Lite's unpacked size was measured by unpacking its download.
The network-tables size is that of the copy built into the .exe, since its address serves no file yet, and a test fails when the two differ.
`scripts/check-list-sizes.sh` downloads every list again with GET, on macOS, Linux or Git Bash with `curl`, and prints its live size beside the size recorded here, so anyone can re-measure them.

| List                     | Measured bytes |
| ------------------------ | -------------- |
| iana                     | 2,445          |
| iana-ipv6                | 2,300          |
| steam                    | 28,790         |
| icloud-private-relay     | 12,050,243     |
| cloudflare-egress        | 5,864,535      |
| tor                      | 17,775         |
| nordvpn                  | 320,568        |
| mullvad                  | 296,085        |
| pia                      | 171,258        |
| pia-gluetun              | 226,810        |
| ivpn                     | 74,348         |
| windscribe               | 233,861        |
| airvpn                   | 215,061        |
| ovpn                     | 36,210         |
| expressvpn               | 40,179         |
| cyberghost               | 109,876        |
| protonvpn                | 653,643        |
| surfshark                | 137,788        |
| purevpn                  | 86,022         |
| privatevpn               | 18,916         |
| privado                  | 32,937         |
| vpnsecure                | 13,074         |
| fastestvpn               | 30,927         |
| google-vpn               | 1,186,032      |
| google-fi-vpn            | 981            |
| aws                      | 2,754,476      |
| google-cloud             | 117,975        |
| azure page               | 128,298        |
| azure file               | 4,655,501      |
| oracle                   | 236,787        |
| digitalocean             | 53,437         |
| linode                   | 192,744        |
| vultr                    | 20,991         |
| cloudflare               | 505            |
| fastly                   | 451            |
| starlink                 | 521,300        |
| ipverse                  | 70,172,159     |
| brianhama                | 24,159         |
| apnic                    | 3,907,689      |
| origin-asn file          | 10,606,287     |
| origin-asn checksum      | 82             |
| network-tables           | 18,262         |
| dbip-city-lite           | 60,125,343     |
| dbip-country-lite        | 4,205,904      |
| dbip-city-lite unpacked  | 126,873,350    |
| ieee-mas                 | 676,450        |
| ieee-iab                 | 381,117        |
| ieee-mam                 | 764,159        |
| ieee-oui                 | 3,875,121      |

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
| A list request's budget                | 1 hour                                                                                                           | Chosen, so the largest list at its 280,393,184-byte ceiling finishes at 0.63 Mbit/s                                            |
| A Windows HTTP stage's patience        | 30 seconds, or the request's shorter budget                                                                      | Microsoft's `WinHttpSetTimeouts` page gives sending and receiving 30 seconds by default, and 30 seconds is chosen for resolving and connecting, where the page gives no limit for resolving and 60 seconds for connecting, and the request's own budget when shorter |
| The wait for a whole response head     | 30 seconds, or the request's shorter budget                                                                      | The same patience as a Windows HTTP stage, applied to the head in place of Microsoft's 90-second receive-response default     |
| The periods a peer's seen counts cover | The last 24 hours, the last 7 days, the last 30 days, the last 365 days, and all time, rolled back from the read | Chosen by the maintainer on 2026-11-11, since a calendar week or month starts on a different day in each country               |
| A notebook label's length              | 256 bytes                                                                                                        | Chosen, so a label fits one table column while a hostile import stays small                                                    |
| A notebook list name's length          | 256 bytes                                                                                                        | Chosen, so a list name fits one peer's line while a hostile import stays small                                                 |
| A notebook note's length               | 16,384 bytes                                                                                                     | The recording's longest line, which already holds a note cut at 16,351 bytes                                                   |
| A notebook export or import file       | 67,108,864 bytes                                                                                                 | Chosen: 4,096 notes at the longest note, so a real notebook fits while a hostile file stays bounded                            |
| A parsed notebook's values             | 2,097,152 values                                                                                                 | The notebook file limit of 67,108,864 bytes divided by the 32 bytes one `Json` value takes, so an import's tree takes no more memory than its file |
| A plain text address list              | 20,000 addresses                                                                                                 | The peer limit a capture keeps                                                                                                 |
| An address line in a plain text list   | 64 bytes                                                                                                         | Chosen: the longest IPv6 address in text is 45 characters, so 64 holds one address with room to spare                          |
| The log's size                         | 1,048,576 bytes, and the oldest half goes when a line would pass it                                              | Windows' own Application event log, whose maximum size defaults to 1 megabyte, in Microsoft's [EventLogService policy page](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-eventlogservice#specifymaximumfilesizeapplicationlog) and [Eventlog key page](https://learn.microsoft.com/windows/win32/eventlog/eventlog-key) |
| How often `sniffer logs --follow` reads the log again | 1 second                                                                                          | Chosen, the interval `watch` already refreshes at                                                                              |

## IP types

Every mobile and fixed-line word and domain of [ip-types.md](../concepts/ip-types.md) cites the DNS answer or registry record that holds it, and its [measurement](../concepts/ip-types.md#where-each-word-comes-from) over the PS5 recordings.
Its 1% and 3% hosting caps are Sniffer's own choice, unmeasured as of 2026-11-15, since the recordings hold no home or mobile peer on a network ipverse calls hosting.

## Build

| Number                                    | Value            | From                                                                                                                                                                                                      |
| ----------------------------------------- | ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `sniffer.exe`'s size in the release build | 12,949,504 bytes | Measured on a Windows 11 machine with 8 logical cores on 2026-11-15 with rustc 1.100.0 and the generated Windows bindings, from a clean `cargo build --release --locked --target x86_64-pc-windows-msvc` under `lto = "fat"` and `codegen-units = 1` |
| A clean release build's time              | 78.6 seconds     | One such clean build, against 99.8 seconds for one with the `windows` crate the same night                                                              |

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
| A notebook export or import file | sourcing-size-bounds |
| An address line in a plain text list | sourcing-size-bounds |
| How often `sniffer logs --follow` reads the log again | sourcing-intervals |
| The `wireless` word rules of [ip-types.md](../concepts/ip-types.md) | sourcing-hosting-caps |
