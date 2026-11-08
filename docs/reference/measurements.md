# Measurements

Every number Sniffer uses, and where it comes from.
A number comes from a real capture, a measurement or a published source, and the few that come from none are marked as chosen, so a capture can replace them.

## Capture

| Number                                                    | Value                                                  | From                                                                                                                                                                                                                     |
| --------------------------------------------------------- | ------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| The oldest Npcap Sniffer runs on                          | 1.86                                                   | Npcap's changelog, since 1.84 and 1.85 can freeze in admin-only mode, which 1.86 fixed                                                                                                                                   |
| Peers a capture keeps                                     | 20,000                                                 | Chosen, from Session-Sniffer's limit of 20,000 disconnected players in its wiki                                                                                                                                          |
| Memory of 20,000 peers                                    | 1,998,864 bytes, and 3,946,656 bytes with one snapshot | Measured on the PC on 2026-11-08 at commit `b881449` with `cargo test --workspace --locked --release -- --ignored --nocapture measures_the_memory_each_peer_holds`, whose counting allocator fails above 2,098,807 bytes |
| Ports left out                                            | 53 and 123                                             | DNS and NTP                                                                                                                                                                                                              |
| A first fragment                                          | Fragment offset 0                                      | RFC 791                                                                                                                                                                                                                  |
| How often `watch` and the statistics refresh              | 1 second                                               | Chosen                                                                                                                                                                                                                   |
| How long a command waits for the capture service to start | 30 seconds                                             | Chosen, so a blocked Npcap call fails with a message instead of hanging                                                                                                                                                  |

How fast the capture was measured to run is in [limits.md](limits.md).

## Services

| Number                         | Value          | From                                                                                                                                                                                                  |
| ------------------------------ | -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A service's queue ceiling      | 32,768 letters | Chosen: the next power of two above the largest backlog measured to drain, 13,662 packets at `b881449` in [limits.md](limits.md), and above the 20,000-peer limit, so one packet from every peer fits |
| Memory one queued letter takes | 48 bytes       | Measured in the hardening flood at `8dd76e7`, the growth per datagram a service falls behind                                                                                                          |

## Session numbers

Every time and count behind a peer's kind and state comes from an analyser's report of a real recording, never from the code, as [recording.md](../guides/recording.md) says.

| Number          | Measured so far                                                              |
| --------------- | ---------------------------------------------------------------------------- |
| Packets to show | 26 packets, from one recording of this PC's own traffic                      |
| Party hosts     | AS8075 and AS8068, both Microsoft                                            |
| Every other one | Not yet, since it needs a console recording of a real game session           |

The party host networks are chosen, since the analyser's company list names them and no source does.

## Lists

| Number                                 | Value                                     | From                                                                            |
| -------------------------------------- | ----------------------------------------- | ------------------------------------------------------------------------------- |
| How often each list refreshes          | Daily, every 7 or 30 days, or each month  | Each list's own updates, as [ip-data.md](ip-data.md) says                       |
| A list's size ceiling                  | 4 times its size                          | Each size measured on 2026-11-07, and the factor chosen                         |
| How often Sniffer checks for due lists | Every hour                                | Chosen                                                                          |
| The largest download during a capture  | 5 MB                                      | Chosen, and a list whose size ceiling would pass it waits until no capture runs |
| A list refused for shrinking           | Under half the records of the copy in use | Chosen                                                                          |
| Retries after a failed download        | 1 minute, doubling up to 6 hours          | Chosen, and the server's `Retry-After` on a refusal, from RFC 9110              |
| A list counts as stale                 | After 3 missed refreshes                  | Chosen                                                                          |
| Hosting networks' share of a country   | Under 1%, or up to 3% on brianhama's list | APNIC's counts, checked on 17 known networks                                    |

## Lookups

| Number                                                           | Value                                         | From                                                                                                                                   |
| ---------------------------------------------------------------- | --------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| The RDAP bootstrap file's ceiling                                | 22,516 bytes                                  | 4 times IANA's file, measured at 5,629 bytes                                                                                           |
| An RDAP bootstrap replacement                                    | At least half the prefixes of the file in use | Chosen, so a truncated file can't shrink the registry list                                                                             |
| An RDAP answer's ceiling                                         | 73,904 bytes                                  | 4 times the largest answer measured, 18,476 bytes from RIPE                                                                            |
| Time between two LACNIC requests                                 | 6 seconds                                     | LACNIC's limit of 10 a minute, from its 2016 slides, which no current page confirms                                                    |
| RIPE's pause after it answers 429                                | Until midnight UTC                            | RIPE's docs, since RIPE sends no `Retry-After`                                                                                         |
| How long an RDAP answer is kept                                  | 24 hours                                      | Chosen: five registries sent no `Cache-Control`, checked on 2026-11-08                                                                 |
| How long a hostname is kept                                      | Its DNS record's lifetime                     | RFC 2181                                                                                                                               |
| Retries after a failed lookup                                    | 1 minute, doubling up to 6 hours              | Chosen, and the registry's `Retry-After` on a refusal, from RFC 7480                                                                   |
| Requests one answer per range saves                              | 21 of 144                                     | 144 saved RDAP answers from the IP-type sample, 6 addresses per carrier network, measured on 2026-11-06; they name 123 distinct ranges |
| Addresses a reused parent range answers with the parent's record | 6 of 144                                      | The same sample: 3 parent ranges each hold a more specific answer, so a parent fetched first answers 6 addresses with its record       |
| A DNS query's timeout                                            | 10 seconds                                    | Windows' DNS client stops querying after 10 seconds, from Microsoft's DNS client resolution timeouts                                   |
| The longest hostname, and label                                  | 253 and 63 characters                         | DNS's limits                                                                                                                           |

## Storage and downloads

| Number                          | Value                                       | From                                                                                                                           |
| ------------------------------- | ------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| How often history is saved      | Within 5 seconds of a change                | Chosen                                                                                                                         |
| The longest line in a recording | 16,384 bytes                                | Chosen, so a note holds several pages of text while an endless line stays bounded, and a note is cut at 16,351 bytes           |
| The longest cache file name     | 255 characters                              | Microsoft's page on the maximum path length                                                                                    |
| An RDAP request's budget        | 30 seconds                                  | Microsoft's `WinHttpSetTimeouts` receive default, applied to the whole request, so a registry that trickles packets still ends |
| A list request's budget         | 1 hour                                      | Chosen, so the largest list at its 280,393,184-byte ceiling finishes at 0.63 Mbit/s                                            |
| A Windows HTTP stage's patience | 30 seconds, or the request's shorter budget | Microsoft's `WinHttpSetTimeouts` page, whose receive default is 30 seconds, and the request's own budget when shorter          |

## IP types

The mobile rules of [ip-types.md](../concepts/ip-types.md) were checked by hand on a sample of carrier addresses before any capture, and the hosting caps on a sample of known networks.
The sample and the check are not in this repository, so neither check can be re-run.
Both get checked again on real captures.
