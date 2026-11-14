# Measurements

Every number Sniffer uses, and where it comes from.
A number comes from a real capture, a measurement or a published source, and the few that come from none are marked as chosen, so a capture can replace them.

## Capture

| Number                                                    | Value                                                    | From                                                                                                                                                                                                  |
| --------------------------------------------------------- | -------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The oldest Npcap Sniffer runs on                          | 1.86                                                     | Npcap's changelog, since 1.84 and 1.85 can freeze in admin-only mode, which 1.86 fixed                                                                                                                |
| Peers a capture keeps                                     | 20,000                                                   | Chosen, from Session-Sniffer's limit of 20,000 disconnected players in its wiki                                                                                                                       |
| Gaps a peer keeps                                         | 64                                                       | Chosen, so 20,000 peers stay within a few megabytes                                                                                                                                                   |
| Memory of 20,000 peers                                    | 20,709,904 bytes, and 41,202,752 bytes with one snapshot | Measured on the PC on 2026-11-11 with `cargo test --workspace --locked --release -- --ignored --nocapture measures_the_memory_each_peer_holds`, whose counting allocator fails above 21,745,399 bytes |
| Ports left out                                            | 53 and 123                                               | DNS and NTP                                                                                                                                                                                           |
| A first fragment                                          | Fragment offset 0                                        | RFC 791                                                                                                                                                                                               |
| How often `watch` and the statistics refresh              | 1 second                                                 | Chosen                                                                                                                                                                                                |
| A rate's whole second                                     | 1 second                                                 | Chosen: a rate is the count inside one whole second of the packets' own time, so no shorter window, average or smoothing is guessed                                                                   |
| How long a command waits for the capture service to start | 30 seconds                                               | Chosen, so a blocked Npcap call fails with a message instead of hanging                                                                                                                               |
| How long a test waits for one step                        | 5 seconds, five statistics intervals                     | Chosen, so a slow machine still sees five ticks before a test gives up                                                                                                                                |
| How long the flood test drains                            | 10 seconds after the blast                               | Chosen, so the backlog measured at the end has time to clear                                                                                                                                          |
| The flood test's ceiling deadline                         | 60 seconds                                               | Chosen, above the 10-second blast and the measured handling rate                                                                                                                                      |

How fast the capture was measured to run is in [limits.md](limits.md).

## Ports

| Number                                     | Value | From                                                                                        |
| ------------------------------------------ | ----- | ------------------------------------------------------------------------------------------- |
| Ports kept between a side's first and last | 8     | Chosen, since a stranger can send from 65,536 ports; a real PS5 recording replaces it later |

## Services

| Number                                           | Value          | From                                                                                                                                                                                                  |
| ------------------------------------------------ | -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A service's queue ceiling                        | 32,768 letters | Chosen: the next power of two above the largest backlog measured to drain, 13,662 packets at `b881449` in [limits.md](limits.md), and above the 20,000-peer limit, so one packet from every peer fits |
| Memory one queued letter takes                   | 48 bytes       | Measured in the hardening flood at `8dd76e7`, the growth per datagram a service falls behind                                                                                                          |
| How long a stop waits for one service            | 30 seconds     | Chosen, the same patience as a capture start, so a handler that never returns fails with a message instead of hanging                                                                                 |
| How long a failed command waits for its services | 1 second       | Chosen, one statistics tick, so the failure prints promptly while each service still releases its files                                                                                               |

## Your line

| Number                                 | Value           | From                                                                                                  |
| -------------------------------------- | --------------- | ----------------------------------------------------------------------------------------------------- |
| The target of your line's echoes       | 1.1.1.1         | Chosen, Cloudflare's public resolver, so the address is public and answers ICMP without a name lookup |
| How often `watch` and the line refresh | 1 second        | Chosen, the interval `watch` already refreshes at                                                     |
| How long one echo waits for its answer | 1 second        | Chosen, the refresh interval, so echoes never overlap                                                 |
| Results the line keeps                 | 3,600, one hour | Chosen, one result for each second of an hour                                                         |

## Session numbers

Every time and count behind a peer's kind and state comes from an analyser's report of a real recording, never from the code, as [recording.md](../guides/recording.md) says.

| Number          | Measured so far                                                              |
| --------------- | ---------------------------------------------------------------------------- |
| Packets to show | 26 packets, from one recording of this PC's own traffic                      |
| Party hosts     | AS8075, Microsoft's network                                                  |
| Every other one | Not yet, since it needs a console recording of a real game session           |

Microsoft's party host network is AS8075, which Microsoft's peering page names as its global network for Microsoft online services and Azure, checked on 2026-11-08.
PlayFab Party, the GDK's voice and networking service, hosts its relays on Azure, so the analyser counts AS8075 as a party host.

## Lists

| Number                                 | Value                                     | From                                                                            |
| -------------------------------------- | ----------------------------------------- | ------------------------------------------------------------------------------- |
| How often each list refreshes          | Daily, every 7 or 30 days, or each month  | Each list's own updates, as [ip-data.md](ip-data.md) says                       |
| A list's size ceiling                  | 4 times its size                          | Sizes measured on 2026-11-09 and 2026-11-13, and the factor chosen              |
| How often Sniffer checks for due lists | Every hour                                | Chosen                                                                          |
| The largest download during a capture  | 5 MB                                      | Chosen, and a list whose size ceiling would pass it waits until no capture runs |
| A list refused for shrinking           | Under half the records of the copy in use | Chosen                                                                          |
| The widest block a list may hold       | /8 for IPv4 and /12 for IPv6              | IANA's widest allocation to one registry, in its IPv4 address space and IPv6 unicast address assignments registries |
| Retries after a failed download        | 1 minute, doubling up to 6 hours          | Chosen, and the server's `Retry-After` on a refusal, from RFC 9110              |
| A list counts as stale                 | After 3 missed refreshes                  | Chosen                                                                          |
| Hosting networks' share of a country   | Under 1%, or up to 3% on brianhama's list | APNIC's counts, checked on 17 known networks                                    |
| IEEE names that are not makers         | IEEE Registration Authority and Private   | The IEEE OUI registry uses them for assignments, not device makers              |

### Each list's measured size

Each size was measured from the address in `crates/engine/src/lists/catalogue.rs`, and the 4 times ceiling above uses it.
All were measured on 2026-11-09 except Starlink's and Google's VPN, measured again on 2026-11-13.
A page entry has a size for its page and a size for the file behind it.

| List                 | Measured bytes |
| -------------------- | -------------- |
| iana                 | 2,445          |
| steam                | 28,807         |
| nordvpn              | 326,310        |
| mullvad              | 294,007        |
| pia                  | 183,075        |
| ivpn                 | 73,754         |
| windscribe           | 233,861        |
| google-vpn           | 1,078,375      |
| aws                  | 2,753,473      |
| google-cloud         | 117,975        |
| azure page           | 128,294        |
| azure file           | 4,570,790      |
| oracle               | 236,787        |
| digitalocean         | 53,286         |
| linode               | 192,744        |
| vultr                | 21,039         |
| cloudflare           | 230            |
| cloudflare-v6        | 104            |
| fastly               | 451            |
| starlink             | 521,300        |
| ipverse              | 70,098,296     |
| brianhama            | 24,159         |
| apnic                | 3,884,963      |
| user-country page    | 7,844,864      |
| user-country file    | 84             |
| origin-asn page      | 10,604,740     |
| origin-asn file      | 82             |
| dbip-city-lite       | 60,125,343     |
| ieee-oui             | 3,870,579      |

## Lookups

| Number                                                           | Value                                                                            | From                                                                                                                                   |
| ---------------------------------------------------------------- | -------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| The RDAP bootstrap file's ceiling                                | 22,516 bytes                                                                     | 4 times IANA's file, measured at 5,629 bytes                                                                                           |
| The RDAP IPv6 bootstrap file's ceiling                           | 5,904 bytes                                                                      | 4 times IANA's IPv6 file, measured at 1,476 bytes                                                                                      |
| An RDAP answer's ceiling                                         | 73,904 bytes                                                                     | 4 times the largest answer measured, 18,476 bytes from RIPE                                                                            |
| Time between two LACNIC requests                                 | 6 seconds                                                                        | LACNIC's limit of 10 a minute, from its 2016 slides, which no current page confirms                                                    |
| RIPE's pause after it answers 429                                | Until midnight UTC                                                               | RIPE's docs, since RIPE sends no `Retry-After`                                                                                         |
| How long an RDAP answer is kept                                  | 24 hours                                                                         | Chosen: five registries sent no `Cache-Control`, checked on 2026-11-08                                                                 |
| How long a hostname is kept                                      | Its DNS record's lifetime, at most 24 hours                                      | RFC 2181 for the record's lifetime, and 24 hours chosen, the same as an RDAP answer                                                    |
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
| An RDAP request's budget               | 30 seconds                                                                                                       | Microsoft's `WinHttpSetTimeouts` receive default, applied to the whole request, so a registry that trickles packets still ends |
| An HTTP date's year window             | 1900 to 9999, and a two-digit year more than 50 years ahead reads as the most recent past year                   | RFC 9110 section 5.6.7 for the two-digit rule, and the year window chosen                                                      |
| A list request's budget                | 1 hour                                                                                                           | Chosen, so the largest list at its 280,393,184-byte ceiling finishes at 0.63 Mbit/s                                            |
| A Windows HTTP stage's patience        | 30 seconds, or the request's shorter budget                                                                      | Microsoft's `WinHttpSetTimeouts` page, whose receive default is 30 seconds, and the request's own budget when shorter          |
| The wait for a whole response head     | 30 seconds, or the request's shorter budget                                                                      | The same patience as a Windows HTTP stage, applied to the head in place of Microsoft's 90-second receive-response default     |
| Redirects one request follows          | 1                                                                                                                | Measured on 2026-11-14: the longest chain among the list addresses is one, on the ip-location-db GitHub release files          |
| The periods a peer's seen counts cover | The last 24 hours, the last 7 days, the last 30 days, the last 365 days, and all time, rolled back from the read | Chosen by the maintainer on 2026-11-11, since a calendar week or month starts on a different day in each country               |
| A notebook label's length              | 256 bytes                                                                                                        | Chosen, so a label fits one table column while a hostile import stays small                                                    |
| A notebook list name's length          | 256 bytes                                                                                                        | Chosen, so a list name fits one peer's line while a hostile import stays small                                                 |
| A notebook note's length               | 16,384 bytes                                                                                                     | The recording's longest line, which already holds a note cut at 16,351 bytes                                                   |
| A notebook export or import file       | 67,108,864 bytes                                                                                                 | Chosen: 4,096 notes at the longest note, so a real notebook fits while a hostile file stays bounded                            |
| A parsed notebook's values             | 2,097,152 values                                                                                                 | The notebook file limit of 67,108,864 bytes divided by the 32 bytes one `Json` value takes, so an import's tree takes no more memory than its file |
| A plain text address list              | 20,000 addresses                                                                                                 | The peer limit a capture keeps                                                                                                 |

## IP types

The mobile rules of [ip-types.md](../concepts/ip-types.md) were checked by hand on a sample of carrier addresses before any capture, and the hosting caps on a sample of known networks.
The sample and the check are not in this repository, so neither check can be re-run.
Both get checked again on real captures.
