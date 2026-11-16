# Privacy

What leaves the PC, to whom, and what never does.

## What never leaves the PC

- Your labels, lists, notes, hide rules and history, kept in the files [storage.md](../reference/storage.md) lists.
- What peers send: Sniffer keeps no packet's contents, and a recording holds each packet's time, direction, addresses, ports, size, the sender's hardware address and four fields of its IP header, its hop limit, DSCP, ECN and flags, the time, addresses, ports and hardware address of each TCP SYN a peer sends to your device, the notes you type, each run's number, origin, adapter and network, and Npcap's processed and dropped counts, in the file you name.
- Usernames: Sniffer never looks them up.
- An alert's notification: it carries a peer's address or a list name to Windows' notification centre on this PC, and Sniffer asks Windows not to mirror it to your other devices, as [alerts.md](../guides/alerts.md#windows-notifications) says.

Sniffer sends no HTTP request or DNS query to check the internet connection, since Windows tells it whether the PC is online.
While a capture runs, it sends one ICMP echo a second to your line's target, below, so it can show your own delay, jitter and loss.

## What leaves the PC

| Request        | Goes to                                                            | Carries a peer's address                      | When                                                                                                      |
| -------------- | ------------------------------------------------------------------ | --------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| A list         | Its owner's server, as [ip-data.md](../reference/ip-data.md) lists | No                                            | When most commands start, then hourly while one runs, for each list that is due                           |
| RDAP bootstrap | `data.iana.org`                                                    | No                                            | Once per address family, when the first lookup of that family waits                                       |
| RDAP           | The registry IANA names for the address, such as ARIN's            | Yes, in the address it asks for               | Once per peer, again after a failure, from 1 minute up to 6 hours, then kept 24 hours                     |
| Reverse DNS    | The DNS servers Windows uses                                       | Yes, as its `in-addr.arpa` or `ip6.arpa` name | Once per peer, again after a failure, from 1 minute up to 6 hours, then kept as long as its record allows |
| Its check      | The DNS servers Windows uses                                       | Only as far as the name it got back spells it | After each reverse DNS answer, to check that the name points back                                         |
| Your line      | The target saved in `Sniffer.sqlite`, `1.1.1.1` by default         | No                                            | Once a second while a capture runs, and only then                                                         |
| Your ping      | The address you give `sniffer ping`, or its `--peer`               | Yes, the address you typed or the peer you name | One echo for each of the 4 or the `--count` you ask for, one a second, and only while the command runs |
| Your traceroute | The address you give `sniffer traceroute`, which each router on the way sees | Yes, the address you typed, in every probe | 3 probes for each hop, up to the 30 or the `--hops` you ask for, one after another, and only while the command runs |

Your line's echo is one ICMP echo request with 32 bytes of zeroes, and it carries your PC's public address like any other packet.
Your line never echoes a peer, a player or any address from the peer table: the target is the one address saved in `Sniffer.sqlite`, and only `sniffer set line.target` changes it.
Your ping's echo is the same request, and `sniffer ping` sends it only to the address you give it, a peer's from your history included with `--peer`, and only while the command runs.
The only packets Sniffer sends to a peer's own address are those echoes, and the probes of a `sniffer traceroute` you run toward it.
A traceroute probe is the same echo with a hop limit that rises by one hop, so each router on the way sees the address the probe is going to, as it does for any packet.

Sniffer looks up each public address your console sends to, during `sniffer watch`, `record` and `types`, and the addresses you give `sniffer details`, `sniffer type` and `sniffer peer`.
An address joins the peer list only once your console sends to it, so a stranger's probe never triggers a lookup.
While the PC is offline, Sniffer looks nothing up, and asks again when it is back.
`sniffer set lookups.enabled off` stops every RDAP request, every reverse DNS query and the check of the name that comes back, so no peer's address leaves the PC through a lookup, and `sniffer set lookups.enabled on` turns them back on, as [settings.md](../reference/settings.md) says.
A registry that sends Sniffer on to another registry shows that one the address too.
The DNS servers Windows uses ask the name servers of the address's reverse zone, then of the zone that the returned name sits in, which the peer's network, or the peer, can run.

Every download and RDAP request goes over HTTPS through Windows' own HTTP stack, with the proxy Windows uses, no cookies, no Windows logon, and `Sniffer/` and its version as its user agent.
An RDAP request adds `Accept: application/rdap+json`, and a list request also returns the `ETag` or `Last-Modified` its server sent last time, in `If-None-Match` or `If-Modified-Since`, so those and the user agent are the only headers Sniffer adds, and Windows writes `Host`, `Connection: Keep-Alive` and `Accept-Encoding: gzip, deflate` on every request.
Like any website, each server sees your PC's public address.
`sniffer lists --try LIST --from ADDRESS` fetches the HTTPS address you give it once, and refuses one that holds a public IPv4 or IPv6 address.
It also refuses a percent escape, which could hide an address, except `%20` for a space in the path.

## Sharing your files

A recording and Sniffer's databases hold your peers' public addresses, and a recording also holds your own devices' hardware addresses.
`sniffer analyse FILE --save NEW` leaves out every address, and replaces the recording's name with `the recording` when the name holds an address.
