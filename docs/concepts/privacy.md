# Privacy

What leaves the PC, to whom, and what never does.

## What never leaves the PC

- Your labels, lists, notes, hide rules and history, kept in the files [storage.md](../reference/storage.md) lists.
- What peers send: Sniffer keeps no packet's contents, and a recording holds each packet's time, direction, addresses, ports and size, the notes you type, each run's adapter and network, and Npcap's drop counts, in the file you name.
- Usernames: Sniffer never looks them up.

Sniffer sends nothing to check the internet connection, since Windows tells it whether the PC is online.

## What leaves the PC

| Request        | Goes to                                                            | Carries a peer's address                      | When                                                                                                      |
| -------------- | ------------------------------------------------------------------ | --------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| A list         | Its owner's server, as [ip-data.md](../reference/ip-data.md) lists | No                                            | When most commands start, then hourly while one runs, for each list that is due                           |
| RDAP bootstrap | `data.iana.org`                                                    | No                                            | Once per address family, when the first lookup of that family waits                                       |
| RDAP           | The registry IANA names for the address, such as ARIN's            | Yes, in the address it asks for               | Once per registered range, again after a failure, from 1 minute up to 6 hours, then kept 24 hours         |
| Reverse DNS    | The DNS servers Windows uses                                       | Yes, as its `in-addr.arpa` or `ip6.arpa` name | Once per peer, again after a failure, from 1 minute up to 6 hours, then kept as long as its record allows |
| Its check      | The DNS servers Windows uses                                       | No, only the name it got back                 | After each reverse DNS answer, to check that the name points back                                         |

Sniffer looks up each public IPv4 address your console sends to, during `sniffer watch`, `record` and `types`, and the one address you give `sniffer details`.
An address joins the peer list only once your console sends to it, so a stranger's probe never triggers a lookup.
While the PC is offline, Sniffer looks nothing up, and asks again when it is back.
A registry that sends Sniffer on to another registry shows that one the address too.

Every download and RDAP request goes over HTTPS through Windows' own HTTP stack, with the proxy Windows uses, no cookies, and `Sniffer/` and its version as its user agent.
Like any website, each server sees your PC's public address.
`sniffer lists --try LIST --from ADDRESS` fetches the HTTPS address you give it once, and refuses one that holds a public IPv4 address.

## Sharing your files

A recording, a session numbers file and Sniffer's databases hold your peers' public addresses.
`sniffer analyse FILE --save NEW` leaves out every address, and replaces the recording's name with `the recording` when the name holds an address.
