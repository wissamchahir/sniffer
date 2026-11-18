# Your first session

How to watch your console's game session with `sniffer watch`, and how to read its table.

## Before you start

1. Install Npcap and Sniffer, as [install.md](install.md) says.
2. Share the PC's internet with the console, as [console-sharing.md](console-sharing.md) says.
3. Run `sniffer status`, and check that its Adapter line names `Mobile Hotspot` or `Internet Connection Sharing` after the adapter's name.

`This PC` in that line means Sniffer found no console adapter, and captures the PC's own traffic instead.

## Watch

Run `sniffer watch`, then start the game on the console and join a session.
Sniffer prints a new frame each time something changes, at most once a second, until you press Ctrl+C, or for N seconds with `--for N`.

```text
Npcap 1.88, captures as a standard user
Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, This PC, 192.168.1.0/24
No console adapter, so Sniffer captures this PC's own traffic. Turn on Mobile Hotspot or Internet Connection Sharing in Windows for a console.
Capturing, run 1, kernel drops 0
2 peers
Watching A4:FC:77:01:02:03, Sony Interactive Entertainment Inc.
Your line: 14 ms delay, 1.2 ms jitter, 3 of 600 lost, to 1.1.1.1
Device 192.168.1.17, Intel Corporate, from IEEE ieee-oui, 2026-11-09
Country  City                       Address         Network                     Sent               Sent rate              Received            Received rate           Rate factor               Last packet   Hops  Type                     Owner     Organization      Label  Seen before  Note  Session     Stayed
US       Mountain View, California  74.125.250.129  Google LLC (AS15169)        912 B, 19 packets  19 packets/s, 912 B/s  1.1 kB, 19 packets  19 packets/s, 1.1 kB/s  1.0x packets, 1.0x bytes  1 second ago  14    Hosting, Google AS15169  Unlisted  Google LLC               Never              Unmeasured  Unknown
US       Toronto, Ontario           162.159.207.0   Cloudflare, Inc. (AS13335)  912 B, 19 packets  19 packets/s, 912 B/s  1.1 kB, 19 packets  19 packets/s, 1.1 kB/s  1.0x packets, 1.0x bytes  1 second ago  9     Hosting, Cloudflare      Unlisted  Cloudflare, Inc.         Never              Unmeasured  Unknown
```

## Read the table

The `Your line` line is about your own internet, not a peer: the last round trip to `1.1.1.1` and the jitter over consecutive answers, then this session's lost echoes out of those sent.
It runs only while Sniffer captures, and before the first answer it says `no answer yet`.

| Column        | Shows                                                                                           |
| ------------- | ----------------------------------------------------------------------------------------------- |
| Country       | The peer's country code, from the data built into Sniffer, or `Unknown`                         |
| City          | The peer's city and region from DB-IP City Lite, or `Unknown` until it is downloaded            |
| Address       | The peer's public IPv4 or IPv6 address                                                          |
| Network       | The network's name and AS number, or `Unknown`                                                  |
| Sent          | Data and packets from your console to the peer                                                  |
| Sent rate     | The data and packets from your console to the peer, in the last whole second                    |
| Received      | Data and packets from the peer to your console                                                  |
| Received rate | The data and packets from the peer to your console, in the last whole second                    |
| Rate factor   | Its packets and bytes in the last whole second, over the mean of the peers that spoke in it     |
| Last packet   | How long ago the last packet to or from the peer passed                                         |
| Hops          | How many routers its packets crossed to reach you, from the hop limit they arrive with          |
| Type          | Its IP type, and whose list matched, as [ip-types.md](../concepts/ip-types.md) says             |
| Owner         | `Unlisted`, `Company` or `PartyHost`, as [peers.md](../concepts/peers.md) says                  |
| Organization  | The organization RDAP names for the address, or its block's name, or `Unknown` until it answers |
| Label         | Your label for it, if you gave one                                                              |
| Seen before   | The earlier sessions in `History.sqlite` it appeared in, `Never` for none, or `Unknown` when history can't be read |
| Note          | Your note for it, from `sniffer note --peer`, or an empty cell without one                      |
| Session       | `Unmeasured`, until a report from a console recording measures sessions                         |
| Stayed        | How long the peer stayed this session, summed over its stays, or `Unknown` without `--numbers`  |

A `Device` line above the table names each device on the PC's side, with its maker when the IEEE list names one.
Peers stay in the order they first appeared, and a peer that left stays in the table, with its last packet growing older.
Peers a kept hide rule hides stay out of the table, and `sniffer watch` prints how many they are and names each one's rule under it.
Sizes count 1,000 bytes to a kilobyte.
`Capturing, run 1, kernel drops 0` means Npcap's own buffer dropped no packet, not that nothing was lost; a run starts again, with the next number, when the adapter comes back after going away.

Under the table, `sniffer watch` names each peer's organization and hostname once RDAP and reverse DNS answer.

## Then

- `sniffer check` says what is wrong with Npcap, the adapters or console sharing, and what to do about it, and `sniffer check --for 30` also captures 30 seconds and says why no players show.
- `sniffer details ADDRESS` prints what RDAP and reverse DNS say about one peer.
- `sniffer ping ADDRESS` sends ICMP echoes to an address and prints each answer, to see whether it answers and how fast, and `sniffer ping --peer ADDRESS` does so for a peer in your history.
- `sniffer traceroute ADDRESS` lists the routers on the way to an address, to see where a connection slows or stops.
- `sniffer type ADDRESS` says whether it's a player's connection, a game server, a VPN or a cloud server, as [ip-types.md](../concepts/ip-types.md) says.
- `sniffer label --peer ADDRESS --text TEXT` gives it a name, once `watch` ends, as [labels-and-lists.md](../guides/labels-and-lists.md) says.
- `sniffer types --for 60 --hide-type hosting` hides the servers, as [hiding-peers.md](../guides/hiding-peers.md) says.
- `sniffer record FILE` saves a session to measure it, as [recording.md](../guides/recording.md) says.
