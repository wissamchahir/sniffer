# Your first session

How to watch your console's game session with `sniffer watch`, and how to read its table.

## Before you start

1. Install Npcap and Sniffer, as [install.md](install.md) says.
2. Share the PC's internet with the console, as [console-sharing.md](console-sharing.md) says.
3. Run `sniffer status`, and check that its Adapter line names `Mobile Hotspot` or `Internet Connection Sharing` after the adapter's name.

`This PC` in that line means Sniffer found no console adapter, and captures the PC's own traffic instead.

## Watch

Run `sniffer watch`, then start the game on the console and join a session.
Sniffer redraws the frame in the console window each time something changes, at most once a second, until you press Ctrl+C, or for N seconds with `--for N`.
When it ends, the last frame stays in the window.

```text
Npcap 1.88, captures as a standard user
Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, This PC, 192.168.1.0/24
No console adapter, so Sniffer captures this PC's own traffic. Turn on Mobile Hotspot or Internet Connection Sharing in Windows for a console.
Capturing, run 1, kernel drops 0
2 peers
Watching A4:FC:77:01:02:03, Sony Interactive Entertainment Inc.
Your line: 14 ms delay, 1.2 ms jitter, 3 of 600 lost, to 1.1.1.1
Device 192.168.1.17, Intel Corporate, from IEEE ieee-oui, 2026-11-09
State  Address         Country  Network           Packets/s      Last packet  Seen before
new    74.125.250.129  US       Google LLC        19 in, 19 out  1 s          Never
       162.159.207.0   US       Cloudflare, Inc.  19 in, 19 out  1 s          4
```

## Read the table

The `Your line` line is about your own internet, not a peer: the last round trip to `1.1.1.1` and the jitter over consecutive answers, then this session's lost echoes out of those sent.
It runs only while Sniffer captures, and before the first answer it says `no answer yet`.

| Column      | Shows                                                                                                |
| ----------- | ---------------------------------------------------------------------------------------------------- |
| State       | `new` for a peer that appeared or joined since the last frame, and `left` for one that left since it |
| Address     | The peer's public IPv4 or IPv6 address                                                               |
| Country     | The peer's country code, from the data built into Sniffer, or `Unknown`                              |
| Network     | The name of the peer's network, or `Unknown`                                                         |
| Packets/s   | The packets from the peer and to it in the last whole second, as `19 in, 18 out`                     |
| Last packet | How long ago the last packet to or from the peer passed, as `3 s` or `2 min`                         |
| Seen before | The earlier sessions in `History.sqlite` it appeared in, `Never` for none, or `Unknown`              |
| Label       | Your label for it, once one peer has a label                                                         |

A `Device` line above the table names each device on the PC's side, with its maker when the IEEE list names one.
Peers stay in the order they first appeared, and a peer that left stays in the table, with its last packet growing older.
Peers a kept hide rule hides stay out of the table, and `sniffer watch` prints how many they are and names each one's rule under it.
`Capturing, run 1, kernel drops 0` means Npcap's own buffer dropped no packet, not that nothing was lost; a run starts again, with the next number, when the adapter comes back after going away.

When the window is too narrow, the table leaves out Label first, then Seen before, Network and Last packet.
`sniffer watch --columns all` shows every column Sniffer holds, such as the city, the IP type and the organization, and `sniffer peer` prints every value for one peer with its source.

## Then

- `sniffer check` says what is wrong with Npcap, the adapters or console sharing, and what to do about it, and `sniffer check --for 30` also captures 30 seconds and says why no players show.
- `sniffer details ADDRESS` prints what RDAP and reverse DNS say about one peer.
- `sniffer ping ADDRESS` sends ICMP echoes to an address and prints each answer, to see whether it answers and how fast, and `sniffer ping --peer ADDRESS` does so for a peer in your history.
- `sniffer traceroute ADDRESS` lists the routers on the way to an address, to see where a connection slows or stops.
- `sniffer type ADDRESS` says whether it's a player's connection, a game server, a VPN or a cloud server, as [ip-types.md](../concepts/ip-types.md) says.
- `sniffer label --peer ADDRESS --text TEXT` gives it a name, once `watch` ends, as [labels-and-lists.md](../guides/labels-and-lists.md) says.
- `sniffer types --for 60 --hide-type hosting` hides the servers, as [hiding-peers.md](../guides/hiding-peers.md) says.
- `sniffer record FILE` saves a session to measure it, as [recording.md](../guides/recording.md) says.
