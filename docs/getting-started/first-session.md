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
Country  Address         Network                     Sent              Received          Last packet  Type                      Organization      Label            Hidden                           Session
US       74.125.250.129  Google LLC (AS15169)        288 B, 6 packets  360 B, 6 packets  11 s ago     Hosting, ipverse AS15169  Google LLC                         Rule 1, organization Google LLC  Unmeasured
US       162.159.207.0   Cloudflare, Inc. (AS13335)  288 B, 6 packets  360 B, 6 packets  11 s ago     Hosting, Cloudflare       Cloudflare, Inc.  Cloudflare STUN  No                               Unmeasured
```

## Read the table

| Column       | Shows                                                                               |
| ------------ | ----------------------------------------------------------------------------------- |
| Country      | The peer's country code, from the data built into Sniffer, or `Unknown`             |
| Address      | The peer's public IPv4 address                                                      |
| Network      | The network's name and AS number, or `Unknown`                                      |
| Sent         | Data and packets from your console to the peer                                      |
| Received     | Data and packets from the peer to your console                                      |
| Last packet  | How long ago the last packet to or from the peer passed                             |
| Type         | Its IP type, and whose list matched, as [ip-types.md](../concepts/ip-types.md) says |
| Organization | Who RDAP registers the address to, or `Unknown` until it answers                    |
| Label        | Your label for it, if you gave one                                                  |
| Hidden       | `No`, or the kept rule that hides it                                                |
| Session      | `Unmeasured`, until a report from a console recording measures sessions             |

Peers stay in the order they first appeared, and a peer that left stays in the table, with its last packet growing older.
Sizes count 1,000 bytes to a kilobyte.
`Capturing, run 1, kernel drops 0` means Npcap lost no packet; a run starts again, with the next number, when the adapter comes back after going away.

Under the table, `sniffer watch` names each peer's organization and hostname once RDAP and reverse DNS answer, and each peer you labelled.

## Then

- `sniffer details ADDRESS` prints what RDAP and reverse DNS say about one peer.
- `sniffer type ADDRESS` says whether it's a player's connection, a game server, a VPN or a cloud server, as [ip-types.md](../concepts/ip-types.md) says.
- `sniffer label --peer ADDRESS --text TEXT` gives it a name, once `watch` ends, as [labels-and-lists.md](../guides/labels-and-lists.md) says.
- `sniffer types --for 60 --hide-type hosting` hides the servers, as [hiding-peers.md](../guides/hiding-peers.md) says.
- `sniffer record FILE` saves a session to measure it, as [recording.md](../guides/recording.md) says.
