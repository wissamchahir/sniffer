# Interface

What the Sniffer window shows.

## Before the dashboard

When Npcap is missing, too old or broken, Sniffer opens one screen that says which, with a Download Npcap button and a Check again button, as [requirements.md](requirements.md) says.

## Dashboard

| Part    | Shows                                                                                 |
| ------- | ------------------------------------------------------------------------------------- |
| Sidebar | The Session page, the capture adapter with its network, and the Npcap version         |
| Top bar | The capture state, kernel drops while capturing, and Start or Stop                    |
| Notices | Why Sniffer captures this PC, why no adapter was found, and Npcap's admin-only prompt |
| Table   | Every peer, with its country, network, traffic each way and last packet               |
| Details | The peer you click, beside the table, as [peer-details.md](peer-details.md) says      |

## Capture states

| State     | Means                                                                 |
| --------- | --------------------------------------------------------------------- |
| Stopped   | No capture runs, and the last list stays on screen                    |
| Capturing | Packets are counted, and kernel drops show next to the state          |
| Paused    | The adapter went away, and Sniffer starts again when it comes back    |

Start begins a new list.

## Peer table

| Column      | Shows                                                      |
| ----------- | ---------------------------------------------------------- |
| Country     | The country code from the built-in ip-location-db data     |
| Address     | The peer's public IPv4 address                             |
| Network     | The network's name and AS number, from the same data       |
| Sent        | Data and packets from the console to the peer              |
| Received    | Data and packets from the peer to the console              |
| Last packet | How long ago the last packet arrived, updated every second |

Peers stay in the order they first appeared.
A country or network with no match says Unknown.
Sizes count 1,000 bytes to a kilobyte.
Each peer shows its last packet time, not a state, until real captures measure the times behind peer states.
