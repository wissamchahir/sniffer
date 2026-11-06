# Architecture

## Stack

| Layer           | Built with                                                           |
| --------------- | -------------------------------------------------------------------- |
| Language        | Rust                                                                 |
| Capture         | Npcap, through the `pcap` crate                                      |
| Packet reading  | `etherparse`                                                         |
| IP lookups      | `maxminddb`                                                          |
| Interface       | `iced`                                                               |
| Console sharing | Windows Mobile Hotspot or Internet Connection Sharing, set up by you |

## Capture

How Sniffer reads the console's traffic and decides who is in your session.
See [capture.md](capture.md).

## Interface

What the Sniffer window shows.
See [interface.md](interface.md).

## Peer details

What Sniffer shows when you click a peer.
See [peer-details.md](peer-details.md).

## Requirements

What Sniffer needs to run, Npcap included.
See [requirements.md](requirements.md).

## Console sharing

How a console's traffic passes through the PC so Sniffer can see it.
See [console-sharing.md](console-sharing.md).

## Rules

- Capture only listens, and never sends, spoofs or redirects traffic.
- Sniffer never looks up usernames.
