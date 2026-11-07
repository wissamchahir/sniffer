# Architecture

## Stack

| Layer           | Built with                                                           |
| --------------- | -------------------------------------------------------------------- |
| Language        | Rust                                                                 |
| Capture         | Npcap, through the `pcap` crate                                      |
| Packet reading  | `etherparse`                                                         |
| IP lookups      | `maxminddb`                                                          |
| Storage         | SQLite, the copy that comes with Windows, `winsqlite3.dll`           |
| Downloads       | Windows' own HTTP stack, through the `windows` crate                 |
| Console sharing | Windows Mobile Hotspot or Internet Connection Sharing, set up by you |

## Capture

How Sniffer reads the console's traffic and decides who is in your session.
See [capture.md](capture.md).

## Recording

How Sniffer saves a console session to a file to measure it.
See [recording.md](recording.md).

## Peer details

See [peer-details.md](peer-details.md).

## Hiding peers

How you hide noise from the peer list by address, block, network, organization or type.
See [hiding.md](hiding.md).

## IP types

How Sniffer sorts a peer into ISP, Mobile, VPN, Hosting, Satellite, Game server, Local or Unknown.
See [ip-types.md](ip-types.md).

## IP data

Every list and lookup Sniffer reads, who owns it, and how it stays current.
See [ip-data.md](ip-data.md).

## Storage

Where Sniffer keeps labels, lists, notes and history.
See [storage.md](storage.md).

## Requirements

What Sniffer needs to run, Npcap included.
See [requirements.md](requirements.md).

## Console sharing

How a console's traffic passes through the PC so Sniffer can see it.
See [console-sharing.md](console-sharing.md).

## Rules

- Capture only listens, and never sends, spoofs or redirects traffic.
- Sniffer never looks up usernames.
- Labels, lists, notes and history stay on the PC.
- Only RDAP and reverse DNS lookups see a peer's address.
