# Limits

What the beta can't do, and how far its capture was measured.
Where each number comes from is in [measurements.md](measurements.md).

## What Sniffer sees

| Limit                            | Because                                                                        |
| -------------------------------- | ------------------------------------------------------------------------------ |
| IPv4 only                        | The capture filter takes IPv4, and Sniffer reads only adapters' IPv4 addresses |
| UDP only                         | TCP carries the store, logins and updates, not the game's peers                |
| No ports 53 and 123              | They carry DNS and NTP                                                         |
| A datagram's first fragment only | It carries the ports, so a fragmented datagram counts once                     |
| No VLAN-tagged frames            | The reader refuses them                                                        |
| One adapter at a time            | A capture runs on one adapter                                                  |
| Ethernet and raw IP links only   | Any other link type, like Npcap's loopback adapter, stops the capture          |
| No packet contents               | Sniffer reads each packet's addresses, ports, size and time, and nothing else  |

## Peers

A capture keeps at most 20,000 peers, and counts the packets to new addresses it leaves out after that.
An address joins only once your console sends to it, so strangers' packets never fill the table, and Sniffer counts them instead.
At 20,000 peers the table held 1,998,864 bytes, measured on the PC.

## Throughput and kernel drops

Measured on the PC, with Windows 11, 8 logical cores and Npcap 1.88, with three threads sending 64-byte UDP packets through Npcap's loopback adapter for 10 seconds each.

| Traffic                                   | Packets each second | Kernel drops |
| ----------------------------------------- | ------------------- | ------------ |
| Strangers your console never answered     | 150,473             | 0            |
| A new peer in every packet, up to 20,000  | 174,591             | 0            |
| Peers already in the table                | 208,899             | 0            |

Those are the senders' rates, so Sniffer kept up with them, and its own ceiling is higher.
On a real adapter, and at a console under a real game, the ceiling and the kernel drops are unmeasured.
Sniffer hands each packet to the engine through a queue with no bound, so an overload would show as memory growing, not as kernel drops.
These runs were measured on the hardening branch before the merge into `main`, and not run again since.

## Sessions

The beta can't name a peer's kind or state yet, since only a console recording can measure the numbers behind them.
The one report from a real recording, of this PC's own traffic, measured only Packets to show, so `sniffer watch --numbers` refuses it.
While capturing live, Sniffer counts every address as outside the company lists, so even with a report it would name no peer a relay or a service.

## IP types

A peer's type stays provisional until its RDAP and reverse DNS answers arrive.
Which peers show as the wrong type, and why, is in [ip-types.md](../concepts/ip-types.md).

## Storage

- Only one Sniffer at a time can use your storage, so while `watch` or `record` runs, `label`, `note`, `list`, `peer` and `history` refuse to run.
- History keeps one entry per join, so a peer that leaves and comes back in one capture has two entries, and without a report the session model counts no rejoin.
- Hide rules come only from `sniffer types`, and only `sniffer unhide KIND RULE` removes one.
- Labels show in `watch` and `record`, and not in `types`.
- The beta has no retention, size cap, backup, export or import.

## Everything else

- The beta is a command-line program, with no window.
- Ctrl+C stops a command at once, so a recording loses up to its last second, and has no end line.
- A hardware address never crosses a router, so Sniffer names the maker only of devices on the PC's side, never a peer's.
- The City column says `Unknown` until DB-IP City Lite is downloaded, and a device shows no maker until the IEEE OUI list is downloaded.
- From 19 January 2038, Npcap's 32-bit packet times turn negative, and Sniffer will drop every packet without a word.
