# Peer details

## Address

| Detail       | Source                                                                 |
| ------------ | ---------------------------------------------------------------------- |
| Peer address | The IPv4 or IPv6 header, or the Teredo address a Teredo packet carries |

## Location

| Detail          | Source                        |
| --------------- | ----------------------------- |
| Country         | ip-location-db `user-country` |
| Region and city | DB-IP City Lite               |

## Network

| Detail                                 | Source                      |
| -------------------------------------- | --------------------------- |
| ISP and AS number                      | ip-location-db `origin-asn` |
| Organization and address block         | RDAP                        |
| Registered country                     | RDAP                        |
| Abuse contact                          | RDAP                        |
| Hostname, verified when it points back | Reverse DNS                 |

## Traffic

| Detail                                                  | Source                                                                                                                          |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------- |
| Packets per second and bytes per second                 | Each packet's own time and size, for the last whole second that ended                                                           |
| Highest packets per second and highest bytes per second | Each packet's own time and size, for the join's highest whole second, with that second's start, and the earlier second on a tie |
| Time between received packets                           | Each received packet's own time, over the latest 64 gaps in the join                                                            |

## History

| Detail                                                                                           | Source                                                                                                                            |
| ------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------- |
| Sessions in the last 24 hours, the last 7 days, the last 30 days, the last 365 days and all time | Each join's last packet in `History.sqlite`, counted in the period rolled back from the moment of the read, one count per session |

## Packet sizes

| Detail                                         | Source                                                                                                                                                                                           |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Smallest, average and largest packet, each way | The IPv4 header's total length, or an IPv6 packet's payload length plus 40, header included; a fragmented IPv4 datagram counts once at its first fragment's size, as [limits.md](limits.md) says |

The average is the stored byte total divided by the stored packet count, so it never comes from a separate packet size.
A direction with no packet has no size, and a join saved before Sniffer kept sizes has none either, never 0.
