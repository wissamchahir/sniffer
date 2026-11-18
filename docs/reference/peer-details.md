# Peer details

Each value below carries a source: the catalogue entry of the list that gave it, with the date that list was downloaded or built into the .exe, or RDAP or reverse DNS, with the date that answer was kept.
`sniffer peer` prints each value it knows with its source, such as `Country: US, from ip-location-db user-country, 2026-11-09`.
A value no list or lookup matched has no source, and `sniffer peer` prints no line for it.

## Address

| Detail       | Source                                                                 |
| ------------ | ---------------------------------------------------------------------- |
| Peer address | The IPv4 or IPv6 header, or the Teredo address a Teredo packet carries |

## Ports

| Detail                                                                                                | Source                                                                        |
| ----------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| The peer's and the console's first, last and in-between ports, and how often each side's port changed | The UDP header, or the inner IPv6 packet's UDP header a Teredo packet carries |
| The 8 ports a side used in between its first and last, with `and more` when it used more              | The UDP header, bounded at 8 as [measurements.md](measurements.md) says       |
| How many players share the address, shown as `2 players` only when there are two or more              | The UDP source ports of the packets the peer sent, as [peers.md](../concepts/peers.md) says |

## Location

| Detail          | Source                                                                                                                             |
| --------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| Country         | An operator geofeed row, else DB-IP City Lite, else ip-location-db `user-country`, as [ip-data.md](ip-data.md#country) says        |
| Region and city | The geofeed row's city, else DB-IP City Lite                                                                                       |
| Time zone       | The GeoNames place nearest to the point DB-IP City Lite gives, in the country it names, as [ip-data.md](ip-data.md#time-zone) says |
| Local time      | Windows' own time zone rules, which Windows keeps in its ICU, for that zone at the moment of the read                              |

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
| Rate factor                                             | The peer's packets and bytes in the last whole second, both ways, over the mean of the peers that spoke in that second, when a live session gives it                           |
| Hops                                                    | The routers between the peer and you, from the hop limit of the packets it sent against the nearest start value of 64 (IANA), 128 (Microsoft's `DefaultTTL`) or 255, counted live and not saved in history; a change in the limit means the route changed |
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
