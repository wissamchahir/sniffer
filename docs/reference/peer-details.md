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
