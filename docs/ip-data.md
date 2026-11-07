# IP data

Every list and lookup Sniffer reads, grouped by what it gives.

## For IP types

### Mobile

| Owner                        | Source                                       | Refreshed     |
| ---------------------------- | -------------------------------------------- | ------------- |
| Regional internet registries | [RDAP](https://data.iana.org/rdap/ipv4.json) | Once per peer |
| Each network                 | Reverse DNS                                  | Once per peer |

## For peer details

### Organization, address block and abuse contact

| Owner                        | Source                                       | Refreshed     |
| ---------------------------- | -------------------------------------------- | ------------- |
| Regional internet registries | [RDAP](https://data.iana.org/rdap/ipv4.json) | Once per peer |

### Hostname

| Owner        | Source      | Refreshed     |
| ------------ | ----------- | ------------- |
| Each network | Reverse DNS | Once per peer |

## Updates

### When a list fails

- RDAP and reverse DNS for a peer show "Not looked up, offline" and run when the network returns.
