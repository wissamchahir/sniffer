# Hiding peers

How you take noise out of the peer list, such as servers, trackers and other addresses that aren't players.

## What hiding does

Hiding only changes what the list shows.
Sniffer still captures and counts a hidden peer.
Sniffer never blocks a peer's traffic, since capture only listens and Sniffer never changes the firewall.

The list says how many peers are hidden, and names the rule that hid each one.

## Hide rules

| Hide by       | Matches                                                                                              | Comes from                             |
| ------------- | ---------------------------------------------------------------------------------------------------- | -------------------------------------- |
| Address       | One IP address, IPv4 or IPv6                                                                         | Captured packets                       |
| Address block | Every address in a block, such as `203.0.113.0/24` or `2001:4860::/32`                               | You                                    |
| Network       | Every address announced by one AS number                                                             | ip-location-db `origin-asn`            |
| Organization  | Every address whose RDAP answer names that organization, or that block when it lists no organization | RDAP                                   |
| Type          | Every peer of one type, such as Hosting                                                              | [ip-types.md](../concepts/ip-types.md) |
| Country       | Every peer in one country, by its two-letter code such as `FI`, the country the list shows for it    | The country list the table shows       |
| Port          | Every peer that used one port, such as `3074`, or `3074/udp` to name the protocol too               | Captured packets                       |

A country rule matches the country the table shows for that peer, so a peer with no country is never hidden by one.
A port rule matches any of the ports Sniffer kept for the peer, the first, the last and up to eight between, so a peer that changed ports is still hidden by an earlier one it used.
Sniffer captures only UDP, so `/udp` adds nothing to a port rule and `/tcp` hides no one.
Neither rule warns, since neither can name a game company's network.

When more than one rule matches a peer, the first rule added is the one named.
An organization rule matches once that peer's RDAP answer arrives, whatever the organization's capitalization, and a type rule once its type is known.
When RDAP lists no organization, the block's name counts as the organization, so the column, the Lookups block and the rule name the same organization.

## Game company networks

Sniffer warns before any rule over a Game server network, whether by an address inside one, a block inside one, a network in the Game server list from [ip-types.md](../concepts/ip-types.md), an organization that is a game company, or the Game server type.
An organization rule warns when its name holds a game company's name, such as `Sony Interactive Entertainment LLC`, so it can't warn for a game network registered under another name, such as a reseller's `Private Customer`.
Game relays live in those networks, and players behind a relay show only as that relay.
The rule is added only once you confirm it.

## On the command line

`sniffer types --for N` takes `--hide-address`, `--hide-block`, `--hide-network`, `--hide-organization`, `--hide-type`, `--hide-country` and `--hide-port`, each once.
A type is one of `local`, `game-server`, `relay`, `vpn`, `satellite`, `hosting`, `mobile`, `education`, `isp` or `unknown`, and Sniffer reads the name it shows, such as `Hosting`, too.
Rules are numbered in the order you give them, and a rule keeps its number for life, so removing one leaves the others' numbers as they are.
Sniffer keeps them, so `sniffer watch` and `sniffer types` leave hidden peers out of their lists and say how many they hide and by which rule, until `sniffer unhide KIND RULE` removes it.
`sniffer rules` lists the kept rules with their numbers, and marks one that is off.
A rule also keeps whether it is on, and `sniffer types` with the same rule turns it back on.
A command that can't save every rule it was given saves none of them.
A rule that warns runs only with `--confirm`, such as `--confirm network:AS46555`, with several rules separated by commas.
