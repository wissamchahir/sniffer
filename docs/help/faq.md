# Questions

Short answers, each with the doc that has the rest.

## Does Sniffer need administrator rights?

No. It runs as a standard user, and a capture asks for administrator approval only when Npcap is installed to let only administrators capture, as [requirements.md](../reference/requirements.md) says.

## Does it run on Windows 10?

Sniffer supports only Windows 11, x64 or ARM64.

## Does it change my network?

No. Its capture only listens, and never sends, spoofs or redirects a packet; what Sniffer itself sends is in [privacy.md's table](../concepts/privacy.md#what-leaves-the-pc).
It never turns Mobile Hotspot or Internet Connection Sharing on or off, and never changes an adapter, the firewall or a driver.

## Can it block or kick a player?

No. Hiding a peer only changes what Sniffer shows, as [hiding-peers.md](../guides/hiding-peers.md) says.

## Does it show players' names?

No. Sniffer never looks up usernames, and shows each peer's address, country, network, organization and hostname instead.

## Does anything I save leave the PC?

No. Your labels, lists, notes and history stay on the PC.
What leaves it is the list downloads, RDAP and reverse DNS lookups, your line's echo to `1.1.1.1` unless you changed the target, and the echoes of `sniffer ping` and `sniffer traceroute`, as [privacy.md](../concepts/privacy.md) says.

## How does Sniffer know a peer's local time?

From the peer's city, as [ip-data.md](../reference/ip-data.md#time-zone) says: DB-IP City Lite gives the point, GeoNames gives the time zone of the nearest place, and Windows' own time zone rules give the clock, so nothing is looked up online.

## Which consoles does it work with?

Any console that can use the PC's internet, through Mobile Hotspot over Wi-Fi or Internet Connection Sharing over a cable, since Sniffer captures the adapter the console joins, whatever the console.
How to set that up is in [console-sharing.md](../getting-started/console-sharing.md).

## Why does Sniffer show no players?

Run `sniffer check --for 30`: it captures for 30 seconds and names what is wrong, from Npcap and the adapter to console sharing, the console, the packets Sniffer can't read, your hide rules and servers, with what to do about each.
It is in [command-line.md](../reference/command-line.md#sniffer-check).

## Why does every peer say Unmeasured?

A peer's kind and state rest on times and counts that only a recording of a real console session can measure, and none is measured yet, as [limits.md](../reference/limits.md) says.

## Why don't I see IPv6 peers?

Sniffer lists a peer by either an IPv4 or an IPv6 address, and lists an IPv6 peer when one end of the datagram is link-local or unique-local and the other is public.
It counts IPv6 UDP between two addresses that are not link-local or unique-local as packets it can't read yet, in `sniffer watch`.
It reads the IPv4 address and port a Teredo peer carries from the peer's Teredo address, and counts the Teredo packets it can't read in `sniffer watch` when there are any, since the origin indication on a received packet names the relay that sent it, not a peer.
An IPv6 session between two public addresses shows none of its players.

## Why does a phone or a VPN show as ISP or Hosting?

Some carriers' records don't say mobile, and some VPNs have no public server list, as [ip-types.md](../concepts/ip-types.md) says.

## Why does the first run download so much?

On its first run, Sniffer downloads every list in [ip-data.md](../reference/ip-data.md), DB-IP's 60 MB file included, and a list whose size ceiling would pass 5 MB waits until no capture runs.
After that, each list refreshes only when it is due.
