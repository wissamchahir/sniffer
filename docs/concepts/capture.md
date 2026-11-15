# Capture

How Sniffer reads the console's traffic.
Who counts as a peer, and the states a peer goes through, are in [peers.md](peers.md).

## What Sniffer captures

Sniffer captures on the adapter the console joins, as set up in [console-sharing.md](../getting-started/console-sharing.md).
With no console adapter, it captures this PC's own traffic instead.
The capture only listens, and never sends, spoofs or redirects traffic; what Sniffer itself sends is in [privacy.md's table](privacy.md#what-leaves-the-pc).
Sniffer opens that adapter with promiscuous mode off, so it sees only frames addressed to or sent by the PC's adapter, and a console on the same Wi-Fi that does not share through the PC shows nothing.
`sniffer choose --mirror on` opens it in promiscuous mode instead, for a console whose traffic a managed switch copies to the PC, as [console-sharing.md](../getting-started/console-sharing.md#switch-port-mirroring) says.

| Kept                                                   | Dropped                                              |
| ------------------------------------------------------ | ---------------------------------------------------- |
| IPv4 and IPv6 UDP between the console and the internet | TCP, which carries store, login and updates, apart from a peer's SYN |
| Every UDP port                                         | DNS on port 53 and NTP on port 123                   |
| Rockstar, Sony and Microsoft networks                  | Private, reserved, multicast and broadcast addresses |

Sniffer keeps one kind of TCP packet: a SYN with no ACK, which an address sends to the console after a device on that adapter has sent that address a UDP packet.
It reaches a recording as a `syn` line, never the peer table, the feed or history, so it adds to no count of packets.
A SYN from any other address, or from a device you chose not to count, is dropped like the rest of TCP.
An IPv4 fragmented datagram counts once, from its first fragment, which carries its ports, and its byte count is that fragment's IPv4 length.
The reader refuses an IPv6 fragment, so Sniffer counts it as neither a peer nor a packet Sniffer can't read.
An IPv6 UDP peer joins the list when one end is link-local or unique-local and the other is public, and IPv6 UDP between two addresses that are not link-local or unique-local is counted as a packet Sniffer can't read.
A datagram on UDP port 3544 is read by its payload: when its payload, after the authentication and origin headers, is no IPv6 packet, Sniffer reads it by its IPv4 header like any other datagram.
An inner packet with no Teredo address on the console's side, or whose remote is link-local or multicast, names no peer and is not counted.
A Teredo packet shows the peer it carries when its inner IPv6 packet names a Teredo address that encodes a public IPv4 address: Sniffer reads the peer's IPv4 address and port from that address.
A received packet's origin indication names the relay that sent it to the server, so an inner packet between the console's Teredo address and a native global address is counted as a Teredo packet Sniffer can't read.
An inner Teredo address that encodes a private IPv4 address is dropped without a count.
A received Teredo packet keeps the peer its inner source names only when its outer IPv4 sender is the peer's mapped address, and Sniffer counts any other sender's packet, the server included, as a Teredo packet it can't read.

Sniffer never drops a company's network in the capture filter.
Game relays live in those networks, and dropping them hides the players behind them.

An address joins the peer list only once a device on that adapter sends to it, so a flood of made-up addresses never fills the list.
Sniffer counts the packets that arrive from an address before a device on that adapter sends to it, with the distinct addresses they came from, up to 20,000 addresses.
Past 20,000 peers, a left-out address's replies are counted with the packets from before your console sent.
By default any device on the adapter counts as the console, so a phone or second PC that shares the hotspot adds its own peers to the table.
`sniffer devices` names those devices from Windows' neighbour table, the hotspot's client list and the packets a capture saw, without sending anything.
Sniffer keeps at most 20,000 peers in a capture, and counts the packets it leaves out.

## The ARP spoofing warning

Besides UDP, the capture reads every ARP frame the adapter sees, and each datagram the console sends, as a claim: an IPv4 address at a hardware address.
Sniffer remembers the hardware address each IPv4 address last claimed and the address each hardware address last claimed, and warns in `sniffer watch` the first time one of two things happens, which an ARP spoofer does:

- One IPv4 address claims a different hardware address than it did.
- One hardware address claims a different IPv4 address than it did.

The warning names both hardware addresses, or both IPv4 addresses, and prints once for each pair in a capture run, however often the claim repeats.
A claim from an address of 0.0.0.0, a hardware address of zeros and a multicast hardware address is ignored.
Sniffer only listens: it never answers, blocks or repairs anything.
With promiscuous mode off, which is the default, the adapter sees broadcast ARP and the frames addressed to the PC, so a spoofer's reply to another device may go unseen.
A new address from DHCP, or a device that swaps its network card, makes the same claims a spoofer does, and Sniffer can't tell them apart without a time limit no source gives.
Sniffer keeps at most 20,000 addresses and 20,000 warnings in a run, as it does peers.

## Finding the adapter

| Way                         | Sniffer finds it by                        |
| --------------------------- | ------------------------------------------ |
| Internet Connection Sharing | Its address, 192.168.137.1                 |
| Mobile Hotspot              | The Microsoft Wi-Fi Direct Virtual Adapter |
| This PC, with no console    | The adapter Windows uses for the internet  |

Windows keeps idle Wi-Fi Direct adapters with link-local 169.254.x.x addresses, and Sniffer skips those.
If Windows reports no netmask for the adapter that shares the connection, or one Sniffer can't read, Sniffer refuses to start and names the address.
It does that rather than guess a network that would hide the console's traffic.
On any other adapter, an address whose netmask Sniffer can't read is left out of the listing, so no guessed network reaches the filter.

The hotspot adapter loses its address, or disappears, when the hotspot stops.
Sniffer then pauses every timer, and a peer that already left stays left while the others show paused.
It reopens the adapter when it comes back.
On resume, the timers carry on from the silence each peer already showed, so a peer that hears nothing still goes quiet and then left.

Typing `pause` in `sniffer watch` or `sniffer record` closes the capture run the same way, and only typing `resume` opens it again.
An adapter that comes back while you paused never resumes the capture.
Packets that cross the adapter during your pause are not read or counted, so they never reach the table, the session or the recording.
On your resume, the timers carry on from the silence each peer already showed, and the same peers, counts and history carry on.

## A PC game by its process

On this PC's own traffic, each peer shows the program that owns the UDP port its latest packet used, read from Windows' table of UDP ports and their owning processes.
`--process NAME` on `watch` or `record` keeps only that program's packets, and pauses the capture the same way while no process of that name runs, then resumes it within a second of the program starting.
A pause you typed wins over it, as it does over the adapter.
A console's packets come from the console, not from a PC process, so on a console adapter no peer has a process and `--process` keeps every packet.
How it reads the tables, and what the frame says, is in [command-line.md](../reference/command-line.md#watching-one-process).
A reopen that Npcap refuses ends `sniffer watch` and `sniffer record` with the reason in the last frame's `Stopped, run N:` line, and the peers stay in history.

## Choosing the adapter yourself

You can pick the adapter yourself, from every adapter Npcap can capture on.

| Choice          | Sniffer captures on                                                              |
| --------------- | -------------------------------------------------------------------------------- |
| Automatic       | The adapter found as in the table above, the default                             |
| A named adapter | That adapter, with the same filter, whatever its kind, if it has an IPv4 address |

`sniffer adapters` lists each adapter's ID, name and IPv4 addresses, and which one Automatic picks.
When the chosen adapter goes away, Sniffer pauses as it does for the hotspot, and never falls back to another adapter.
`--adapter ID` picks one for a single command, and `sniffer choose` remembers it for `status`, `watch` and `record`, while `types` always starts from Automatic.

## Watching one device

When several devices share the hotspot, `sniffer choose --device HARDWARE` counts only one of them.
A hardware address is written in any common form, such as `A4:FC:77:01:02:03`, `a4-fc-77-01-02-03`, `a4fc.7701.0203` or `a4fc77010203`, and `sniffer choose --device all` counts every device again.
With a device chosen, a datagram counts only when its hardware address on the PC's side is that device's, in both directions.
A datagram with no hardware address never matches, and the frame says the adapter can't tell devices apart.
Packets from every other device are counted as one number, and none of them reaches the peer table, the feed, history or a recording.
Changing the choice during a capture applies to the packets after it and doesn't clear the table.
