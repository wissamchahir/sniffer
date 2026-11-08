# Capture

How Sniffer reads the console's traffic.
Who counts as a peer, and the states a peer goes through, are in [peers.md](peers.md).

## What Sniffer captures

Sniffer captures on the adapter the console joins, as set up in [console-sharing.md](../getting-started/console-sharing.md).
With no console adapter, it captures this PC's own traffic instead.
It only listens, and never sends, spoofs or redirects traffic.

| Kept                                          | Dropped                                              |
| --------------------------------------------- | ---------------------------------------------------- |
| IPv4 UDP between the console and the internet | TCP, which carries store, login and updates          |
| Every UDP port                                | DNS on port 53 and NTP on port 123                   |
| Rockstar, Sony and Microsoft networks         | Private, reserved, multicast and broadcast addresses |

A fragmented datagram counts once, from its first fragment, which carries its ports.

Sniffer never drops a company's network in the capture filter.
Game relays live in those networks, and dropping them hides the players behind them.

An address joins the peer list only once your console sends to it, so a flood of made-up addresses never fills the list.
Sniffer keeps at most 20,000 peers in a capture, and counts the packets it leaves out.

## Finding the adapter

| Way                         | Sniffer finds it by                        |
| --------------------------- | ------------------------------------------ |
| Internet Connection Sharing | Its address, 192.168.137.1                 |
| Mobile Hotspot              | The Microsoft Wi-Fi Direct Virtual Adapter |
| This PC, with no console    | The adapter Windows uses for the internet  |

Windows keeps idle Wi-Fi Direct adapters with link-local 169.254.x.x addresses, and Sniffer skips those.

The hotspot adapter loses its address, or disappears, when the hotspot stops.
Sniffer then pauses every timer, shows peers as paused, and reopens the adapter when it comes back.

## Choosing the adapter yourself

You can pick the adapter yourself, from every adapter Npcap can capture on.

| Choice          | Sniffer captures on                                                              |
| --------------- | -------------------------------------------------------------------------------- |
| Automatic       | The adapter found as in the table above, the default                             |
| A named adapter | That adapter, with the same filter, whatever its kind, if it has an IPv4 address |

`sniffer adapters` lists each adapter's ID, name and IPv4 addresses, and which one Automatic picks.
When the chosen adapter goes away, Sniffer pauses as it does for the hotspot, and never falls back to another adapter.
`--adapter ID` picks one for a single command, and `sniffer choose` remembers it for `status`, `watch` and `record`, while `types` always starts from Automatic.
