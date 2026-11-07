# Capture

How Sniffer reads the console's traffic and decides who is in your session.

## What Sniffer captures

Sniffer captures on the adapter the console joins, as set up in [console-sharing.md](console-sharing.md).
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

The hotspot adapter disappears when the hotspot stops.
Sniffer then pauses every timer, shows peers as paused, and reopens the adapter when it comes back.

## Choosing the adapter yourself

You can pick the adapter yourself, from every adapter Npcap can capture on.

| Choice          | Sniffer captures on                                              |
| --------------- | ---------------------------------------------------------------- |
| Automatic       | The adapter found as in the table above, the default             |
| A named adapter | That adapter, with the same filter, whatever its address or kind |

The list shows each adapter's name, its IPv4 address, and which one Automatic would pick.
When the chosen adapter goes away, Sniffer pauses as it does for the hotspot, and never falls back to another adapter.
The command-line program takes the same choice, and lists the adapters it can capture on.

## Who counts as a peer

Sniffer sorts every address the console talks to into one of three kinds.

| Kind    | Means                                                          | Shows as                   |
| ------- | -------------------------------------------------------------- | -------------------------- |
| Player  | A public address outside every company list, talking both ways | A row in the player list   |
| Relay   | A company server carrying a steady game stream                 | One row, marked as a relay |
| Service | Any other company server                                       | Hidden                     |

An address becomes a player only after packets go both ways, so one stray probe never shows up.

## Peer states

| State        | When                                                              |
| ------------ | ----------------------------------------------------------------- |
| Active       | Packets keep arriving                                             |
| Quiet        | No packet for longer than an active player's gaps                 |
| Behind relay | Went quiet together with many others while a relay stream started |
| Left         | No packet for longer than any player still in the session         |
| Paused       | The capture adapter is down                                       |

A packet from a quiet or behind-relay peer makes it active again, without counting a rejoin.
Only a packet after left counts as a rejoin.

## Relays

Some games move a player onto a relay when a direct link fails, often because of NAT.
The player's own address then goes silent, and their traffic arrives from the relay.

| Relay       | What Sniffer sees                                            |
| ----------- | ------------------------------------------------------------ |
| Game server | A company address, like Rockstar's, carrying several players |

Sniffer can't split the players inside a relay, so a relay stays one row.
