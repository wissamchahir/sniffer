# Console sharing

Sniffer sees a console's traffic only when it passes through the PC.
Windows can share the PC's internet with the console in two ways, and a managed switch can copy the console's traffic to the PC in a third.

| Way                         | Console connects by | Windows setting                                                     |
| --------------------------- | ------------------- | ------------------------------------------------------------------- |
| Mobile Hotspot              | Wi-Fi               | Settings, Network and internet, Mobile hotspot                      |
| Internet Connection Sharing | Ethernet cable      | Network Connections, the adapter with internet, Properties, Sharing |

You turn it on in Windows, and Sniffer never changes it.
If the console joins but gets no address, [troubleshooting.md](../help/troubleshooting.md#console-sharing-in-windows) has the fix.
`sniffer check` says whether Windows reports a Mobile Hotspot or Internet Connection Sharing adapter, and names the Windows setting to open when it doesn't.
Sniffer captures on the adapter the console joins.

## Limits

| Way                         | Needs                                                   |
| --------------------------- | ------------------------------------------------------- |
| Mobile Hotspot              | A Wi-Fi adapter that can host a network                 |
| Internet Connection Sharing | A second network adapter for the cable to the console   |

Both ways put the console behind the PC's own network address translation, which can make the console's NAT type stricter.
A PS5 on Mobile Hotspot, with the PC wired to a home router, still tested NAT Type 2.
A stricter NAT type makes the game fall back to a relay or Teredo more often, and Sniffer then sees the relay, or only the Teredo peers whose tunnel names an address it can read, instead of every player.

## Switch port mirroring

A managed switch with port mirroring copies the console's traffic to another port, and Sniffer hears the copy there.
The console keeps its own connection to your router, so its NAT type stays as it is, and Sniffer only listens.

1. In the switch's settings, mirror the console's port to the port the PC's cable is plugged into.
2. In Sniffer, run `sniffer choose --mirror on`, which opens the adapter in promiscuous mode, so it keeps frames addressed to other devices.
3. Run `sniffer adapters` and `sniffer choose --adapter ID` for the PC's wired adapter on that switch.
4. Run `sniffer devices`, find the console's hardware address, and run `sniffer choose --device HARDWARE`, since the mirrored traffic also holds the PC's own and every other device's the switch copies.
5. Run `sniffer check --for 30` while the console is in an online game.

`sniffer choose --mirror off` goes back to the normal capture, and `watch` and `status` print a `Mirroring` line while it is on.
Mirroring only makes the adapter keep the frames the switch sends to it, so a switch with no mirroring set up shows nothing more than before.
