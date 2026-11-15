# Console sharing

Sniffer sees a console's traffic only when it passes through the PC.
Windows can share the PC's internet with the console in two ways.

| Way                         | Console connects by | Windows setting                                                     |
| --------------------------- | ------------------- | ------------------------------------------------------------------- |
| Mobile Hotspot              | Wi-Fi               | Settings, Network and internet, Mobile hotspot                      |
| Internet Connection Sharing | Ethernet cable      | Network Connections, the adapter with internet, Properties, Sharing |

You turn it on in Windows, and Sniffer never changes it.
`sniffer check` says whether Windows reports a Mobile Hotspot or Internet Connection Sharing adapter, and names the Windows setting to open when it doesn't.
Sniffer captures on the adapter the console joins.

## Limits

| Way                         | Needs                                                   |
| --------------------------- | ------------------------------------------------------- |
| Mobile Hotspot              | A Wi-Fi adapter that can host a network                 |
| Internet Connection Sharing | A second network adapter for the cable to the console   |

Both ways put the console behind the PC's own network address translation, which can make the console's NAT type stricter.
A stricter NAT type makes the game fall back to a relay or Teredo more often, and Sniffer then sees the relay, or only the Teredo peers whose tunnel names an address it can read, instead of every player.
