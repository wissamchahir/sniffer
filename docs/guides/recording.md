# Recording

How Sniffer saves a console session to a file, so its peer rules can be measured on real traffic.

## What a recording saves

`sniffer record FILE` captures exactly as `sniffer watch` does, with the same adapter and filter, and only listens.
It saves every packet the capture keeps, one line each, and never a byte of its payload; when the PC can't keep up with a burst, it leaves packets behind and the counts name how many.

| Saved                    | Holds                                                                                                                                                                                       |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A packet                 | Its time, sent or received, your device's address and port, the peer's address and port, its size, the sender's hardware address and four fields of its IP header                           |
| A TCP SYN                | Its time, your device's address and the port the peer tried, the peer's address and port, and the sender's hardware address, when a peer your device sent to tries to open a TCP connection |
| A run started or resumed | Its number, how Sniffer found the adapter, the network, and the adapter's ID                                                                                                                |
| A run paused or closed   | Its number                                                                                                                                                                                  |
| Kernel statistics        | The packets Npcap processed, including those the filter dropped, and the packets Npcap dropped, whenever they change                                                                        |
| A note                   | A line you typed while recording, with the time you pressed Enter                                                                                                                           |
| The end                  | That the recording stopped cleanly                                                                                                                                                          |

Six notes mark what you are doing at the console: `home`, `joining`, `playing`, `idle`, `party on` and `party off`.
When you know how many other players are in the lobby, type `count` and the number, such as `count 23`, and the report puts your count beside Sniffer's.
Typing `pause` or `resume` while recording saves a paused or resumed line instead of a note, so the file shows where the capture stopped and carried on.
Sniffer never overwrites a file, and a recording holds your peers' public addresses and the hardware addresses of the devices on your side, so keep it on the PC.

## Recording a console session

One evening's recording at the console can measure every number the peer rules need, in these steps, with GTA Online on a PS5 as the example.

1. Share the PC's internet with the console, and check that `sniffer adapters` marks the console's adapter as Automatic's pick.
2. Make a folder of your own outside OneDrive, since a recording holds strangers' public addresses and your devices' hardware addresses.
3. Try it once with `--for 10`, and check that it ends with `Saved` and the packet and note counts, such as `Saved 12 packets and 3 notes to FILE.`
4. Start one recording for the whole evening, such as `sniffer record ps5-evening-1.recording`, and type each note the moment it happens.

| Step | At the console                                              | Type        | Measures                                                      |
| ---- | ----------------------------------------------------------- | ----------- | ------------------------------------------------------------- |
| 1    | The home screen, or a game's offline mode                   | `home`      | The start of the home stretch                                 |
| 2    | Stay at home a while, with party chat off                   | nothing     | Stream lasts                                                  |
| 3    | Start a party with a friend who talks                       | `party on`  | Voice smallest and Voice largest                              |
| 4    | End the party                                               | `party off` | The end of the voice stream                                   |
| 5    | Join a public session, as its loading screen starts         | `joining`   | The end of the home stretch                                   |
| 6    | The moment you can move                                     | `playing`   | Stream gap                                                    |
| 7    | Play for a long stretch, while other players come and go    | nothing     | Goodbye size, from each player who leaves                     |
| 8    | Count the other players in the lobby                        | `count 23`  | Your lobby count, beside Sniffer's                            |
| 9    | Open a menu, pause, or step away                            | `idle`      | The end of the playing stretch                                |
| 10   | Back in the game                                            | `playing`   | The end of the idle stretch                                   |
| 11   | Leave to the home screen                                    | `home`      | The end of the session                                        |
| 12   | Repeat steps 5 to 11 in other sessions, as often as you can | as above    | More samples of each number                                   |

Ctrl+C ends the recording through Sniffer's shutdown, so it keeps every packet and note it holds and writes its end line.
Name each recording without an address in its name, and `sniffer analyse FILE --save NEW` then saves its session numbers, which name no address, for `sniffer watch --numbers NEW`.

## The ground-truth sheet

A recording of a friend's session shows what the packets looked like, and only the friend can say what their connection was.
Write one row for each friend session in a sheet kept beside its recording, so each number the recording shows can be judged against a known answer.
The columns are Sniffer's own choice, from the passive capture plan of 2026-11-15, and neither the sheet nor the recording sets a threshold: the recordings of many sessions, read against their sheets, do.

```text
| Recording | Date and time | Lobby type | Others in the lobby | Public address | Carrier or ISP | Link type | Device in the middle | Console | Hotspot phone | Hotspot band | Carrier plan | VPN provider | VPN protocol | VPN server country | VPN exit address | NAT type | Alone on the connection |
| --------- | ------------- | ---------- | ------------------- | -------------- | -------------- | --------- | -------------------- | ------- | ------------- | ------------ | ------------ | ------------ | ------------ | ------------------ | ---------------- | -------- | ----------------------- |
|           |               |            |                     |                |                |           |                      |         |               |              |              |              |              |                    |                  |          |                         |
```

| Column                  | What to write                                                                               |
| ----------------------- | ------------------------------------------------------------------------------------------- |
| Recording               | The recording's file name, with no address in it                                            |
| Date and time           | With the time zone                                                                          |
| Lobby type              | The kind of lobby, as the game names it                                                     |
| Others in the lobby     | Who else was in the lobby                                                                   |
| Public address          | The friend's public address, as the friend reads it                                         |
| Carrier or ISP          | The name of the friend's carrier or internet provider                                       |
| Link type               | Fibre, cable, DSL, phone hotspot, 5G home router, LTE router, VPN or Starlink               |
| Device in the middle    | The phone's model and operating system, or the router's model                               |
| Console                 | PS5 or PS4                                                                                  |
| Hotspot phone           | For a hotspot, the phone's name                                                             |
| Hotspot band            | For a hotspot, Wi-Fi 2.4 GHz, Wi-Fi 5 GHz, USB or Bluetooth                                 |
| Carrier plan            | For a hotspot, the carrier's plan                                                           |
| VPN provider            | For a VPN, the provider                                                                     |
| VPN protocol            | For a VPN, WireGuard, OpenVPN over UDP or OpenVPN over TCP                                  |
| VPN server country      | For a VPN, the server's country                                                             |
| VPN exit address        | For a VPN, the address the friend sees for the VPN's exit, not only the friend's own        |
| NAT type                | The NAT type the PS5's network test shows, and any other in-game setting the friend changed |
| Alone on the connection | Whether the friend was the only one using the connection                                    |

Sniffer runs only on your PC, and nothing is installed on a friend's PC or network: the friend only plays on their own console and connection, in your lobby.
A friend gives their own consent, and reads their own public address aloud from any page that shows it, so the sheet holds the true answer.
A friend's address stays on your PC like every label, so keep the sheet in the same folder as the recordings and out of the repository.

## The format

Every line is in [recording-format.md](../reference/recording-format.md).

A recording is text, one entry per line, and its first line is `sniffer-recording 4`.
Each line starts with the time in seconds and microseconds since 1970.
Sniffer reads versions 1, 2 and 3 too.

```text
sniffer-recording 4
1793999534.000000 started 1 mobile-hotspot 192.168.137.0/24 {3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}
1793999534.137643 sent 192.168.137.23:57365 162.159.207.0:3478 48 - 128 0 0 -
1793999540.512000 note playing
1793999541.000000 statistics 1 530002 0
1793999600.000000 closed 1
1793999600.000000 ended
```

A packet line ends with the hardware address of the device that sent the frame, or `-` when the frame had none, then the packet's hop limit, DSCP, ECN and IP flags.
Sniffer saves those four fields so that recordings of friends' sessions can settle numbers that no source gives, and sets no threshold from them.
A note longer than 16,351 bytes is cut there, so every line fits the format's longest line.

Packet times come from Npcap's clock, and notes and runs from the PC's clock, which can drift apart by however much Windows adjusts its clock during a recording.
A recording cut short by a crash is read up to its last whole line.

## The report

`sniffer analyse FILE` reads a recording and prints its report: how long it observed and how it ended, each pause with the time it began and how long it lasted, the kernel's drops, every note, and each peer's network, traffic, packet sizes and gaps between packets each way.
A gap is measured only between two packets of one live stretch, so a pause never reads as a silence, and the report names each pause apart, as `Paused from 350.012793 s for 20.300000 s`, in seconds since the first entry.
A pause the recording never resumed from has no length, so the report leaves it out.
Sizes and gaps are summed up in five numbers, the minimum, the quartiles, the median and the maximum, each at the nearest rank.
Each peer also gets, for each direction, how many packets had each IP length, each source port and each destination port, written `VALUE x COUNT` from the smallest value up, with the largest length named at the end of the lengths.
A sent packet's source port is your device's, and a received packet's source port is the peer's.
Each direction also counts the packets with each hop limit, each DSCP value and each ECN value, how many set Don't Fragment, clear it, or had an identification of zero or not, in the same `VALUE x COUNT` form.
Don't Fragment and the identification exist only in IPv4, so an IPv6 packet adds to neither.
A packet with no IP header fields, which is every packet of a version 1, 2 or 3 recording, is counted apart and named as not recorded.
Each peer's section ends with whether the peer sent a TCP SYN to your device: how many it sent and when the first came, or none.
A recording before version 4 cannot hold a SYN, so its report says not recorded.
These counts set no threshold: they are what the recordings of friends' sessions are read against.

Its `## Lobbies` section runs the session model over the recording with the numbers below, and gives each lobby a line such as `- Lobby since 626.582000 s, 24 players`.
The time is when the lobby's first player sent its first packet, and the count is the one the lobby held longest while the capture ran, from that time to the next lobby's, because the count holds both lobbies for about 15 seconds after a switch.
Under its lobby, each `count` note gets a line such as `  - At 645.000000 s you counted 22, and Sniffer 24`, with Sniffer's count at the moment of the note.
When the numbers below can't run the session model, the section says why, such as when no player left during the recording, so it holds no goodbye to measure.
[peers.md](../concepts/peers.md) says how the session model counts the players in a lobby.

Its last section, `## Session numbers`, holds every number the peer rules need, each with how many samples it came from and how it was measured, and names no address.
`--save NEW` saves that section alone to a new file, and only when `sniffer watch --numbers` can run it.
Otherwise it saves nothing and says which number the recording lacks.
The six notes cut the recording into stretches, and each number is the longest, the shortest or the most common of what happened inside the right ones, so no number rests on a threshold.
Goodbye size and Sends before an answer need no note, so any recording of a session that players joined and left measures them.
`sniffer watch --numbers` needs only Goodbye size.
Without Sends before an answer it shows no address with no direct link, and without Stream gap and Stream lasts it names no relay.

| Number                 | Measured as                                                                                                        |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------ |
| Goodbye size           | The size of the one packet the console sent a player after its longest silence, for more than half of such players |
| Sends before an answer | The most packets the console sent an address outside the companies before that address's first answer             |
| Stream gap             | The longest gap in the stream of the busiest Rockstar, Sony or Microsoft address while playing                     |
| Stream lasts           | The longest burst of such an address at home with party chat off                                                   |
| Voice smallest         | The smallest packet of the busiest Sony or Microsoft address at home with party chat on                            |
| Voice largest          | The largest packet of that address                                                                                 |
| Relaying above         | Not measured, since nothing at the console tells which player relays others                                        |

A recording holds no packet from an address before the console sends to it, so no number counts what strangers send first.
