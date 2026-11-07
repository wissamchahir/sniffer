# Recording

How Sniffer saves a console session to a file, so its peer rules can be measured on real traffic.

## What a recording saves

`sniffer record FILE` captures exactly as `sniffer watch` does, with the same adapter and filter, and only listens.
It saves every packet the capture keeps, one line each, and never a byte of its payload.

| Saved                    | Holds                                                                                                 |
| ------------------------ | ----------------------------------------------------------------------------------------------------- |
| A packet                 | Its time, sent or received, your device's address and port, the peer's address and port, and its size |
| A run started or resumed | Its number, how Sniffer found the adapter, the network, and the adapter's ID                          |
| A run paused or closed   | Its number                                                                                            |
| Kernel statistics        | The packets the kernel received and dropped, whenever they change                                     |
| A note                   | A line you typed while recording, with the time you pressed Enter                                     |
| The end                  | That the recording stopped cleanly                                                                    |

Six notes mark what you are doing at the console: `home`, `joining`, `playing`, `idle`, `party on` and `party off`.
Sniffer never overwrites a file, and a recording holds your peers' public addresses, so keep it on the PC.

## The format

A recording is text, one entry per line, and its first line is `sniffer-recording 1`.
Each line starts with the time in seconds and microseconds since 1970.

```text
sniffer-recording 1
1793999534.000000 started 1 mobile-hotspot 192.168.137.0/24 {3C5D6B5A-9E26-4C28-8A3B-0F6D2A1E7B44}
1793999534.137643 sent 192.168.137.23:57365 162.159.207.0:3478 48
1793999540.512000 note playing
1793999541.000000 statistics 1 530002 0
1793999600.000000 closed 1
1793999600.000000 ended
```

Packet times come from Npcap's clock, and notes and runs from the PC's clock, which can drift apart by however much Windows adjusts its clock during a recording.
A recording cut short, by Ctrl+C or a crash, is read up to its last whole line.

## The report

`sniffer analyse FILE` reads a recording and prints its report: how long it observed and how it ended, the kernel's drops, every note, and each peer's network, traffic, packet sizes and gaps between packets each way.
A gap is measured only between two packets of one live stretch, so a pause never reads as a silence.
Sizes and gaps are summed up in five numbers, the minimum, the quartiles, the median and the maximum, each at the nearest rank.

Its last section, `## Session numbers`, holds every number the peer rules need, each with how many samples it came from and how it was measured, and names no address.
`--numbers NEW` saves that section alone to a new file.
The six notes cut the recording into stretches, and each number is the longest or shortest of what happened inside the right ones, so no number rests on a threshold.

| Number          | Measured as                                                                                                  |
| --------------- | ------------------------------------------------------------------------------------------------------------ |
| Quiet after     | The longest gap between two packets from one player while playing                                            |
| Left after      | The longest gap between two packets from one player while playing or idle                                    |
| Packets to show | One more than the most packets, in its scarcer direction, that an address exchanged with the console at home |
| Stream gap      | The longest gap in the stream of the busiest Rockstar, Sony or Microsoft address while playing               |
| Stream lasts    | The longest burst of such an address at home with party chat off                                             |
| Together within | The furthest that a player who went silent after joining lies from the start of the relay's stream           |
| Together count  | The fewest players who went silent together after one join                                                   |
| Voice smallest  | The smallest packet of the busiest Sony or Microsoft address at home with party chat on                      |
| Voice largest   | The largest packet of that address                                                                           |
| Relaying above  | Not measured, since nothing at the console tells which player relays others                                  |

A recording holds no packet from an address before the console sends to it, so no number counts what strangers send first.
