# Recording format

The file `sniffer record` writes, and `sniffer analyse` reads.
How to record a session is in [recording.md](../guides/recording.md).

## Lines

A recording is UTF-8 text, one entry per line, each ending in a line feed.
Its first line is `sniffer-recording 4`, and every other line starts with a time, in seconds and six digits of microseconds since 1970.
The number is the format's version, and Sniffer reads versions 1, 2, 3 and 4.

| Entry             | Line                                                                      | Fields                                                                                                                                                                       |
| ----------------- | ------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A run started     | `TIME started RUN ORIGIN NETWORK ADAPTER`                                 | The run's number, how Sniffer found the adapter, its network, and the adapter's ID                                                                                           |
| A run resumed     | `TIME resumed RUN ORIGIN NETWORK ADAPTER`                                 | The same, for a run that follows the adapter coming back or your resume                                                                                                      |
| A run paused      | `TIME paused RUN`                                                         | The run's number, for an adapter that goes away, a run that fails or your pause                                                                                              |
| A run closed      | `TIME closed RUN`                                                         | The run's number                                                                                                                                                             |
| A packet sent     | `TIME sent LOCAL:PORT REMOTE:PORT BYTES HARDWARE HOPS DSCP ECN FLAGS`     | Your device's address and port, the peer's address and port, the IP packet's length with its header, the frame's hardware address, and four fields of the packet's IP header |
| A packet received | `TIME received LOCAL:PORT REMOTE:PORT BYTES HARDWARE HOPS DSCP ECN FLAGS` | The same, for a packet from the peer                                                                                                                                         |
| A TCP SYN         | `TIME syn LOCAL:PORT REMOTE:PORT HARDWARE`                                | Your device's address and the port the peer tried, the peer's address and port, and the frame's hardware address                                                             |
| A note            | `TIME note TEXT`                                                          | The line you typed                                                                                                                                                           |
| Kernel statistics | `TIME statistics RUN RECEIVED DROPPED`                                    | The packets Npcap processed, including those the filter dropped, and the packets Npcap dropped, in that run so far                                                           |
| The end           | `TIME ended`                                                              | That the recording stopped cleanly                                                                                                                                           |

`HARDWARE` is six pairs of uppercase hexadecimal digits separated by colons, such as `28:6F:B9:01:02:03`, or `-` when the frame had no Ethernet header.
It names the device that sent the frame on the local network: a device on the PC's side for a sent packet, and the next hop for a received one.
A recording therefore holds the local devices' hardware addresses as well as the peers' public addresses.
A Teredo packet's line holds the peer read from its tunnel, so `REMOTE:PORT` names the peer rather than the tunnel's endpoint.

`HOPS`, `DSCP`, `ECN` and `FLAGS` come from the packet's IP header, and say nothing about its payload.
`HOPS` is the IPv4 time to live or the IPv6 hop limit, from 0 to 255.
`DSCP` is the six differentiated services bits of the IPv4 type of service or the IPv6 traffic class, from 0 to 63, and `ECN` is the two explicit congestion notification bits beside them, from 0 to 3.
`FLAGS` is `D` when an IPv4 packet's Don't Fragment flag is set, `Z` when its identification is zero, both letters in that order when both hold, and `-` when neither holds and for every IPv6 packet, which has neither field.
A recording never holds an IPv4 packet's identification itself, only whether it is zero.
A Teredo packet's four fields are those of the IPv4 packet that carries it.
Four dashes in place of the four fields mean the fields are unknown, as they are in every packet of a version 1, 2 or 3 recording.

A `syn` line records a TCP SYN with no ACK that the peer sent to your device, after your device had sent that peer a packet.
`LOCAL:PORT` is your device's address and the port the peer tried, and `REMOTE:PORT` is the peer's address and its source port.
A recording holds no SYN from an address before your device sends to it, as it holds no packet from one.

`ORIGIN` is `this-pc`, `mobile-hotspot`, `internet-connection-sharing` or `chosen`.
The adapter's ID is in capitals, without Npcap's `\Device\NPF_` prefix.
In a note, each control or white-space character becomes a space, and the note is trimmed at both ends.
Six notes mark what you do at the console: `home`, `joining`, `playing`, `idle`, `party on` and `party off`, and any other text is kept as it is.
A note of `count` and a whole number, such as `count 23`, is the number of other players you counted in the lobby, which `sniffer analyse` puts beside its own count.

Packet lines carry Npcap's packet time, and every other line the PC's clock when Sniffer wrote it, so a statistics line can come before a packet line with an earlier time.
Statistics lines are written only when the counts change, and a run that pauses or closes writes its last statistics before that pause or close line.
Typing `pause` in `sniffer record` writes the paused line, and typing `resume` writes the resumed line for the new run.
Every run line names its run: started and resumed open one, and paused, closed and statistics must name the run still open.
A recording that names any other run is refused.

## Versions

Version 1 packet lines stop at `BYTES`.
Version 2 adds `HARDWARE`, so a version 1 recording reads with no hardware address for any packet.
Version 3 adds IPv6 addresses to packet lines, written in brackets as `[fd00::17]:57365`, so a version 1 or 2 packet line holds IPv4 addresses only.
A version 1 or 2 packet line with an IPv6 address is refused.
Version 4 adds `HOPS DSCP ECN FLAGS` to packet lines, so a version 1, 2 or 3 recording reads with no header fields for any packet, and it adds the `syn` line, which an older recording never holds.
A packet line with the fields of another version is refused, and so is a `syn` line in a version before 4.
A first line naming a version above 4 is refused, and the message says which version the file is and which version Sniffer reads.

## An example

The first lines of a real recording of this PC's own traffic, `crates/engine/tests/recordings/this-pc.recording`, which is version 1:

```text
sniffer-recording 1
1794063115.220388 note home
1794063115.274221 started 1 this-pc 192.168.1.0/24 {D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}
1794063117.235372 statistics 1 2 0
1794063118.238209 statistics 1 5 0
1794063117.428687 sent 192.168.1.17:59716 74.125.250.129:19302 48
1794063117.437985 received 192.168.1.17:59716 74.125.250.129:19302 60
```

It ends with these lines:

```text
1794063142.497428 statistics 1 72 0
1794063145.274629 closed 1
1794063145.274667 ended
```

These version 4 packet lines come from `crates/engine/tests/recordings/this-pc.txt`, a real capture of this PC's own traffic:

```text
1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 02:00:00:00:00:01 128 0 0 -
1793999534.145557 received 192.168.1.17:57365 162.159.207.0:3478 60 02:00:00:00:00:02 58 0 0 D
1793999535.462815 received 192.168.1.17:52594 74.125.250.129:19302 60 02:00:00:00:00:02 51 0 0 Z
```

The PC's own packet has 128 hops left, the first answer 58 and the second answer 51.
The first answer sets Don't Fragment, and the second has an identification of zero.

## Reading

`sniffer analyse` reads a line only when writing it back gives the same text, so a leading zero, a lowercase adapter ID or an extra space is refused.
A line that ends in a carriage return and a line feed reads as one that ends in a line feed.
A line is at most 16,384 bytes, and Sniffer stops at a longer one instead of reading it into memory.
A note is cut at 16,351 bytes, so every line Sniffer writes fits that longest line.

| The file                                            | `sniffer analyse` says                                                                                                 |
| --------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| Doesn't start with `sniffer-recording` and a number | `Sniffer couldn't analyse FILE: This file isn't a Sniffer recording.`, and stops                                       |
| Names a version above 4                             | `Sniffer couldn't analyse FILE: This recording is in version N, and this Sniffer reads up to version 4.`, and stops    |
| Has a line Sniffer doesn't write                    | `Sniffer couldn't analyse FILE: Line N isn't a line Sniffer writes.`, and stops                                        |
| Names a run that isn't the open one                 | `Sniffer couldn't analyse FILE: The recording names run N while run M is open.`, or `while no run is open.`, and stops |
| Has a line longer than 16,384 bytes                 | `Sniffer couldn't analyse FILE: Line N is longer than 16384 bytes, the longest line Sniffer reads.`, and stops         |
| Ends in the middle of a line                        | The report, cut short, with that last line left out                                                                    |
| Ends after a whole line, with no `ended`            | The report, stopped without its end line                                                                               |

Sniffer flushes the first line as soon as it creates the file, then writes through a buffer it empties every second and at the end, so a kill after the start leaves at least the first line and at most the last second is lost, with no `ended` line.
Ctrl+C goes through Sniffer's shutdown, so it writes every line it holds, then `ended`, and `closed` before it when a run had started.
`sniffer record` creates a new file, and never overwrites one; a recording whose recorder thread or capture feed cannot start removes its file, so the name stays free, while a capture that fails to open leaves a short recording with a `started`, a `closed` and an `ended` line.

## The session numbers file

`sniffer analyse FILE --save NEW` saves the report's last section alone, for `sniffer watch --numbers NEW`.
It saves only numbers `sniffer watch --numbers` can run, so a recording in which no player left, such as the recording of this PC's own traffic above, saves no file.
This one comes from the GTA Online recording of 2026-11-17, which has no note:

```text
## Session numbers

- Recording: gta-2026-11-17.txt, 900.433933 s, 322663 packets
- Packets to show: 16 packets, from 142 players who left with the goodbye, the fewest packets, in its scarcer direction, that a player who left exchanged with the console before its goodbye
- Goodbye size: 67 bytes, from 143 players who got one packet from the console after their longest silence, the size of that packet for more than half of them, the game's goodbye
- Stream gap: not measured, the recording has no gaps to measure
- Stream lasts: not measured, Stream gap was not measured
- Voice smallest: not measured, the recording has no party chat at home
- Voice largest: not measured, the recording has no party chat at home
- Relaying above: not measured, nothing at the console tells which player relays others
```

Each line is `- NAME: VALUE, from COUNT WHAT, HOW`, or `- NAME: not measured, WHY`.
A value is in `s`, with up to six decimals, or in `packets`, `bytes` or `times`.
`sniffer analyse FILE --save NEW` writes a uniquely named `NEW.part.*` file, then publishes it with a hard link, so an existing `NEW` is refused and keeps its bytes, and a failed save leaves no part and takes no name.
A drive whose file system has no hard links, such as a FAT32 or exFAT stick, cannot hold the save, and Sniffer says `this drive cannot hold the save`.
A save first removes the `NEW.part*` files a crashed run left, unless another Sniffer still holds one.
`sniffer watch --numbers` refuses a file that misses a number, repeats one, names an unknown one, counts zero samples, or contradicts itself, such as a Voice smallest larger than its Voice largest.
It also refuses a file whose Goodbye size or Packets to show says `not measured`, and runs without the other numbers.
The file came from `sniffer analyse`, which saves no such file, so a refusal means the file was edited or comes from an older Sniffer.
The file names no address, and its recording's name becomes `the recording` when the name holds an address.
