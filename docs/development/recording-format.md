# Recording format

`sniffer record` writes this file, `sniffer analyse` reads it, and `recording::entries` in `crates/engine/src/recording.rs` is the one reader.

## Lines

A recording is UTF-8 text, one entry per line, each ending in a line feed.
Its first line is `sniffer-recording 4`, and every other line starts with a time, in seconds and six digits of microseconds since 1970.
The number is the format's version, and Sniffer reads versions 1, 2, 3 and 4.

| Entry             | Line                                                                      | Fields                                                                                                                                                                       |
| ----------------- | ------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A run started     | `TIME started RUN ORIGIN NETWORK ADAPTER`                                 | The run's number, how Sniffer found the adapter, its network, and the adapter's ID                                                                                           |
| A run resumed     | `TIME resumed RUN ORIGIN NETWORK ADAPTER`                                 | The same, for a run that follows the adapter coming back or your resume                                                                                                      |
| A run paused      | `TIME paused RUN`                                                         | The run's number, for an adapter that goes away, a chosen program that ends, a run that fails or your pause                                                                    |
| A run closed      | `TIME closed RUN`                                                         | The run's number                                                                                                                                                             |
| A packet sent     | `TIME sent LOCAL:PORT REMOTE:PORT BYTES HARDWARE HOPS DSCP ECN FLAGS`     | Your device's address and port, the peer's address and port, the IP packet's length with its header, the frame's hardware address, and four fields of the packet's IP header |
| A packet received | `TIME received LOCAL:PORT REMOTE:PORT BYTES HARDWARE HOPS DSCP ECN FLAGS` | The same, for a packet from the peer                                                                                                                                         |
| A TCP SYN         | `TIME syn LOCAL:PORT REMOTE:PORT HARDWARE`                                | Your device's address and the port the peer tried, the peer's address and port, and the frame's hardware address                                                             |
| A note            | `TIME note TEXT`                                                          | The line you typed                                                                                                                                                           |
| Kernel statistics | `TIME statistics RUN RECEIVED DROPPED`                                    | The packets Npcap processed, including those the filter dropped, and the packets Npcap dropped, in that run so far                                                           |
| The end           | `TIME ended`                                                              | That the recording stopped cleanly                                                                                                                                           |

- `HARDWARE` is six pairs of uppercase hexadecimal digits separated by colons, or `-` when the frame had no Ethernet header.
  It names the device that sent the frame on the local network, so a recording holds the local devices' hardware addresses as well as the peers' public addresses.
- A Teredo packet's line holds the peer read from its tunnel, so `REMOTE:PORT` names the peer rather than the tunnel's endpoint, and its four header fields are those of the IPv4 packet that carries it.
- `HOPS` is the IPv4 time to live or the IPv6 hop limit, `DSCP` is the six differentiated services bits, from 0 to 63, and `ECN` is the two congestion bits, from 0 to 3.
- `FLAGS` is `D` when an IPv4 packet's Don't Fragment flag is set, `Z` when its identification is zero, both letters in that order when both hold, and `-` otherwise and for every IPv6 packet.
  A recording never holds an IPv4 packet's identification, only whether it is zero.
- Four dashes in place of the four fields mean the fields are unknown, as in every packet of a version 1, 2 or 3 recording.
- A `syn` line records a TCP SYN with no ACK that the peer sent to your device after your device had sent that peer a packet.
  A recording holds no SYN from an address before your device sends to it, as it holds no packet from one.
- `ORIGIN` is `this-pc`, `mobile-hotspot`, `internet-connection-sharing`, `forwarding` or `chosen`, and the adapter's ID is in capitals without Npcap's `\Device\NPF_` prefix.
- In a note, each control or white-space character becomes a space, and the note is trimmed at both ends.
  The analyser reads the notes `home`, `joining`, `playing`, `idle`, `party on` and `party off`, which are the variants of `recording::Marker`, and `count` with a whole number, which is the players counted in the lobby.
- Packet and `syn` lines carry Npcap's packet time and every other line the PC's clock, so a statistics line can come before a packet line with an earlier time.
- Statistics lines are written only when the counts change, and a run that pauses or closes writes its last statistics before that line.
- Every run line names its run: `started` and `resumed` open one, and `paused`, `closed` and `statistics` must name the run still open.
  A recording that names any other run is refused.

## Versions

- Version 1 packet lines stop at `BYTES`.
- Version 2 adds `HARDWARE`.
- Version 3 adds IPv6 addresses to packet lines, written in brackets as `[fd00::17]:57365`, and a version 1 or 2 packet line with an IPv6 address is refused.
- Version 4 adds `HOPS DSCP ECN FLAGS` to packet lines and the `syn` line.

A packet line with the fields of another version is refused, so is a `syn` line before version 4, and so is a first line naming a version above 4.

## Examples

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

These version 4 packet lines are three frames of `crates/engine/tests/recordings/this-pc.txt`, a real capture of this PC's own traffic kept as hexadecimal frames, as a recording writes them:

```text
1793999534.137643 sent 192.168.1.17:57365 162.159.207.0:3478 48 02:00:00:00:00:01 128 0 0 -
1793999534.145557 received 192.168.1.17:57365 162.159.207.0:3478 60 02:00:00:00:00:02 58 0 0 D
1793999535.462815 received 192.168.1.17:52594 74.125.250.129:19302 60 02:00:00:00:00:02 51 0 0 Z
```

The PC's own packet has 128 hops left, the first answer 58 and the second answer 51.
The first answer sets Don't Fragment, and the second has an identification of zero.

## Reading

- The reader accepts a line only when writing it back gives the same text, so a leading zero, a lowercase adapter ID or an extra space is refused.
- A line that ends in a carriage return and a line feed reads as one that ends in a line feed.
- A line is at most `recording::LONGEST_LINE`, 16,384 bytes, and the reader stops at a longer one instead of reading it into memory.
  A note is cut at 16,351 bytes, so every line Sniffer writes fits.
- A recording that ends in the middle of a line is read without that line, and one that ends after a whole line with no `ended` is read as stopped without its end line.
- The recorder flushes the first line as soon as it creates the file, then writes through a buffer it empties every second and at the end, so a kill after the start loses at most the last second.
- Ctrl+C writes every line the recorder holds, then `closed` when a run had started, and `ended`.

## The session numbers file

`sniffer analyse FILE --save NEW` saves the report's last section alone, and `sniffer watch --numbers NEW` reads it back through `session::Numbers::read`.
`watch --numbers` reads at most `storage::LONGEST_FILE` bytes of the report, the bound of a notebook file, and refuses a larger one before it reads the rest.
`Facts::section` writes it and calls the program's function with a `Prose` value for each sentence, so the program words the file and the engine owns its shape.
The file starts with `## Session numbers`, then a `- Recording: NAME, SECONDS s, COUNT packets` line, then one line for each number.
Each of those lines is `- NAME: VALUE, from COUNT WHAT, HOW`, or `- NAME: not measured, WHY`.
A value is in `s` with up to six decimals, or in `packets`, `bytes` or `times`.
`session::Numbers::read` refuses a file that misses a number, repeats one, names an unknown one, counts zero samples or contradicts itself, such as a Voice smallest larger than its Voice largest, and it refuses a file whose Goodbye size is not measured.
The file names no address, and its recording's name becomes `the recording` when the name holds an address.
`SavedFile` with `Policy::KeepExisting` writes the file, as [Engine API](engine-api.md) says.
