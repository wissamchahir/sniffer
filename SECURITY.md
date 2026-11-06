# Security

## Reporting a vulnerability

Report it privately through [GitHub's vulnerability reporting](https://github.com/wissamchahir/sniffer/security/advisories/new).
Please don't open a public issue for it.

Say what you found, how to reproduce it, and which version of Sniffer you used.
You'll get a reply as soon as the report has been read.

## What counts

| Problem                                                                    | Why it matters                               |
| -------------------------------------------------------------------------- | -------------------------------------------- |
| A packet that crashes Sniffer or runs code                                 | Sniffer reads packets from strangers         |
| A downloaded list or GeoIP file that crashes Sniffer or runs code          | Sniffer reads files from the internet        |
| A way to make Sniffer send, spoof or redirect traffic                      | Sniffer must only listen                     |
| Labels, lists, notes or history leaving the PC without an export by you    | That data must stay on the PC                |
| A way to make Sniffer ask for administrator rights it doesn't need         | Sniffer runs as a standard user              |

Bugs in Npcap belong to the [Npcap project](https://github.com/nmap/npcap/issues).

## Supported versions

Only the newest release gets security fixes.
