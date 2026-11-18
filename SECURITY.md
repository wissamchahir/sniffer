# Security policy

This policy covers the Sniffer app.
Report vulnerabilities in the sniffer.rs website through [its own security policy](https://github.com/wissamchahir/sniffer.rs/security/policy).

## Report a vulnerability

Report a vulnerability through [private vulnerability reporting](https://github.com/wissamchahir/sniffer/security/advisories/new) on GitHub or by email to [security@sniffer.rs](mailto:security@sniffer.rs).
Don't report it in a public issue.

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
