# Sniffer

A P2P sniffer in Rust for Windows 11, for PC and consoles.

## What Sniffer is

Sniffer shows who is in your game session, from your console's traffic passing through the PC.
It is a command-line program, `sniffer.exe`, that lists each peer your console exchanges UDP with: its country, network, IP type and organization, its traffic each way, your label, the hide rule that hides it, and how long ago its last packet passed.
It sees direct IPv4 UDP peers only: a session carried over IPv6 shows none of its players, and a relayed session shows the relay as one row and none of its players.

- Its capture only listens, and never sends, spoofs or redirects traffic; what Sniffer itself sends is in [privacy.md's table](docs/concepts/privacy.md#what-leaves-the-pc).
- It never looks up usernames.
- Your labels, lists, notes and history stay on the PC.
- Only RDAP and reverse DNS lookups, and the pinger's echoes that you ask for, see a peer's address, as [privacy.md](docs/concepts/privacy.md) says.

## Requirements

| Need      | Sniffer works with                                                                          |
| --------- | ------------------------------------------------------------------------------------------- |
| Windows   | Windows 11                                                                                  |
| Hardware  | x64 or ARM64                                                                                |
| Capture   | [Npcap](https://npcap.com/#download) 1.86 or newer, installed by you                        |
| A console | Optional, sharing the PC's internet through Mobile Hotspot or Internet Connection Sharing   |

Without a console, Sniffer captures the PC's own traffic.
It runs as a standard user, and a capture asks for administrator approval only when Npcap is installed in admin-only mode.
Every detail is in [requirements.md](docs/reference/requirements.md).

## Install

1. Install [Npcap](https://npcap.com/#download) 1.86 or newer, since its free license doesn't let Sniffer install it for you.
2. Download the zip for your PC: `x64` for Intel and AMD processors, `arm64` for Arm ones.
3. Check it: the hash that `Get-FileHash` prints for the zip in PowerShell matches the one in its `.sha256` file.
4. Unzip it into a folder of your own, such as one in your user folder.
5. The beta may be unsigned, so Windows SmartScreen can warn before its first run; More info, then Run anyway, lets it run.

Every step is in [install.md](docs/getting-started/install.md).
For a console, share the PC's internet with it as [console-sharing.md](docs/getting-started/console-sharing.md) says.

## Usage

Open a terminal in the folder that holds `sniffer.exe`, and run one command at a time.

| Command                                      | Does                                                                                                                |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `sniffer status`                             | Checks Npcap, and says which adapter Sniffer would capture on and why                                               |
| `sniffer check`                              | Checks Npcap, the adapters and console sharing, and says what to do about each problem                              |
| `sniffer check --for 30`                     | The same, then captures for 30 seconds and says why no players show                                                 |
| `sniffer watch`                              | Captures, and prints the peer table each time it changes, until you press Ctrl+C                                    |
| `sniffer watch --for 60`                     | The same, for 60 seconds                                                                                            |
| `sniffer alerts --new-peer on`               | Turns an alert on or off, such as a new peer, and `watch` then prints an `Alert:` line and raises a Windows notification for it |
| `sniffer adapters`                           | Lists every adapter Npcap can capture on, and the one Automatic picks                                               |
| `sniffer choose --adapter ID`                | Remembers that adapter for `status`, `watch` and `record`                                                           |
| `sniffer details ADDRESS`                    | Looks up one public IPv4 address through RDAP and reverse DNS                                                       |
| `sniffer type ADDRESS`                       | Prints an address's IP type, and whose list matched                                                                 |
| `sniffer types --for 60`                     | Captures for 60 seconds, then prints each peer's IP type                                                            |
| `sniffer ping ADDRESS`                       | Sends 4 ICMP echoes to an IPv4 or IPv6 address, one a second, and prints each answer and the times                  |
| `sniffer ping --peer ADDRESS`                | The same for a peer in your history, and says whether it is still there                                             |
| `sniffer traceroute ADDRESS`                 | Lists the routers on the way to an address, each with its address and three times                                   |
| `sniffer label --peer ADDRESS --text "TEXT"` | Saves your label for a peer                                                                                         |
| `sniffer rules`                              | Lists each kept hide rule with its number, and whether it is off                                                    |
| `sniffer unhide KIND RULE`                   | Removes the kept hide rule for that address, block, network, organization, type, country or port, as a hidden peer's rule names it |
| `sniffer history`                            | Lists every peer in your history                                                                                    |
| `sniffer lists`                              | Refreshes the IP lists that are due, and prints each one's age                                                      |
| `sniffer record FILE`                        | Captures as `watch` does, and saves each packet's time, addresses, ports and size to a new file                     |
| `sniffer analyse FILE`                       | Prints a recording's report and its session numbers                                                                 |
| `sniffer about`                              | Prints Sniffer's version, its copyright holder and license, and the credits for its data                            |
| `sniffer help [COMMAND]`                     | Lists every command, or prints one command's options and examples                                                   |

On a PC with no console, `sniffer watch` prints frames like this one, made of lines from real runs on the PC.

```text
Npcap 1.88, captures as a standard user
Adapter: Intel(R) Wi-Fi 6 AX201 160MHz, This PC, 192.168.1.0/24
No console adapter, so Sniffer captures this PC's own traffic. Turn on Mobile Hotspot or Internet Connection Sharing in Windows for a console.
Capturing, run 1, kernel drops 0
2 peers
Device 192.168.1.17, Intel Corporate
Country  City     Address         Network                     Sent              Received          Last packet  Type                      Organization      Label            Session
US       Unknown  74.125.250.129  Google LLC (AS15169)        288 B, 6 packets  360 B, 6 packets  11 s ago     Hosting, ipverse AS15169  Google LLC                         Unmeasured
US       Unknown  162.159.207.0   Cloudflare, Inc. (AS13335)  288 B, 6 packets  360 B, 6 packets  11 s ago     Hosting, Cloudflare       Cloudflare, Inc.  Cloudflare STUN  Unmeasured
```

What the beta can't do yet is in [limits.md](docs/reference/limits.md).
Every command and option is in [command-line.md](docs/reference/command-line.md), and every doc is listed in [docs/README.md](docs/README.md).

## Credits

Sniffer reads data from others, and credits them as their licenses ask.

- IP Geolocation by DB-IP, <https://db-ip.com>, under CC BY 4.0, <https://creativecommons.org/licenses/by/4.0/>.
- Time zones by GeoNames, <https://www.geonames.org>, under CC BY 4.0, <https://creativecommons.org/licenses/by/4.0/>.
- brianhama's bad-asn-list, under the MIT License.
- gluetun's server lists, under the MIT License.

`sniffer about` prints the same credits, and [notices.md](docs/reference/notices.md) holds every notice for the data Sniffer reads and the code built into `sniffer.exe`.

## Disclaimer

Sniffer is for your own network, or a network you have permission to monitor.

Don't use it to attack, track or harass anyone, for example with a denial-of-service attack (DDoS).
That can be a crime, and you alone answer for it.

The author doesn't support or encourage misuse, and isn't responsible for what anyone does with Sniffer.

## License

[GPL-3.0](LICENSE), Copyright (C) 2026 Wissam Chahir.
