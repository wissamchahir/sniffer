# Sniffer

A P2P sniffer in Rust for Windows 11, for PC and consoles.

## What Sniffer is

Sniffer shows who is in your game session, from your console's traffic passing through the PC.
It is a command-line program, `sniffer.exe`, that lists each peer your console exchanges UDP with.
It sees direct UDP peers over IPv4, over IPv6 when one end is link-local or unique-local, and inside Teredo tunnels.

- Its capture only listens, and never sends, spoofs or redirects traffic.
- It never looks up usernames.
- Your labels, lists, notes and history stay on the PC.
- Only RDAP and reverse DNS lookups, and the pinger's echoes that you ask for, see a peer's address.

## Use

The user docs are on the website.
[Install](https://sniffer.rs/docs/getting-started/install) lists the requirements and the steps, and [Limits](https://sniffer.rs/docs/reference/limits) lists what the beta can't do yet.
Every command and option is in [the command line page](https://sniffer.rs/docs/reference/command-line).

## Development

[docs/README.md](docs/README.md) lists the development docs.
[Building](docs/development/building.md) says how to build Sniffer, [Testing](docs/development/testing.md) how to test it, and [Architecture](docs/development/architecture.md) how it is built.
[AGENTS.md](AGENTS.md) holds the rules for code and commits.

## Credits

Sniffer reads data from others, and credits them as their licenses ask.

- IP Geolocation by DB-IP, <https://db-ip.com>, under CC BY 4.0, <https://creativecommons.org/licenses/by/4.0/>.
- Time zones by GeoNames, <https://www.geonames.org>, under CC BY 4.0, <https://creativecommons.org/licenses/by/4.0/>.
- brianhama's bad-asn-list, under the MIT License.
- gluetun's server lists, under the MIT License.

`sniffer about` prints the same credits, and [the notices page](https://sniffer.rs/docs/reference/notices) holds every notice for the data Sniffer reads and the code built into `sniffer.exe`.

## Disclaimer

Sniffer is for your own network, or a network you have permission to monitor.

Don't use it to attack, track or harass anyone, for example with a denial-of-service attack (DDoS).
That can be a crime, and you alone answer for it.

The author doesn't support or encourage misuse, and isn't responsible for what anyone does with Sniffer.

## License

[GPL-3.0](LICENSE), Copyright (C) 2026 Wissam Chahir.
