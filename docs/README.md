# Sniffer's docs

Every doc, sorted by what you need from it.

## Getting started

| Doc                                                    | Covers                                                      |
| ------------------------------------------------------ | ----------------------------------------------------------- |
| [Install](getting-started/install.md)                  | Npcap, Sniffer itself, SmartScreen, and the first run       |
| [Console sharing](getting-started/console-sharing.md)  | Mobile Hotspot or Internet Connection Sharing for a console |
| [Your first session](getting-started/first-session.md) | `sniffer watch`, and how to read its table                  |

## Guides

| Doc                                            | Covers                                                      |
| ---------------------------------------------- | ----------------------------------------------------------- |
| [Alerts](guides/alerts.md)                     | What `watch` and `record` tell you as it happens            |
| [Hiding peers](guides/hiding-peers.md)         | Hide rules, with examples                                   |
| [Labels and lists](guides/labels-and-lists.md) | Labels, notes and lists of your own                         |
| [Recording](guides/recording.md)               | Recording a session at the console, and the report it gives |

## Concepts

| Doc                              | Covers                                           |
| -------------------------------- | ------------------------------------------------ |
| [Capture](concepts/capture.md)   | What is captured, and why it only listens        |
| [Peers](concepts/peers.md)       | Players, relays, services, and their states      |
| [Privacy](concepts/privacy.md)   | What leaves the PC, to whom, and what never does |
| [IP types](concepts/ip-types.md) | How a peer's type is decided                     |

## Reference

| Doc                                               | Covers                                                          |
| ------------------------------------------------- | --------------------------------------------------------------- |
| [Command line](reference/command-line.md)         | Every command and option, with example output                   |
| [Peer details](reference/peer-details.md)         | What Sniffer knows about a peer, and its source                 |
| [IP data](reference/ip-data.md)                   | Every list, its source and its license                          |
| [Limits](reference/limits.md)                     | What the beta can't do, and how far its capture was measured    |
| [Measurements](reference/measurements.md)         | Every number Sniffer uses, and where it comes from              |
| [Notices](reference/notices.md)                   | Every license notice for the data and the code in `sniffer.exe` |
| [Storage](reference/storage.md)                   | Where Sniffer keeps its data on the PC                          |
| [Recording format](reference/recording-format.md) | The lines of a recording, and the session numbers file          |
| [Requirements](reference/requirements.md)         | Windows 11, x64 or ARM64, and Npcap                             |

## Help

| Doc                                        | Covers                                             |
| ------------------------------------------ | -------------------------------------------------- |
| [Troubleshooting](help/troubleshooting.md) | What each message means, and what fixes it         |
| [Questions](help/faq.md)                   | Short answers, each with the doc that has the rest |

## Development

| Doc                                         | Covers                                                                |
| ------------------------------------------- | --------------------------------------------------------------------- |
| [Architecture](development/architecture.md) | The crates, the threads, the service model, the feeds                 |
| [Engine API](development/engine-api.md)     | Every public type, feed and command an interface needs, with examples |
| [Building](development/building.md)         | The toolchain and what the build does                                 |
| [Testing](development/testing.md)           | The tests on any system and on Windows, the checks, and mutation testing |
