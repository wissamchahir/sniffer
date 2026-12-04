# Sniffer's development docs

The user docs are on the website, [sniffer.rs](https://sniffer.rs/docs).

## Development

| Doc                                                 | Covers                                                          |
| --------------------------------------------------- | --------------------------------------------------------------- |
| [Architecture](development/architecture.md)         | The crates, the window, the services, the threads and the state |
| [Engine API](development/engine-api.md)             | The rules a front end of the engine relies on                   |
| [Building](development/building.md)                 | The toolchain, what the build does and signing                  |
| [Testing](development/testing.md)                   | The tests, the checks, fuzzing and the benchmark                |
| [Measurements](development/measurements.md)         | Every number Sniffer uses, and where it comes from              |
| [Recording format](development/recording-format.md) | The lines of a recording and the session numbers file           |
| [JSON output](development/json-output.md)           | The JSON each command prints, and its errors                    |
| [Mobile carriers](development/mobile-carriers.md)   | The networks that stay out of the Mobile table                  |
| [Rivals](development/rivals.md)                     | Sniffer measured beside Wireshark and Session Sniffer           |
| [Glossary](GLOSSARY.md)                             | Sniffer's own words                                             |

## Decisions

| Doc                                                                 | Covers                                                        |
| ------------------------------------------------------------------- | ------------------------------------------------------------- |
| [Stop and finish](adr/0001-stop-stops-and-finish-drains.md)         | Why `stop` handles no queued command and `finish` handles all |
| [Hashing on BCrypt](adr/0002-hashing-seam-stays-on-bcrypt.md)       | Why the lists hashing seam stays on Windows' own API          |
| [One lists module](adr/0003-lists-folder-stays-one-module.md)       | Why the lists folder was not split                            |
| [Sentences in wording](adr/0004-every-sentence-lives-in-wording.md) | Why every sentence a user sees lives in one module            |
| [Literal test text](adr/0005-tests-assert-literal-text.md)          | Why tests assert the text itself                              |
| [Ledger kinds](adr/0006-ledger-saves-kinds-not-sentences.md)        | Why the ledger saves a failure's kind                         |
