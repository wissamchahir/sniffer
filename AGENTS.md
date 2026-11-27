# Agents

Instructions for AI coding agents working on Sniffer.

## What Sniffer is

A P2P sniffer in Rust for Windows 11, for PC and consoles.
It shows who is in your game session, from your console's traffic passing through the PC.
Start with [docs/README.md](docs/README.md), which links every development doc, and [docs/development/architecture.md](docs/development/architecture.md) for how Sniffer is built.

## Rules that never bend

- Capture only listens, and never sends, spoofs or redirects traffic.
- Sniffer never looks up usernames.
- Labels, lists, notes and history stay on the PC.
- Only RDAP and reverse DNS lookups, and the pinger's ICMP echoes that you ask for, see a peer's address.
- No guessed numbers: every time, count or threshold comes from a source or from a real capture.
- Use the newest Windows 11 and Rust APIs.
- Pick the best library or Windows API for each job on measured evidence, and the Windows API wins a tie.

## Build and test

How to build Sniffer, and what it needs, is in [docs/development/building.md](docs/development/building.md).
Run the tests with `cargo test --workspace --locked`, as [docs/development/testing.md](docs/development/testing.md) says.

## Code

- No comments, doc comments included.
- Names use whole words, with no abbreviations beyond Rust's own, such as `len`, `str` and `err`.
- A `bool` starts with `is_`, `has_`, `can_` or `should_`.
- No `unwrap`, `expect`, `panic!` or indexing that can panic outside tests, so a hostile packet can't crash Sniffer.
- Every line runs in a test, measured once per milestone, and no test only checks something trivial.
- Every test a report or commit names is in the diff, checked there, since a scripted edit can miss its target without an error.
- Every check passes before a change is done.

## Docs

- Markdown has one sentence per line.
- A doc arrives in the same commit as the thing it describes, never before.
- This repository holds only development docs, and the user docs live in the website repository, [wissamchahir/sniffer.rs](https://github.com/wissamchahir/sniffer.rs).
- A change users can see also needs its docs updated there.

## Commits

- One small change per commit.
- The title starts with a word such as `Add`, `Fix`, `Update`, `Remove`, `Refactor` or `Document`, and has no period.
- Never push, open a pull request or open an issue without the maintainer's yes for that one action.
- Never set up Internet Connection Sharing or Mobile Hotspot over a remote connection, since it can cut that connection.
