# Testing

`cargo test --workspace --locked` runs every test.
On macOS or Linux that is all the shared logic: adapter choice, the capture filter, packet reading, peers, sessions, lists, lookups through fakes, storage, recordings and every command's output.
The `cfg(windows)` tests need a Windows 11 PC with Npcap and an internet connection, and a test's name says which it needs with `with_npcap`, `with_windows` or `over_the_internet`.
The `capture::tests` that replay a recording, the `libpcap::bindings` tests and a few others need Npcap or the PC without a suffix in their name.
`.github/tests-skipped-on-github.txt` lists the tests that the GitHub workflow in `.github/workflows/checks.yml` skips because the runner has no Npcap, desktop or router.

## Rules

| Rule                                                    | How it holds                                                                                       |
| ------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| Every line runs in a test                               | `cargo llvm-cov --workspace --locked --show-missing-lines` lists the lines no test runs, once per milestone |
| A test names the error kind or the value it expects     | An `is_err()` alone passes on the wrong error                                                      |
| No test checks only something trivial                   | A test fails when behavior a user sees breaks                                                      |
| Every sentence the program shows comes from `wording/`  | `every_sentence_the_program_shows_comes_from_wording` finds a sentence literal elsewhere            |
| Every sentence the window shows comes from `wording.rs` | `every_sentence_the_window_shows_comes_from_wording` finds a sentence literal elsewhere in `crates/window` |
| The engine builds no sentence a user reads              | `displays_only_the_values_a_file_or_a_format_holds`, `builds_no_error_or_message_from_words_of_its_own` and `keeps_the_code_of_every_io_error_instead_of_its_sentence` |
| An engine failure holds values and never bare text      | `holds_text_in_a_failure_only_where_it_names_a_value` and `fails_with_a_type_and_never_with_bare_text` |
| A relative link in the docs names a file that exists    | `every_relative_link_in_the_docs_names_a_file_that_exists` reads the docs, the README, `SECURITY.md` and `AGENTS.md` |
| Windows-only code stays thin, in `windows.rs` files     | The tests reach everything else through a trait they replace                                       |

Four source checks stay because no compiler or Clippy rule says what they say: `libpcap/bindings.rs` binds no function that sends, `Neighbours` in `devices.rs` declares only `read`, `lib.rs` keeps the modules the app never uses private, and each shared number is written once.
A check that reads a whole crate walks it through `sniffer_engine::testing::source_files`, so a new file is checked without being listed.
A module's tests may sit in its own file while they stay within 400 lines, and move to a sibling `tests.rs` once they pass it.
A property test takes its configuration from `testing::fixed(cases)`, with a fixed seed and no saved failures, so every run tries the same cases.

## Tests that stay independent

- A test waits through `crates/engine/src/testing/wait.rs`: `until` and `settle` look first and then at each ring, and `has_rung` waits for a ring.
  Each waits up to `PATIENCE`, 60 seconds, the one deadline the tests own.
  A test adapter that changes what a test waits on rings the test's `Changes`.
- A test needing the engine ready waits through `Sniffer::ready`, as a command does, and a test that starts a capture uses `testing::has_started`.
- A test crosses `Sniffer`'s interface and never a service's handle.
  It flushes or measures a capture with the test-only `has_flushed_capture` and `queues`, and holds a service at a point no intent reaches with `hold_storage_until_asked_to_stop` or `hold_capture_at_its_next_feed`.
- A test of the whole engine builds it with `testing::TestEngine`, whose services run on a `ManualClock` that steps itself when every service is idle, so the clock moves only when nothing else can happen.
| `testing::TestCapture`                            | The capture system, with scripted adapters, Npcap detection and openings           |
| `testing::ScriptedSurvey`                         | The uplink survey                                                                  |
| `testing::ManualClock`                            | The clock, stepped by the waits or by the test                                     |
  A test that moves the clock itself hands `TestEngine::on` a `ManualClock::default()`, so a timer fires only when the test advances it.
  `every_app_test_engine_runs_on_a_clock_its_waits_step` in `crates/app/src/tests.rs` fails when an app test builds an engine on a clock no wait steps.
  A test builds its engine with `TestEngine::build`, never with `Sniffer::assemble`, and `every_app_test_builds_its_engine_through_test_engine` fails when an app test assembles one from its parts.
  A test adapter that holds on purpose waits inside `testing::waiting_outside`, so the stepped clock counts it as idle.
  The opening gate of `TestCapture` waits without it, so the capture stays busy and the clock can't pass a deadline before the test opens the gate.
- A window test opens the window in GPUI's `TestAppContext` on a `TestEngine`, clicks what a user clicks, and asserts the text the window draws.
  It moves the window's timer with GPUI's test clock, and waits for the engine with the test-only `Engine::wait_for`, which waits on the engine's rings through `testing::until`.
- A test proves that something did not happen with `Handle::has_gone_idle`, never by waiting out a timeout.
- `service/probe.rs` holds every hook a test needs in a service's loop, and a build without tests compiles `service/unprobed.rs` in its place, so the loop a test drives is the loop a release runs.
- `Handle::has_flushed` answers once the service handled every letter queued before it, so a second flush answers only after the service came round its loop.
- A test capture from `crate::testing::TestCapture` queues its scripted events inside `open` and sends no `Idle` of its own.
  With `Opening::DeliversWhen`, it holds its events until the test releases them.
- A Windows test assembles the engine over a `Scratch` folder, never over `Parts::windows()` alone, and `Folders::local` and `Folders::roaming` fail a Windows test that asks for the real `%LOCALAPPDATA%\Sniffer` or `%APPDATA%\Sniffer`.
- A Windows test reads a recording through `open_recording` in `crates/engine/src/capture/windows/tests.rs`, which stops a child process from inheriting the file.

## Test adapters

Each seam a test replaces has one scripted adapter beside it that keeps the real adapter's contract.

| Adapter                                           | Replaces                                                                           |
| ------------------------------------------------- | ---------------------------------------------------------------------------------- |
| `testing::TestEngine`                             | The engine's `Parts`, with a scripted adapter for every seam                       |
| `testing::Scratch`                                | A temporary folder, fresh for each test                                            |
| `crate::testing::host`                            | The app's `Host`, with no engine and nothing typed                                 |
| `crate::testing::TypedLines`                      | The lines a command reads from the keyboard, typed at the start or one at a time   |
| `crate::testing::Listens`                         | The listener of the app's `Host`, which keeps the moments it was asked             |
| `crate::testing::ClosesAt`                        | The program's output, whose pipe closes at a given text                            |
| `lists::KnownDigests`                             | The hashing seam, with real SHA-256 digests of fixed inputs                        |
| `local_time::ScriptedZoneClock`                   | The zone clock, so a test needs no ICU                                             |
| `formats::ScriptedLocale`                         | The Windows region and the PC's time zone, English and UTC unless the test says    |
| `testing::ScriptedNeighbours`                     | The neighbour table                                                                |
| `network::ScriptedNetwork`                        | The network, with the pages of a `ServedPages`                                     |
| `lookups::ScriptedSystem`                         | The lookup system, with each question scripted                                     |
| `testing::ScriptedPinger`                         | The pinger, with each reply scripted, and a hold or a fault where a test asks      |
| `testing::ScriptedOwners`                         | The owners of the addresses a session sees, held at a visit where a test asks      |
| `testing::ScriptedAnswers`                        | The lookups a list classification reads, with each answer scripted                 |

A Windows test checks every digest of `KnownDigests` against BCrypt, and an input outside the table ends the test, so no test passes on a wrong digest.
The flood tests in `crates/engine/src/capture/windows/tests.rs` are the one exception, because they measure the real capture loop under load in real time.
They feed it through their own `Flood` capture system and its `Rewritten` and `Endless` frames, and they run on the system clock.

## Checks

Each check is one command run from the repository's root.

| Check             | Command                                                                              | When                         |
| ----------------- | ------------------------------------------------------------------------------------ | ---------------------------- |
| Secret scan       | `git ls-files -z \| xargs -0 betterleaks dir --redact`                               | Before every commit          |
| Formatting        | `cargo fmt --all --check`                                                            | Before a Rust commit         |
| Clippy            | `cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings` | Before a Rust commit |
| Release Clippy    | The same for each crate alone with `-p`, which leaves out the engine's `testing` feature | Before a Rust commit     |
| Tests             | `cargo test --workspace --locked`                                                    | Before a Rust commit         |
| Windows tests     | The same on Windows 11 with Npcap                                                    | Before a merge               |
| Mutation testing  | `cargo mutants --workspace -- --locked` on Windows 11 with Npcap                     | By hand, once per milestone  |
| Audit             | `cargo deny --locked check`                                                          | By hand, before each release |

The release Clippy run catches code that only tests use, which passes the workspace run and fails the release build.
The lints themselves are in `Cargo.toml` under `[workspace.lints]` and in `clippy.toml`, so a plain `cargo clippy` and an editor show the same ones.
`clippy.toml` bans the standard library's UDP sends and TCP connects, because the capture only listens and lookups go through WinHTTP and the DNS API.
It can't ban Npcap's own send functions, which Windows loads by name, so a test reads the capture's source for them.
`.cargo/config.toml` sets `CLIPPY_CONF_DIR` to the repository's root, so Clippy reads this `clippy.toml` even when a caller points elsewhere.
`multiple_crate_versions` allows `syn` twice, because `strum_macros` asks for `syn` 2 while `serde_derive` and `thiserror-impl` ask for `syn` 3.
`sniffer-window` expects `multiple_crate_versions`, because GPUI and its dependencies ask for several versions of the same crates.

## Fuzzing

The targets in `fuzz/fuzz_targets/` are `block`, `datagram`, `dns`, `json`, `lists` and `recording`, built with cargo-fuzz and libFuzzer, which need nightly and don't run on Windows.
They live in their own workspace at `fuzz/`, so neither `cargo test --workspace` nor a release build compiles them.
The `recording` target also fails when the reader and the round trip, which formats a parsed line back and compares it, disagree on a line.
`fuzz/src/bin/seeds.rs` builds the seeds from the shapes the tests use, with test addresses only.

- `cargo run --manifest-path fuzz/Cargo.toml --bin seeds` rebuilds the seeds after a change to their shapes.
- `cargo +nightly fuzz run TARGET --fuzz-dir fuzz -- -max_total_time=600 -timeout=10` runs one ten-minute campaign, and writes a crash to `fuzz/artifacts/TARGET/`.

Each crash becomes a test in the reader's file and a fix.

## Mutation testing

Mutation testing runs on Windows 11 with Npcap, so Windows-only code counts too, and every mutant must fail a test.
A mutant no test on real hardware can kill, such as one that replaces `main`'s exit code with its default, is checked by hand and kept with its reason.

## The benchmark

`cargo run --release -p sniffer-benchmark -- FILE` replays a recording made with `sniffer record` and prints one table with the rate of each mode, the memory it holds, its time to the first unit, and the size of `sniffer.exe`.
The modes are `floor`, which reads the input and counts its lines, `parse`, which reads each line through the recording reader, `parse and table`, which also records each datagram in the peer table, and `whole engine`.
`whole engine` replays the datagrams through the engine with the engine's `replay::Replay` and `Parts::offline`, which has no folder, network, lookups, list downloads or echoes, and leaves out the session model.
Every mode's rate counts only the time after its first unit, and the first unit of `whole engine` also waits for the engine to start and be ready.
The replay waits for room in the capture service's queue and keeps at most `WINDOW` datagrams, half of `DATAGRAM_CEILING`, ahead of the engine, and the benchmark fails with the count when the engine left any datagram behind.
A recording holds real peers' addresses, so it stays on the PC and never enters the repository.

Run it once per milestone on the same Windows 11 machine, with the same recording and nothing else running.
A milestone has regressed when a number is worse than the last milestone's by more than the spread of its runs.

## The workloads

`crates/benchmark/workloads.ps1` runs each thing a user does with the release build and prints one JSON line for each run.
It needs `-Exe` and `-Recording`, takes `-Benchmark` to run the benchmark on the same recording, and runs each workload `-Runs` times, 5 by default, except `watch-long`, which runs once.
`-WatchSeconds` sets how long a `watch` runs, 30 seconds by default, and `-LongSeconds` sets how long a `watch-long` runs, 600 seconds by default.
`-Only` picks workloads by name from `start`, `status`, `lists`, `analyse`, `watch`, `watch-long` and `benchmark`.
A line gives the wall time, the time to the first line of output, the processor time, the peak working set and private bytes, the threads and handles, and the bytes the run added to Sniffer's folders.
A `watch` captures on the adapter Sniffer chose, so measure the PS5 lobby with the console in a game and the quiet load without it.

## The memory account

`crates/benchmark/memory.ps1` splits a running Sniffer's memory by owner and prints one JSON line for the totals and one for each owner.
It needs `-ProcessId`, the process ID of a running `sniffer.exe`.
An owner is a heap from the process's list of heaps, a thread's stack, an image or a mapped file by its file name, or `private: other` for the rest.
Each owner's line gives its regions, its committed bytes, its commit charge, and its working set and private working set.
An image or a mapped file adds to the commit charge only for its copy-on-write pages.
The last lines list each `private: other` region of 256 KB or more, largest first.

## The rivals

`crates/benchmark/rivals.ps1` runs every table of the comparison with Wireshark and Session Sniffer that [Rivals](rivals.md) describes, except Size.
It measures with `sniffer-rivals`, the second program of `sniffer-benchmark`, which `cargo build --release -p sniffer-benchmark` builds.
The script needs `-Harness` for `sniffer-rivals.exe`, `-Sniffer` for the release `sniffer.exe`, `-Tshark` for `tshark.exe` and `-SessionSniffer` for `Session_Sniffer.exe`.
`-Adapter` is the GUID of the capture adapter and `-InterfaceAlias` is its name in Windows, and both default to the measuring PC's VirtualBox Host-Only adapter.
`-Tools` picks tools from `sniffer`, `tshark` and `session`, and `-Only` picks scenarios from `idle`, `rate`, `start`, `newpeer` and `long`.
`-Runs` sets the runs of each cell, 5 by default and at most 5, and `-Rates` sets up to three rates of the rate cells, in datagrams a second, 1,000, 10,000 and 50,000 by default.
`-Output` names the JSON lines file, which gets one line as each cell finishes, so a dropped connection loses at most one cell.
Without `-Output`, the script writes `rivals-DATE-TIME.jsonl` in the current folder.
`-Summarize FILE` reads a finished file and prints the median and the worst run of each cell without measuring anything.

The PC needs Npcap, the VirtualBox Host-Only adapter, the three tools and an administrator PowerShell, because the script adds a route.
A sender on the PC sends 64-byte UDP datagrams to port 6672 of addresses in `1.0.0.128/25`.
The script routes that network to the adapter through a made-up neighbour at 192.168.56.77, so no datagram leaves the PC.
Both entries live in the running system only, and the script removes them when it ends, whether it finished or failed.
It runs one tool at a time, so close the tools before it starts, and it runs the `long` scenario once for each tool.
Each cell has a time limit of 120 seconds for `idle` and `rate`, 90 seconds for `start` and `newpeer`, and 720 seconds for `long`.
A cell that passes its limit, exits with an error or prints nothing is written as a line with `"failed":true`, and the script then stops every Session Sniffer, tshark, dumpcap and sniffer process.
Run it with nothing else measuring or capturing on the PC.
