# Testing

How Sniffer is tested, on any system and on Windows 11.
How to build it is in [building.md](building.md).

## The tests

`cargo test` runs every test of both crates.
On macOS or Linux, that is all the shared logic: adapter choice, the Npcap check, the capture filter, packet reading, peers, the session model, lists, lookups through fakes, storage, recordings, and every command's output.
The Windows-only tests sit in `cfg(windows)` modules, and need a PC with Npcap installed and an internet connection for the HTTP tests.
A Windows test's name says what it needs, with `over_the_internet` or `with_npcap`, so a PC without the network fails only tests that name it.

| Rule                                                                | Why                                                                        |
| ------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| Every line runs in a test                                           | Coverage is measured with `cargo llvm-cov`, once per milestone             |
| A test names the error kind it expects, or the value                | An `is_err()` alone passes on the wrong error or value                     |
| No test checks only something trivial                               | A test fails when the behavior a user sees breaks                          |
| No `unwrap`, `expect`, `panic!` or panicking indexing outside tests | A hostile packet can't crash Sniffer                                       |
| Windows-only code stays thin, in `windows.rs` files                 | The tests on any system reach everything else through a trait they replace |
| Every sentence the program shows comes from `crates/app/src/wording/` | A rewording is one change in one place, and `every_sentence_the_program_shows_comes_from_wording` finds a sentence literal anywhere else in the program |
| The engine builds no sentence a user reads | `displays_only_the_values_a_file_or_a_format_holds` lists every type the engine gives a `Display`, each a value a file or a format holds, and `builds_no_error_or_message_from_words_of_its_own` finds a `Message` or `io::Error` the engine makes from its own words |

`#![deny(unreachable_pub)]` in `crates/engine/src/lib.rs` and `Sniffer`'s private fields are rules, so no test checks that they are there.
Four source checks stay because no compiler or Clippy rule can say what they say: `libpcap/bindings.rs` binds no function that sends, `Neighbours` in `devices.rs` declares only `read`, `lib.rs` keeps the modules the app never uses private, and each shared number is written once.
A source check that reads a whole crate walks its `src` folder through `sniffer_engine::test_support::source_files`, so a new file is checked without being listed, and `SourceFile::is_test_code` is the one rule for which files are tests: a file or folder named `tests` or `test_support`.

## Where a test lives

A module's tests sit in the module's own file until they pass 400 lines, then they move to the sibling `tests.rs`, which the module declares with `#[cfg(test)] mod tests;`.
A property test takes its configuration from `test_support::fixed(cases)`, one in each crate, with a fixed seed and no saved failures, so every run tries the same cases.

## The test runner

`cargo test --workspace --locked` stays the runner: cargo-nextest 0.9.152 measured no faster, and it is a second tool to install.
The comparison on 2026-11-16 ran `cargo test --workspace --locked` against `cargo nextest run --workspace --locked --no-fail-fast`, with nextest installed by `cargo install cargo-nextest --version 0.9.152 --locked`.
`--no-fail-fast` makes nextest run every test after a failure, as `cargo test` does.
Three cold runs and six warm runs of each, alternating the two runners so both saw the same other work on the machine, took these wall times:

| System                      | Runner       | Cold, median (range), s | Warm, median (range), s |
| --------------------------- | ------------ | ----------------------- | ----------------------- |
| macOS, 10 logical cores     | `cargo test` | 62.9 (51.0 to 74.6)     | 29.9 (25.1 to 53.1)     |
| macOS, 10 logical cores     | nextest      | 51.4 (51.0 to 52.6)     | 35.2 (25.0 to 42.2)     |
| Windows 11, 8 logical cores | `cargo test` | 112.4 (99.8 to 153.0)   | 37.5 (30.5 to 53.2)     |
| Windows 11, 8 logical cores | nextest      | 101.3 (100.7 to 114.3)  | 42.6 (34.8 to 57.1)     |

The cold runs are mostly the build, and their low ends agree within a second on each system, so their medians show the load rather than the runner.
The warm gap is smaller than the spread on both systems, so the two runners measured the same within the noise, and most of the suite is the engine's own binary, 1,504 of the 1,917 tests on Windows 11, where both runners already use every core.
`cargo test` also runs the doc tests, and it needs no second tool.

## Tests that stay independent

Twelve ways a test once broke another test, or passed only by timing, and what to do instead:

- A test waits through the one wait module, `crates/engine/src/test_support/wait.rs`: `until` and `settle` look first and look again at each ring, and `has_rung` waits for a ring.
  `until` takes anything that `Rings`, a `Changes` or a whole `Sniffer`, so a test of the engine never reaches past the `Sniffer`'s interface for its `Changes`.
  Each waits up to `PATIENCE`, the one deadline the tests own: 60 seconds, the time after which Rust's test harness reports a test as running too long.
  The app's tests reach it through `crate::test_support::until`, which waits on the `Sniffer`.
  A test adapter that changes what a test waits on rings the test's `Changes`, as `ServedPages::ring_when_asked` does after each request and `TestCapture` after each adapter listing.
- A test that needs the engine ready to read waits through `Sniffer::ready`, as a command does, and a test that starts a capture does it through `sniffer_engine::test_support::has_started`, the same `Need::Started`.
- A test crosses the `Sniffer`'s interface and never its services' handles or commands, which only the engine's own joins and a service's own tests reach, as [architecture.md](architecture.md#one-interface) says.
  A test of the engine that needs a capture stopped, flushed or measured uses the `Sniffer`'s test-only `stop_capture`, `has_flushed_capture` or `queues`, and a test that needs only one service's behaviour builds that service alone, as the recorder's tests build a bare capture service to refuse a recording.
  A test that needs a service held at a point no intent reaches holds it through one helper in `sniffer_engine::test_support`: `hold_storage_until_asked_to_stop` keeps the storage service busy until its stop comes, and `hold_capture_at_its_next_feed` keeps the capture service inside a feed subscriber until the test releases it.
- A test of the whole engine builds it with `crate::test_support::TestEngine`, which assembles every service on a `ManualClock`, handed in with `TestEngine::on` when the test steps it, so a timer fires only when the test advances the clock and flushes the service twice, and a late answer or a wake comes from stepped time, not from a sleep.
  `measures_throughput_and_kernel_drops_under_a_flood` builds it with `TestEngine::on_the_system_clock` instead, since a frozen clock would never let the recorder, storage or the session wake during the flood.
  The app's tests build every engine from `crate::test_support::stepped`, a `TestEngine` on a `ManualClock::stepped_by_waits`, which steps itself: a wait that ends at a time on the clock, a readiness deadline or the screen's next frame, lets every service on the clock go idle, as `Handle::has_gone_idle` does, returns if anything arrived meanwhile, and otherwise advances the clock by the whole wait and lets the services go idle again, so the clock moves only when nothing else can happen, and a timer due by then has fired before the wait returns.
  It starts at the tests' fixed time, `test_support::clock`, so a command's times read the same in every run, and a source check in `crates/app/src/main.rs` fails when an app test builds an engine on a clock no wait steps, since its timed waits would never end.
  A test adapter that holds on purpose waits inside `sniffer_engine::test_support::waiting_outside`, so the stepped clock counts its worker as idle, or its service as away, while it waits, as `ScriptedNetwork`'s holds, `TestCapture`'s gates, the `Slow` and `Trickle` pages and the record test's held recording do.
  `hold_storage_until_asked_to_stop` yields until the service stops accepting letters, as `Commands::is_accepting` tells, so a stop that doesn't join the service's thread is caught without a sleep.
- A test proves that something did not happen with `Handle::has_gone_idle`, never by waiting out a timeout.
  It answers once the service has no letter waiting, no timer already due and no worker still owing an answer, because `Mailbox::spawn` and the `lookups-fetch` courier hold an `Errand` until their answer is delivered.
- A test of a whole command can't reach `has_gone_idle`, since the command builds its own `Sniffer`, so it acts from the command's interrupt check instead.
  `crate::test_support::waiting_for` names the `Need` that `Sniffer::ready` is waiting on in the calling thread, so the check releases a held test adapter, or reads what has happened so far, at the moment the command waits for that need.
- Every hook a test needs in a service's loop, its flushes, idle askers, errand count and drain waits, lives in `service/probe.rs`, and a build without tests compiles `service/unprobed.rs` in its place, whose hooks do nothing, so the loop a test drives is the code a release runs.
- A flush, `Handle::has_flushed`, answers once the service handled every letter queued before it, and ends the service's batch there, so a second flush answers only after the service came round its loop and woke if its time had come.
  Before it answers, the service rings `Changes` for every change made before the flush, so a test that drains the doorbell after a flush hears no ring left over from earlier work.
- A test capture from `crate::test_support::TestCapture` queues its scripted events inside `open`, so the capture service holds them before its start answer, and it sends no `Idle`; only `Opening::DeliversWhen`, behind a gate the test opens, delivers later.
- A test on Windows reads a recording through `crate::capture::windows::tests::open_recording`, which opens the file without letting a child process inherit it.
- A test on Windows replaces a file the way `replace` in `crates/engine/src/replacing/windows.rs` does, opening the old copy for delete first, since the system can hold a file written a moment before.
- A test on Windows assembles the engine over a `Scratch` folder, never over `Parts::windows()` alone, since its folders are the user's own: `Folders::local` and `Folders::roaming` fail a Windows test that asks the real `%LOCALAPPDATA%\Sniffer` or `%APPDATA%\Sniffer` folders for a path, so no test can write the real log, history, notebook or cache.
  Four tests once wrote four interleaved sets of every service's start and stop into the real log, and a real history once held `192.0.2.1`, a documentation address that tests send probes to.

## Test adapters

Each seam a test replaces has one scripted test adapter, kept beside the seam, that keeps the real adapter's contract.

- `sniffer_engine::test_support::TestEngine` is the one builder of the engine's `Parts`: it starts from a scripted adapter for every seam, a test replaces only the adapters it cares about, and `TestEngine::build` assembles the engine while `TestEngine::parts` hands the `Parts`, their clock among them, to an app command, so a change to `Parts` touches only `TestEngine`.
  The app's `crate::test_support::engine` starts it from a test capture, a scratch folder and `Unplugged`.
- `sniffer_engine::test_support::adapter` builds every network adapter a test lists, and `wi_fi` and `hotspot` are the two the tests share.
- `sniffer_engine::test_support::Scratch` is the one temporary folder: a test that writes a file writes it in a `Scratch`, which is fresh for each test and removed when the test drops it, and `Scratch::folders` gives the engine its folders inside it.
- `crate::test_support::host` is the one builder of the app's `Host`, with no engine and nothing typed, and a test names only what it changes, such as `assembling` for its parts or `interrupted_by` for its interrupt check.
- A command hands each engine's doorbell to `Host::listener`, which rings it on Ctrl+C on Windows and listens to nothing in a test, and `listening_to` swaps in `Listens`, which records when a command listens and stops.
  `crate::test_support::TypedLines` hands a command its typed lines, and once the command has taken them, `TypedLines::wait_once_taken` in its interrupt check waits until every line was read, so typed input lands before stepped time moves on; `run_creating_with` in `crate::command::tests` does so for every command it runs.
- `sniffer_engine::lists::KnownDigests` answers the hashing seam with real SHA-256 digests from a table of fixed inputs, each named by its source, and `KnownDigests::refusing` answers as a failed BCrypt call does.
  A Windows test checks every digest in the table against BCrypt, and an input outside the table ends the test, so no test passes on a wrong digest.
- `sniffer_engine::local_time::ScriptedZoneClock` answers the zone clock seam from the UTC offset in minutes a test gives each zone, and `TestEngine::zoning` hands it to the engine, so a test needs no ICU.
- `TestEngine::owning` hands the engine the `session::Owners` a test scripts, and `TestEngine::with_session(numbers, owners)` starts the session model with them too, so the session's peer kind and each sighting's owner come from the same script; without either the engine asks `analysis::NetworkOwners::built_in()`.
- `sniffer_engine::test_support::ScriptedNeighbours` answers the neighbour seam from the table rows a test gives it, or from a whole reading with `answering` when Windows could not read the table or the hotspot: `showing` sets the first reading, `then` adds each later one, `show` replaces them between two reads, and `reads` counts how often the engine read, so a test of the alerts can add a device between two looks and prove that nothing was read while no capture ran, and `TestEngine::naming` hands it to the engine.
  The Windows tests read `WindowsZoneClock` at fixed instants, with and without daylight saving time, and check that Windows' ICU knows every zone of the built-in cities.
- `sniffer_engine::network::ScriptedNetwork` answers the network seam: it serves the pages of a `ServedPages`, or refuses with a reason, reports the reach the test names to every watcher, and can go offline when an address is fetched.
  A service that has to stop is scripted by name, with `dying_in_watch` or `dying_in_exchange`, and a start the test holds is scripted with a `Hold` it releases.
- `sniffer_engine::lookups::ScriptedSystem` answers the lookup seam: its script is written per question, `pointing` and `unnamed` for an address's reverse name and `addressing` for a name's addresses, so a pointer question never gets addresses, an address question gets only the addresses of the family it asks for, and a name the script doesn't know answers no result, as the Windows adapter does.
  It records each name it was asked, can take the network offline when a name is asked with `going_offline_on`, and a lookups service that has to stop is scripted with `dying`.

## The checks

Each check is one command anyone can run from the repository's root.

| Check            | Command                                                                     | When                                                |
| ---------------- | --------------------------------------------------------------------------- | --------------------------------------------------- |
| The secret scan  | `git ls-files -z \| xargs -0 betterleaks dir --redact`, with betterleaks 1.10.0 | Before every commit                                 |
| Formatting       | `cargo fmt --all --check`                                                   | Before a commit that changes Rust or a Cargo file   |
| Clippy           | The command below, and the same with the machine's own `--target`           | Before a commit that changes Rust or a Cargo file   |
| Release Clippy   | The loop below, and the same with the machine's own `--target`              | Before a commit that changes Rust or a Cargo file   |
| The tests        | `cargo test --workspace --locked`                                           | Before a commit that changes Rust or a Cargo file   |
| The Windows tests | `cargo test --workspace --locked` on Windows 11 with Npcap                 | Before a merge                                      |
| Coverage         | `cargo llvm-cov --workspace --locked --show-missing-lines`, with cargo-llvm-cov 0.9.1, which lists the lines no test runs | By hand, once per milestone |
| Mutation testing | `cargo mutants --workspace -- --locked` on Windows 11 with Npcap            | By hand, once per milestone                         |
| The audit        | `cargo deny --locked check`, with cargo-deny 0.20.2, for licenses, sources, yanked crates and security advisories | By hand, before each release |

`rustfmt.toml` writes hex digits in upper case, ends lines with Unix newlines and shortens a field set from a same-named variable.

`.gitattributes` keeps every text file on Unix newlines in a checkout and marks the fuzz seeds, the databases and the gzip and recording files as binary.

`.editorconfig` tells an editor the same UTF-8, Unix newlines and final newline, four-space Rust and two-space Markdown, TOML and JSON.

The Windows-only tests never run on macOS or Linux, so `cargo test --workspace --locked` on Windows 11 with Npcap is the step before a merge that runs them.

How to run the benchmark, and when, is under [The benchmark](#the-benchmark).

Anyone can run the same Clippy lints:

```text
cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-msvc -- -D warnings
```

The release lint builds each crate alone, as a release does, with none of the engine's `testing` feature that the app's tests switch on for the whole workspace:

```text
for package in sniffer sniffer-benchmark sniffer-bindings sniffer-engine; do cargo clippy -p "$package" --locked --target x86_64-pc-windows-msvc -- -D warnings; done
```

Without it, code that only tests use passes the workspace run, and the release build fails on it.

The lints themselves are in the repository, so a plain `cargo clippy` and the editor show the same ones.
The panic rules `unwrap_used`, `expect_used`, `panic`, `indexing_slicing` and `string_slice` are in the `[workspace.lints.clippy]` table of `Cargo.toml`, and `clippy.toml` lets tests use them.
The leftover rules `dbg_macro`, `todo`, `unimplemented`, `print_stdout`, `print_stderr`, `exit`, `get_unwrap`, `rc_buffer` and `rc_mutex` are there too, so only a binary or a test that reports by printing says so with an `expect` and its reason.
The rules `allow_attributes_without_reason` and `missing_assert_message` make every `allow` or `expect` say why, and every `assert` outside a test say what failed.
Clippy's `pedantic` group is on as warnings, and four of its lints are allowed, each for a reason:

| Allowed lint               | Why                                                                                                 |
| -------------------------- | --------------------------------------------------------------------------------------------------- |
| `missing_errors_doc`       | Sniffer has no doc comments, so each error type says what can fail                                  |
| `too_many_lines`           | The functions over 100 lines are tables of wording and tests, and splitting a table hides it        |
| `assert_is_empty`          | The replacement needs a type written out, as in `assert_eq!(output, [] as [u8; 0])`, and reads worse |
| `duration_suboptimal_units` | A time since the Unix epoch reads best in seconds, as `Duration::from_secs(1_794_000_000)`         |

`clippy.toml` bans the standard library's UDP sends and TCP connects, since Sniffer's lookups go through WinHTTP and the DNS API and its capture only listens.
`.cargo/config.toml` sets `CLIPPY_CONF_DIR` to the repository's root, so Clippy reads this `clippy.toml` even when a caller points it at another folder.
Npcap's own send functions can't be banned that way, because Windows loads them by name and they are never Rust items, so a test reads the capture's source for them instead.
The `unreachable_pub` rule in `[workspace.lints.rust]` makes every `pub` item that no other crate can reach `pub(crate)`.

Cargo itself refuses a dependency that no target uses, through the `[workspace.lints.cargo]` table in `Cargo.toml`, which every crate inherits.

Every lint below is on as a warning in `Cargo.toml`, and each group says what it keeps out of the code.

- Redundant code: `unused_qualifications`, `unused_trait_names`, `redundant_clone`, `return_and_then`
- Silenced lints: `allow_attributes`
- Ignored results: `let_underscore_drop`, `let_underscore_must_use`, `let_underscore_untyped`
- Number literals: `default_numeric_fallback`
- Unused code: `absolute_paths_not_starting_with_crate`, `elided_lifetimes_in_paths`, `macro_use_extern_crate`, `single_use_lifetimes`, `unused_crate_dependencies`, `unused_import_braces`, `unused_lifetimes`, `unused_macro_rules`
- Hidden text: `non_ascii_idents`, `nonstandard_style`, `disallowed_script_idents`
- Names and style: `derive_partial_eq_without_eq`, `empty_drop`, `empty_enum_variants_with_brackets`, `empty_structs_with_brackets`, `error_impl_error`, `redundant_test_prefix`, `same_name_method`, `single_char_lifetime_names`, `try_err`, `unnecessary_self_imports`, `min_ident_chars`
- Package metadata: `cargo_common_metadata`, `multiple_crate_versions`, `negative_feature_names`, `redundant_feature_names`, `wildcard_dependencies`
- Imports: `absolute_paths`
- Modules and types: `module_name_repetitions`, `unnameable_types`, `inline_modules`, `definition_in_module_root`, `partial_pub_fields`, `missing_copy_implementations`, `missing_debug_implementations`, `multiple_inherent_impl`
- Numbers and conversions: `decimal_literal_representation`, `modulo_arithmetic`, `as_conversions`, `arithmetic_side_effects`
- Ignored errors: `unused_result_ok`, `map_err_ignore`
- Other: `needless_pass_by_ref_mut`, `large_include_file`, `cognitive_complexity`, `iter_over_hash_type`, `collection_is_never_read`, `wildcard_enum_match_arm`, `non_ascii_literal`
- Shadowing: `shadow_reuse`
- Item order: `arbitrary_source_item_ordering`, which `clippy.toml` limits to the order of module items (modules, imports, constants, types and impls, functions) and leaves field, variant and method order alone, since alphabetical order would reorder derived comparisons

These lints from the code-smells list stay off, each for a reason:

| Lint off                          | Why                                                                                                        |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `unused_results`                  | 429 hits, all ignored returns of `insert`, `remove` and `feed`, and a `drop()` on each adds noise only      |
| `integer_division`                | 69 hits, all flooring divisions of unsigned values, where `div_ceil` or `checked_div` would change the result |
| `renamed_function_params`         | 79 hits, since the trait's own names are `buf`, `f`, `ptr` and `args`, which break the whole-word rule      |
| `variant_size_differences`        | One hit, and no boxing satisfies it, because the catalogue is a `const` table                              |
| `field_scoped_visibility_modifiers` | 271 hits, and each fix is accessors for the type or a wider `pub` field, one design call per type        |
| `missing_trait_methods`           | 601 hits, all std `Write`, `Read` and `Iterator` default methods that a forward would only repeat          |
| `redundant_pub_crate`             | It says the opposite of `unreachable_pub`                                                                  |
| `undocumented_unsafe_blocks`      | It asks for a comment, and Sniffer has none                                                                |
| `unsafe_code`                     | The Windows APIs are called through `unsafe`                                                               |

The `multiple_crate_versions` lint lists `syn` as an allowed duplicate in `clippy.toml`, since `strum_macros` asks for `syn` 2 while `serde_derive` and `thiserror-impl` ask for `syn` 3, and Sniffer owns neither crate.

## Fuzzing

Six readers have a fuzz target on macOS or Linux, built with cargo-fuzz 0.13.2 and libFuzzer, which needs nightly and does not run on Windows.
The targets are `datagram` for `crates/engine/src/datagram.rs`, `json` for the JSON reader, `lists` for the format of every list in the catalogue, the page link, the checksum and the gzip step, `dns` for the decoded names and resolution of a DNS answer, `recording` for a recording file and `block` for an address block written as text.
The DNS target stops at the decoded answer because the Windows record-chain walk only builds on Windows.
The `recording` target also fails when the reader and the round trip, which formats a parsed line back and compares it with the line, disagree on a line, so the reader's field-by-field check accepts exactly the lines Sniffer writes.
The targets live in their own workspace at `fuzz/`, so neither `cargo test --workspace` nor a release build compiles them.
Their seeds are built by `fuzz/src/bin/seeds.rs` from the same shapes the existing tests use, with the test addresses only.

Install the tool once:

```text
cargo install cargo-fuzz --version 0.13.2 --locked
```

Rebuild the seeds after a change to their shapes:

```text
cargo run --manifest-path fuzz/Cargo.toml --bin seeds
```

Run one fixed campaign of ten minutes, with `datagram` or any target named above:

```text
cargo +nightly fuzz run datagram --fuzz-dir fuzz -- -max_total_time=600 -timeout=10
```

The run prints its executions and coverage as it goes and writes a crash to `fuzz/artifacts/<target>/`.
Each crash becomes a test in the reader's file and a fix, as the audit says.

## Mutation testing

`cargo mutants --workspace -- --locked` runs on Windows 11 with Npcap by hand once per milestone, so Windows-only code counts too, and every mutant must fail a test.
A mutant that no test on real hardware can kill, such as one that replaces `main`'s exit code with its default, is checked by hand and kept with its reason.

## The benchmark

`cargo run --release -p sniffer-benchmark -- FILE` replays a recording through the engine and prints one table: the floor, the rate of each mode, the most memory each mode holds, the time to its first unit, and the size of `sniffer.exe` beside it.
`FILE` is a recording made with `sniffer record`, and the modes are `floor`, `parse`, `parse and table` and `whole engine`.
The floor reads the input and does nothing, and it counts the recording's lines; every other mode counts its datagrams.
`parse` reads every line through Sniffer's own recording reader, and `parse and table` also records every datagram in the peer table.
Both time the recording's text reader, not the reader of Ethernet frames that a live capture uses.
`whole engine` replays the datagrams through the engine with `Parts::offline`, the recording in place of Npcap, and its rate counts only the time after the engine handled the first datagram, so it is not comparable with `parse`.
It runs the capture service with its subscribers, storage, the line, lookups and lists, with no folder, no network, no lookups, no list downloads and no echoes, and the table says so under its rows.
The session model is left out of `whole engine`, because it needs the numbers of a real analyser report, and the benchmark takes none.
The rates below come from seven release runs of each recording on a Windows 11 laptop with an Intel Core i7-10610U and 8 logical cores, on 2026-11-18 at commit `c44d82fe`.
`whole engine` handled all 322,663 datagrams of a 900-second GTA Online recording at 3,299,576 to 3,666,263 a second, median 3,350,264, with none left behind.
It handled all 377,192 datagrams of a second recording at 3,178,352 to 3,386,091 a second, median 3,337,093, with none left behind.
That rate covers the capture service, its subscribers and the offline services the table names, from the first datagram the engine handled, and leaves out Npcap, the reader of Ethernet frames and the session model.
The file is read once before the table, so every row starts from the same text and the memory column is that mode's own growth.
`whole engine` also parses the recording and builds the replay's buffer of datagrams before it starts measuring, so its most held and its start count only the engine, never the replay's own buffers.
The rate is the units after the first over the time after the start, so the start column carries the setup and the rate carries the throughput.
A recording holds real peers' addresses, so it stays on the PC and never enters the repository; the benchmark's tests build a recording in memory instead.

Run it once per milestone on the same Windows 11 machine, on the same recording file and with nothing else running.
To compare two commits, build each and run the same command on the same file, because the table always describes the build it runs in.
A milestone has regressed when a number is worse than the last milestone's by more than the spread of its runs.
The benchmark waits at most 60 seconds for one step, the load measurement's own deadline, so a stuck replay ends instead of hanging.
The replay waits for room in the capture service's queue, keeping at most 16,382 datagrams ahead of what the engine has handled, half the queue's ceiling of 32,765.
The benchmark fails, with the count, when the engine left any datagram behind, so a replay that overflowed the queue never prints a rate.
