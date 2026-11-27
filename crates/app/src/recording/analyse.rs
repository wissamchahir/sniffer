use std::ffi::OsStr;
use std::fmt::Display;
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::time::Duration;

use sniffer_engine::VariantArray as _;
use sniffer_engine::analysis::{self, Ending, Facts, LobbyStretch, Pause, Series};
use sniffer_engine::datagram::Direction;
use sniffer_engine::export::owner_key;
use sniffer_engine::location::Locations;
use sniffer_engine::recording::RunStatistics;
use sniffer_engine::session::{Numbers, Refusal};
use sniffer_engine::storage::{Policy, SaveFailure, SavedFile};

use crate::command::{CommandFailure, Host, SAVE_FLAG, chosen_format, options, print};
use crate::json::Json;
use crate::wording;

pub(super) fn analyse(
    arguments: &[String],
    output: &mut dyn Write,
    _host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    let (path, rest) = super::first_path(&remaining_arguments, wording::NO_RECORDING_TO_ANALYSE)?;
    let options = options(rest, wording::ANALYSE_COMMAND.options)?;
    let file = File::open(path).map_err(|error| unanalysable(path, &error))?;
    let name = Path::new(path)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or(path);
    let locations = Locations::built_in();
    let facts = analysis::gather(io::BufReader::new(file), name, &|address| {
        locations.locate(address)
    })
    .map_err(|error| unanalysable(path, &wording::read_error(&error)))?;
    let numbers = wording::numbers(&facts);
    let lobbies = read_lobbies(path, &facts, &numbers)?;
    let report = format!(
        "{}{}",
        wording::report(&facts),
        wording::lobbies(&facts, &lobbies)
    );
    print(
        output,
        format,
        || format!("{report}\n{numbers}"),
        || facts_json(&facts, &lobbies, &report, &numbers),
    )?;
    save_if_asked(options.get(SAVE_FLAG), &lobbies, &numbers)
}

fn unanalysable(path: &str, reason: &dyn Display) -> CommandFailure {
    CommandFailure::Unable(wording::unanalysable(path, reason))
}

fn read_lobbies(
    path: &str,
    facts: &Facts,
    numbers: &str,
) -> Result<Result<Vec<LobbyStretch>, Refusal>, CommandFailure> {
    match Numbers::read(numbers) {
        Ok(measured) => {
            let again = File::open(path).map_err(|error| unanalysable(path, &error))?;
            Ok(Ok(analysis::lobbies(
                facts,
                measured,
                io::BufReader::new(again),
            )
            .map_err(|error| {
                unanalysable(path, &wording::read_error(&error))
            })?))
        }
        Err(refused) => Ok(Err(refused)),
    }
}

fn save_if_asked(
    asked: Option<&str>,
    lobbies: &Result<Vec<LobbyStretch>, Refusal>,
    numbers: &str,
) -> Result<(), CommandFailure> {
    let Some(saved) = asked else {
        return Ok(());
    };
    if let Err(refused) = lobbies {
        return Err(CommandFailure::Unable(wording::unusable_numbers(
            saved, refused,
        )));
    }
    save_numbers(saved, numbers)
        .map_err(|failure| CommandFailure::Unable(wording::numbers_unsaved(saved, &failure)))
}

fn ending_word(ending: Ending) -> &'static str {
    match ending {
        Ending::Ended => "ended",
        Ending::Cut => "cut",
        Ending::Unended => "unended",
    }
}

fn peer_json(series: &Series) -> Json {
    let mut members = vec![
        ("address", Json::address(series.address)),
        (
            "country",
            Json::optional(series.location.country.as_ref(), |country| {
                Json::text(&country.code)
            }),
        ),
        (
            "network_number",
            Json::optional(series.location.network.as_ref(), |network| {
                Json::Number(u64::from(network.number.number()))
            }),
        ),
        (
            "network_name",
            Json::optional(series.location.network.as_ref(), |network| {
                Json::text(&network.name)
            }),
        ),
        ("owner", Json::text(owner_key(series.owner))),
    ];
    for &direction in Direction::VARIANTS {
        let one_way = series.one_way(direction);
        let (packets, bytes) = match direction {
            Direction::Sent => ("sent_packets", "sent_bytes"),
            Direction::Received => ("received_packets", "received_bytes"),
        };
        members.push((packets, Json::count(one_way.packets)));
        members.push((bytes, Json::Number(one_way.bytes)));
    }
    Json::Object(members)
}

fn lobby_json(stretch: &LobbyStretch, start: u64) -> Json {
    Json::Object(vec![
        ("since_seconds", seconds_since(start, stretch.since)),
        ("players", Json::count(stretch.players)),
        (
            "typed_counts",
            Json::list(&stretch.typed, |typed| {
                Json::Object(vec![
                    ("at_seconds", seconds_since(start, typed.at)),
                    ("typed", Json::count(typed.typed)),
                    ("players", Json::optional(typed.players, Json::count)),
                    ("no_direct_link", Json::count(typed.no_direct_link)),
                ])
            }),
        ),
    ])
}

fn kernel_json(statistics: RunStatistics) -> Json {
    Json::Object(vec![
        ("run", Json::Written(statistics.run.to_string())),
        ("received", Json::count(statistics.statistics.received)),
        ("dropped", Json::count(statistics.statistics.dropped)),
    ])
}

fn pause_json(pause: &Pause, start: u64) -> Json {
    Json::Object(vec![
        ("at_seconds", seconds_since(start, pause.start)),
        (
            "length_seconds",
            Json::Seconds(Duration::from_micros(pause.length)),
        ),
    ])
}

fn note_json(time: u64, note: &str, start: u64) -> Json {
    Json::Object(vec![
        ("at_seconds", seconds_since(start, time)),
        ("text", Json::text(note)),
    ])
}

fn seconds_since(start: u64, time: u64) -> Json {
    Json::Seconds(Duration::from_micros(time.saturating_sub(start)))
}

fn facts_json(
    facts: &Facts,
    lobbies: &Result<Vec<LobbyStretch>, Refusal>,
    report: &str,
    numbers: &str,
) -> Json {
    let start = facts.extent.map_or_default(|extent| extent.first);
    Json::Object(vec![
        ("recording", Json::optional(facts.name.text(), Json::text)),
        (
            "observed_seconds",
            Json::Seconds(Duration::from_micros(facts.observed)),
        ),
        ("runs", Json::count(facts.runs.len())),
        ("packets", Json::Number(facts.packets)),
        ("ending", Json::text(ending_word(facts.ending))),
        ("kernel", Json::list(facts.kernel_statistics(), kernel_json)),
        (
            "pauses",
            Json::list(&facts.pauses, |pause| pause_json(pause, start)),
        ),
        (
            "notes",
            Json::list(&facts.notes, |(time, note)| note_json(*time, note, start)),
        ),
        ("peers", Json::list(&facts.series, peer_json)),
        (
            "lobbies",
            Json::optional(lobbies.as_ref().ok(), |stretches| {
                Json::list(stretches, |stretch| lobby_json(stretch, start))
            }),
        ),
        ("report", Json::text(report)),
        ("numbers", Json::text(numbers)),
    ])
}

fn save_numbers(saved: &str, numbers: &str) -> Result<(), SaveFailure> {
    SavedFile::at(Path::new(saved), Policy::KeepExisting).save(numbers.as_bytes())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use sniffer_engine::export;
    use sniffer_engine::recording::first_line;
    use sniffer_engine::session::Measured;
    use sniffer_engine::testing::Scratch;

    use crate::command::tests::reference;
    use crate::session;
    use crate::testing::{Recording, run_without_engine};

    fn evening() -> String {
        format!(
            "{}\n\
             1793999000.000000 started 1 mobile-hotspot 192.168.137.0/24 {{3C5D6B5A}}\n\
             1793999001.000000 note home\n\
             1793999001.100000 sent 192.168.137.23:6672 81.2.0.1:6672 60 - 128 0 0 -\n\
             1793999001.200000 received 192.168.137.23:6672 81.2.0.1:6672 60 - 58 0 0 D\n\
             1793999002.000000 closed 1\n\
             1793999002.000000 ended\n",
            first_line()
        )
    }

    #[test]
    fn prints_the_report_of_a_recording_with_its_numbers() {
        let recording = Recording::new();
        fs::write(&recording.file, evening()).expect("the recording is written");
        let outcome = run_without_engine(&["analyse", recording.path()]);
        assert_eq!((outcome.code, outcome.errors.as_str()), (0, ""));
        let name = recording
            .file
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        assert!(outcome.output.starts_with(&format!("# Recording {name}\n")));
        assert!(outcome.output.contains("### Peer 1: 81.2.0.1, "));
        let section = outcome
            .output
            .find("## Session numbers\n")
            .and_then(|start| outcome.output.get(start..))
            .unwrap_or_default()
            .to_owned();
        assert!(section.starts_with(&format!(
            "## Session numbers\n\n- Recording: {name}, 2.000000 s, 2 packets\n"
        )));
        assert!(section.contains(
            "\n- Sends before an answer: 1 packets, from 1 peers outside the companies that answered the console, the most packets the console sent one of them before its first answer\n"
        ));
        assert!(outcome.output.ends_with(&section));
        assert!(!section.contains("81.2.0.1"));
        let json = run_without_engine(&["analyse", recording.path(), "--json"]);
        assert_eq!((json.code, json.errors.as_str()), (0, ""));
        let report = outcome.output.strip_suffix(&section).unwrap_or_default();
        let trimmed_report = report.strip_suffix('\n').unwrap_or_default();
        for part in [
            format!("{{\"recording\":{},", export::json_text(&name)),
            "\"observed_seconds\":2,\"runs\":1,\"packets\":2,\"ending\":\"ended\",\"kernel\":[],\"pauses\":[],\"notes\":[{\"at_seconds\":1,\"text\":\"home\"}],".to_owned(),
            "\"peers\":[{\"address\":\"81.2.0.1\",\"country\":\"RU\",\"network_number\":12389,\"network_name\":\"PJSC Rostelecom\",\"owner\":\"unlisted\",\"sent_packets\":1,\"sent_bytes\":60,\"received_packets\":1,\"received_bytes\":60}],".to_owned(),
            format!("\"report\":{},", export::json_text(trimmed_report)),
            format!("\"numbers\":{}}}\n", export::json_text(&section)),
        ] {
            assert!(json.output.contains(&part), "{part}\n{}", json.output);
        }
        reference::assert_documented("analyse", &json.output);
    }

    fn line(milliseconds: u64, rest: &str) -> String {
        format!(
            "{}.{:06} {rest}\n",
            1_793_999_000_u64.saturating_add(milliseconds.div_euclid(1000)),
            milliseconds.rem_euclid(1000).saturating_mul(1000)
        )
    }

    fn packet(milliseconds: u64, direction: &str, remote: &str, port: u16, bytes: u16) -> String {
        line(
            milliseconds,
            &format!("{direction} 192.168.137.23:6672 {remote}:{port} {bytes} - 128 0 0 -"),
        )
    }

    fn lobby_evening() -> String {
        let relay =
            |milliseconds, direction| packet(milliseconds, direction, "162.254.193.1", 61_456, 80);
        let mut lines = vec![
            line(1000, "note home"),
            packet(1100, "received", "81.2.0.9", 6672, 60),
            packet(1200, "received", "81.2.0.9", 6672, 60),
            relay(2000, "sent"),
            relay(2100, "received"),
            relay(2200, "sent"),
            line(4000, "note joining"),
            line(5000, "note playing"),
            relay(5100, "sent"),
            relay(5300, "received"),
            relay(5600, "sent"),
            line(30_000, "note count 2"),
        ];
        let lobbies = [
            (["81.2.0.1", "81.2.0.2"], 5_000, 10_000, 25_000),
            (["81.2.0.3", "81.2.0.4"], 13_000, 40_000, 55_000),
        ];
        for (players, start, stop, goodbye) in lobbies {
            for player in players {
                for moment in (start..=stop).step_by(500) {
                    lines.push(packet(moment, "sent", player, 6672, 120));
                    lines.push(packet(moment, "received", player, 6672, 120));
                }
                lines.push(packet(goodbye, "received", player, 6672, 67));
                lines.push(packet(goodbye.saturating_add(10), "sent", player, 6672, 67));
            }
        }
        lines.sort();
        format!(
            "{}\n{}{}{}{}",
            first_line(),
            line(0, "started 1 mobile-hotspot 192.168.137.0/24 {3C5D6B5A}"),
            lines.concat(),
            line(56_000, "closed 1"),
            line(56_000, "ended")
        )
    }

    fn left_lobby() -> String {
        let mut lines = Vec::new();
        for (player, last) in [
            ("81.2.0.1", 10_000),
            ("81.2.0.2", 10_000),
            ("81.2.0.3", 40_000),
        ] {
            for moment in (1_000..=last).step_by(500) {
                lines.push(packet(moment, "sent", player, 6672, 120));
                lines.push(packet(
                    moment.saturating_add(20),
                    "received",
                    player,
                    6672,
                    120,
                ));
            }
        }
        for player in ["81.2.0.1", "81.2.0.2"] {
            lines.push(packet(25_000, "received", player, 6672, 67));
            lines.push(packet(25_010, "sent", player, 6672, 67));
        }
        lines.sort();
        format!(
            "{}\n{}{}{}{}",
            first_line(),
            line(0, "started 1 mobile-hotspot 192.168.137.0/24 {3C5D6B5A}"),
            lines.concat(),
            line(41_000, "closed 1"),
            line(41_000, "ended")
        )
    }

    #[test]
    fn saves_numbers_watch_runs_from_a_recording_with_no_notes() {
        let recording = Recording::new();
        fs::write(&recording.file, left_lobby()).expect("the recording is written");
        let numbers = Recording::new();
        let outcome = run_without_engine(&["analyse", recording.path(), "--save", numbers.path()]);
        assert_eq!((outcome.code, outcome.errors.as_str()), (0, ""));
        let saved = fs::read_to_string(&numbers.file).expect("the numbers");
        assert!(outcome.output.ends_with(&saved));
        let measured = session::measured(numbers.path()).expect("watch runs the numbers");
        assert_eq!(
            (
                measured.goodbye_size().amount(),
                measured.sends_before_answer().map(Measured::amount),
                measured.relay_stream()
            ),
            (67, Some(1), None)
        );
    }

    #[test]
    fn refuses_to_save_numbers_watch_could_not_run() {
        let recording = Recording::new();
        fs::write(&recording.file, evening()).expect("the recording is written");
        let numbers = Recording::new();
        let outcome = run_without_engine(&["analyse", recording.path(), "--save", numbers.path()]);
        assert_eq!(
            (outcome.code, outcome.errors),
            (
                1,
                format!(
                    "Sniffer didn't save the numbers to {}, because sniffer watch --numbers couldn't run them: Goodbye size was not measured: no one size is the packet the console sent most players after their longest silence. Record a session in which players leave the lobby, and then analyse that recording.\n",
                    numbers.path()
                )
            )
        );
        assert!(outcome.output.contains("\n## Session numbers\n"));
        assert!(!numbers.file.exists());
        assert_eq!(part_files(&numbers), Vec::<String>::new());
    }

    #[test]
    fn counts_each_lobby_and_puts_a_typed_count_beside_its_own() {
        let recording = Recording::new();
        fs::write(&recording.file, lobby_evening()).expect("the recording is written");
        let outcome = run_without_engine(&["analyse", recording.path()]);
        assert_eq!((outcome.code, outcome.errors.as_str()), (0, ""));
        assert!(
            outcome.output.contains(
                "\n## Lobbies\n\n- Lobby since 5.000000 s, 2 players\n- Lobby since 13.000000 s, 2 players\n  - At 30.000000 s you counted 2, and Sniffer 2\n\n## Session numbers\n"
            ),
            "{}",
            outcome.output
        );
        let json = run_without_engine(&["analyse", recording.path(), "--json"]);
        assert_eq!((json.code, json.errors.as_str()), (0, ""));
        assert!(
            json.output.contains(
                "\"lobbies\":[{\"since_seconds\":5,\"players\":2,\"typed_counts\":[]},{\"since_seconds\":13,\"players\":2,\"typed_counts\":[{\"at_seconds\":30,\"typed\":2,\"players\":2,\"no_direct_link\":0}]}],"
            ),
            "{}",
            json.output
        );
        reference::assert_documented("analyse", &json.output);
    }

    #[test]
    fn says_why_it_counted_no_lobby() {
        let recording = Recording::new();
        fs::write(&recording.file, evening()).expect("the recording is written");
        let outcome = run_without_engine(&["analyse", recording.path()]);
        assert!(
            outcome.output.contains(
                "\n## Lobbies\n\n- Not counted because the session numbers can't run: Goodbye size was not measured: "
            ),
            "{}",
            outcome.output
        );
        let json = run_without_engine(&["analyse", recording.path(), "--json"]);
        assert!(json.output.contains("\"lobbies\":null,"), "{}", json.output);
    }

    #[test]
    fn names_each_pause_in_its_json() {
        let recording = Recording::new();
        let paused = evening().replace(
            "1793999002.000000 closed 1\n1793999002.000000 ended\n",
            "1793999002.000000 paused 1\n\
             1793999022.300000 resumed 2 mobile-hotspot 192.168.137.0/24 {3C5D6B5A}\n\
             1793999023.000000 closed 2\n1793999023.000000 ended\n",
        );
        fs::write(&recording.file, paused).expect("the recording is written");
        let json = run_without_engine(&["analyse", recording.path(), "--json"]);
        assert_eq!((json.code, json.errors.as_str()), (0, ""));
        assert!(
            json.output
                .contains("\"pauses\":[{\"at_seconds\":2,\"length_seconds\":20.3}],"),
            "{}",
            json.output
        );
        let text = run_without_engine(&["analyse", recording.path()]);
        assert!(
            text.output
                .contains("- Paused from 2.000000 s for 20.300000 s\n"),
            "{}",
            text.output
        );
    }

    #[test]
    fn names_the_kernel_statistics_of_each_run_in_its_json() {
        let recording = Recording::new();
        let counted = evening().replace(
            "1793999002.000000 closed 1\n",
            "1793999001.500000 statistics 1 500 0\n\
             1793999001.800000 statistics 1 530 2\n\
             1793999002.000000 closed 1\n",
        );
        fs::write(&recording.file, counted).expect("the recording is written");
        let json = run_without_engine(&["analyse", recording.path(), "--json"]);
        assert_eq!((json.code, json.errors.as_str()), (0, ""));
        assert!(
            json.output
                .contains("\"kernel\":[{\"run\":1,\"received\":530,\"dropped\":2}],"),
            "{}",
            json.output
        );
        let text = run_without_engine(&["analyse", recording.path()]);
        assert!(
            text.output
                .contains("- Kernel, run 1: 530 packets received, 2 dropped\n"),
            "{}",
            text.output
        );
    }

    #[test]
    fn names_how_a_recording_ended_in_its_json() {
        let recording = Recording::new();
        let unended = evening().replace("1793999002.000000 ended\n", "");
        let cut = format!("{unended}1793999003.000000 sent 192.168.137.23:6672 81.2.0.1:6672 6");
        for (text, ending) in [(evening(), "ended"), (unended, "unended"), (cut, "cut")] {
            fs::write(&recording.file, text).expect("the recording is written");
            let json = run_without_engine(&["analyse", recording.path(), "--json"]);
            assert_eq!((json.code, json.errors.as_str()), (0, ""));
            assert!(
                json.output.contains(&format!("\"ending\":\"{ending}\",")),
                "{ending}\n{}",
                json.output
            );
        }
    }

    #[test]
    fn says_why_it_could_not_analyse_a_file() {
        let recording = Recording::new();
        let missing = run_without_engine(&["analyse", recording.path()]);
        assert_eq!(missing.code, 1);
        assert!(
            missing
                .errors
                .starts_with(&format!("Sniffer couldn't analyse {}: ", recording.path()))
        );
        fs::write(&recording.file, "Date,Time\n").expect("the file is written");
        let other = run_without_engine(&["analyse", recording.path()]);
        assert_eq!(
            (other.code, other.errors),
            (
                1,
                format!(
                    "Sniffer couldn't analyse {}: This file isn't a Sniffer recording.\n",
                    recording.path()
                )
            )
        );
        fs::write(&recording.file, left_lobby()).expect("the recording is written");
        let taken = run_without_engine(&["analyse", recording.path(), "--save", recording.path()]);
        assert_eq!(taken.code, 1);
        assert!(taken.errors.starts_with(&format!(
            "Sniffer couldn't save the numbers to {}: ",
            recording.path()
        )));
        assert_eq!(
            fs::read_to_string(&recording.file).expect("the recording"),
            left_lobby()
        );
        let usage = run_without_engine(&["analyse"]);
        assert_eq!(usage.code, 2);
        assert!(
            usage
                .errors
                .starts_with("analyse takes one recording to read.\nUsage: sniffer analyse FILE")
        );
    }

    #[test]
    fn refuses_a_recording_one_version_newer_and_leaves_its_bytes() {
        let recording = Recording::new();
        let known: u64 = first_line()
            .rsplit(' ')
            .next()
            .and_then(|number| number.parse().ok())
            .expect("a version");
        let text = evening().replacen(
            &first_line(),
            &format!("sniffer-recording {}", known + 1),
            1,
        );
        fs::write(&recording.file, &text).expect("the recording is written");
        let outcome = run_without_engine(&["analyse", recording.path()]);
        assert_eq!(
            (outcome.code, outcome.output.as_str(), outcome.errors),
            (
                1,
                "",
                format!(
                    "Sniffer couldn't analyse {}: This recording is in version {}, and this Sniffer reads up to version {known}.\n",
                    recording.path(),
                    known + 1
                )
            )
        );
        assert_eq!(
            fs::read_to_string(&recording.file).expect("the recording"),
            text
        );
    }

    #[test]
    fn says_when_a_run_line_names_another_run() {
        let recording = Recording::new();
        fs::write(&recording.file, evening().replace("closed 1", "closed 2"))
            .expect("the recording is written");
        let wrong_run = run_without_engine(&["analyse", recording.path()]);
        assert_eq!(
            (wrong_run.code, wrong_run.errors),
            (
                1,
                format!(
                    "Sniffer couldn't analyse {}: The recording names run 2 while run 1 is open.\n",
                    recording.path()
                )
            )
        );
        fs::write(
            &recording.file,
            format!("{}\n1793999000.000000 closed 1\n", first_line()),
        )
        .expect("the recording is written");
        let no_run = run_without_engine(&["analyse", recording.path()]);
        assert_eq!(
            (no_run.code, no_run.errors),
            (
                1,
                format!(
                    "Sniffer couldn't analyse {}: The recording names run 1 while no run is open.\n",
                    recording.path()
                )
            )
        );
    }

    fn part_files(numbers: &Recording) -> Vec<String> {
        let path = Path::new(numbers.path());
        let folder = path.parent().expect("a folder");
        let prefix = format!(
            "{}.part",
            path.file_name().expect("a name").to_string_lossy()
        );
        let mut parts: Vec<String> = fs::read_dir(folder)
            .expect("the folder")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(&prefix))
            .collect();
        parts.sort();
        parts
    }

    #[test]
    fn saves_after_a_crashed_run_and_sweeps_its_parts() {
        let recording = Recording::new();
        fs::write(&recording.file, left_lobby()).expect("the recording is written");
        let numbers = Recording::new();
        fs::write(format!("{}.part.4242-0", numbers.path()), "half").expect("an old part");
        let outcome = run_without_engine(&["analyse", recording.path(), "--save", numbers.path()]);
        assert_eq!((outcome.code, outcome.errors.as_str()), (0, ""));
        assert!(
            fs::read_to_string(&numbers.file)
                .expect("the numbers")
                .starts_with("## Session numbers\n")
        );
        assert_eq!(part_files(&numbers), Vec::<String>::new());
    }

    #[test]
    fn refuses_a_target_that_names_a_folder() {
        let recording = Recording::new();
        fs::write(&recording.file, left_lobby()).expect("the recording is written");
        let folder = Scratch::new();
        let path = folder.path().to_str().expect("a path in text");
        let outcome = run_without_engine(&["analyse", recording.path(), "--save", path]);
        assert_eq!(
            (outcome.code, outcome.errors),
            (
                1,
                format!(
                    "Sniffer couldn't save the numbers to {path}: the file already exists, so name a file that doesn't exist yet\n"
                )
            )
        );
    }

    #[test]
    fn refuses_a_target_that_exists_and_keeps_its_bytes() {
        let recording = Recording::new();
        fs::write(&recording.file, left_lobby()).expect("the recording is written");
        let numbers = Recording::new();
        fs::write(&numbers.file, "my own numbers").expect("an existing file");
        let outcome = run_without_engine(&["analyse", recording.path(), "--save", numbers.path()]);
        assert_eq!(
            (outcome.code, outcome.errors),
            (
                1,
                format!(
                    "Sniffer couldn't save the numbers to {}: the file already exists, so name a file that doesn't exist yet\n",
                    numbers.path()
                )
            )
        );
        assert_eq!(
            fs::read_to_string(&numbers.file).expect("the existing file"),
            "my own numbers"
        );
        assert_eq!(part_files(&numbers), Vec::<String>::new());
    }
}
