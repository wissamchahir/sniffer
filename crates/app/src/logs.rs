use std::io::Write;

use sniffer_engine::log::LogOnly;
use sniffer_engine::sniffer::Parts;

use crate::command::{
    CommandFailure, FOLLOW_FLAG, Format, Host, Subcommand, chosen_format, options, unwritable,
};
use crate::json::Json;
use crate::wording;

pub(crate) const COMMANDS: &[Subcommand] = &[Subcommand {
    name: "logs",
    text: wording::LOGS_COMMAND,
    run: logs,
}];

fn logs(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, arguments) = chosen_format(arguments)?;
    let is_following = options(&arguments, wording::LOGS_COMMAND.options)?.is_given(FOLLOW_FLAG);
    let Parts { folders, clock, .. } = (host.parts)();
    let log = LogOnly::open(folders, clock);
    if !is_following {
        let held = log
            .read()
            .map_err(|problem| CommandFailure::Unable(wording::log_problem(&problem)))?;
        return output
            .write_all(&shown(format, &held))
            .map_err(|error| unwritable(&error));
    }
    host.listener.listen(&log.doorbell());
    let followed = log.follow(
        &mut |fresh| {
            output.write_all(&shown(format, fresh))?;
            output.flush()
        },
        host.is_interrupted,
    );
    host.listener.stop_listening();
    followed.map_err(|problem| CommandFailure::Unable(wording::log_problem(&problem)))
}

fn shown(format: Format, lines: &[u8]) -> Vec<u8> {
    match format {
        Format::Text => lines.to_vec(),
        Format::Json => {
            let mut shown = Vec::new();
            for line in String::from_utf8_lossy(lines).lines() {
                let (time, event) = line.split_once(' ').unwrap_or((line, ""));
                let json = Json::Object(vec![
                    ("time", Json::text(time)),
                    ("event", Json::text(event)),
                ]);
                let _ = writeln!(shown, "{json}");
            }
            shown
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use sniffer_engine::capture::CaptureEvent;
    use sniffer_engine::datagram::Datagram;
    use sniffer_engine::folders::FolderError;
    use sniffer_engine::log::{LOG_CEILING, LOG_FILE};
    use sniffer_engine::message::Message;
    use sniffer_engine::sniffer::Parts;
    use sniffer_engine::test_support::{Opening, Scratch, TestCapture, wi_fi};

    use crate::test_support::CLASSED_PEERS;
    use crate::test_support::{Listens, Moment, Outcome, run_creating, run_creating_with};

    fn parts_of(
        scratch: &Scratch,
        events: Vec<CaptureEvent>,
    ) -> impl Fn() -> Parts + Send + 'static {
        let folders = scratch.folders();
        move || {
            crate::test_support::stepped()
                .watching(sniffer_engine::network::ScriptedNetwork::offline())
                .capturing(TestCapture::with(
                    vec![wi_fi()],
                    Opening::Delivers(events.clone()),
                ))
                .with_folders(Ok(folders.clone()))
                .parts()
        }
    }

    fn run(scratch: &Scratch, arguments: &[&str], events: Vec<CaptureEvent>) -> Outcome {
        run_creating(
            arguments,
            parts_of(scratch, events),
            "",
            crate::recording::create,
        )
    }

    fn entries(log: &str) -> Vec<&str> {
        log.lines()
            .filter_map(|line| line.split_once(' ').map(|(_, entry)| entry))
            .collect()
    }

    #[test]
    fn logs_a_captures_start_and_stop_without_an_address_and_keeps_under_its_ceiling() {
        let scratch = Scratch::new();
        let peer = CLASSED_PEERS[4];
        let heard = vec![CaptureEvent::Datagram(Datagram::sample(peer.into()))];
        let watched = run(&scratch, &["watch", "--for", "1"], heard.clone());
        assert_eq!(watched.code, 0, "{}", watched.errors);
        assert!(
            watched.output.contains(&peer.to_string()),
            "{}",
            watched.output
        );
        let logged = run(&scratch, &["logs"], Vec::new());
        assert_eq!((logged.code, logged.errors.as_str()), (0, ""));
        let shown = entries(&logged.output);
        for entry in [
            "service capturing started",
            "service storage started",
            "capture 1 started",
            "capture 1 closed",
            "service capturing stopped",
            "service storage stopped",
        ] {
            assert!(shown.contains(&entry), "{entry}\n{}", logged.output);
        }
        let started = shown.iter().position(|entry| *entry == "capture 1 started");
        let closed = shown.iter().position(|entry| *entry == "capture 1 closed");
        assert!(started < closed, "{}", logged.output);
        for kept in [
            peer.to_string(),
            sniffer_engine::test_support::THIS_COMPUTER.to_string(),
            "NPF_".to_owned(),
        ] {
            assert!(!logged.output.contains(&kept), "{kept}\n{}", logged.output);
        }
        let path = scratch.folders().local().join(LOG_FILE);
        let mut grown = fs::read_to_string(&path).expect("the log is read");
        let filler = format!("{} filler\n", "0".repeat(40));
        while u64::try_from(grown.len()).expect("fits") <= LOG_CEILING - 10 {
            grown.push_str(&filler);
        }
        fs::write(&path, &grown).expect("the log is filled");
        let grown_watch = run(&scratch, &["watch", "--for", "1"], heard);
        assert_eq!(grown_watch.code, 0, "{}", grown_watch.errors);
        let kept = fs::read_to_string(&path).expect("the log is read");
        assert!(u64::try_from(kept.len()).expect("fits") <= LOG_CEILING / 2 + 4_096);
        assert!(kept.starts_with(&filler));
        let kept_entries = entries(&kept);
        for entry in ["capture 1 started", "capture 1 closed"] {
            let count = kept_entries.iter().filter(|line| **line == entry).count();
            assert_eq!(count, 1, "{entry}: only the second capture's line is kept");
        }
    }

    #[test]
    fn listens_for_ctrl_c_only_while_it_follows() {
        let scratch = Scratch::new();
        let parts = parts_of(&scratch, Vec::new());
        let listens = Listens::default();
        let is_interrupted = || true;
        let host = crate::test_support::host()
            .assembling(&parts)
            .interrupted_by(&is_interrupted)
            .listening_to(&listens);
        let given =
            |words: &[&str]| -> Vec<String> { words.iter().map(|&word| word.to_owned()).collect() };
        let (mut output, mut errors) = (Vec::new(), Vec::new());
        let read = crate::command::run(&given(&["logs"]), &mut output, &mut errors, &host);
        assert_eq!(read, 0, "{}", String::from_utf8_lossy(&errors));
        assert_eq!(listens.moments(), []);
        let followed = crate::command::run(
            &given(&["logs", "--follow"]),
            &mut output,
            &mut errors,
            &host,
        );
        assert_eq!(followed, 0, "{}", String::from_utf8_lossy(&errors));
        assert_eq!(listens.moments(), [Moment::Listening, Moment::Stopped]);
    }

    #[test]
    fn follows_lines_written_after_it_starts_until_interrupted() {
        let scratch = Scratch::new();
        let path = scratch.folders().local().join(LOG_FILE);
        fs::create_dir_all(scratch.folders().local()).expect("the folder is made");
        fs::write(&path, "2026-11-16T10:00:00Z capture 1 started\n").expect("written");
        let looks = AtomicUsize::new(0);
        let written = path.clone();
        let followed = run_creating_with(
            &["logs", "--follow"],
            parts_of(&scratch, Vec::new()),
            "",
            crate::recording::create,
            move || {
                let look = looks.fetch_add(1, Ordering::SeqCst);
                if look == 0 {
                    let mut text = fs::read_to_string(&written).expect("read");
                    text.push_str("2026-11-16T10:00:01Z capture 1 closed\n");
                    fs::write(&written, text).expect("a line is added");
                }
                look > 0
            },
        );
        assert_eq!(
            (
                followed.code,
                followed.output.as_str(),
                followed.errors.as_str()
            ),
            (
                0,
                "2026-11-16T10:00:00Z capture 1 started\n2026-11-16T10:00:01Z capture 1 closed\n",
                ""
            )
        );
        let printed = run(&scratch, &["logs", "--json"], Vec::new());
        assert_eq!(
            (
                printed.code,
                printed.output.as_str(),
                printed.errors.as_str()
            ),
            (
                0,
                "{\"time\":\"2026-11-16T10:00:00Z\",\"event\":\"capture 1 started\"}\n{\"time\":\"2026-11-16T10:00:01Z\",\"event\":\"capture 1 closed\"}\n",
                ""
            )
        );
        crate::command::tests::reference::assert_documented("logs", &printed.output);
    }

    #[test]
    fn refuses_anything_but_one_follow() {
        let scratch = Scratch::new();
        for (arguments, problem) in [
            (&["logs", "--tail"][..], "Unknown option --tail."),
            (
                &["logs", "--follow", "--follow"][..],
                "--follow is given twice.",
            ),
            (&["logs", "--follow", "now"][..], "Unknown option now."),
        ] {
            let refused = run(&scratch, arguments, Vec::new());
            assert_eq!(refused.code, 2, "{arguments:?}");
            assert_eq!(
                refused.errors,
                format!("{problem}\nUsage: sniffer logs [--follow] [--json]\n"),
                "{arguments:?}"
            );
        }
    }

    #[test]
    fn says_why_it_cant_read_the_log() {
        let unfound = run_creating(
            &["logs"],
            || {
                crate::test_support::stepped()
                    .with_folders(Err(FolderError::Windows(Message::new(
                        "Element not found.",
                    ))))
                    .parts()
            },
            "",
            crate::recording::create,
        );
        assert_eq!(unfound.code, 1);
        assert_eq!(
            unfound.errors,
            "Sniffer couldn't find your AppData folders: Element not found.\n"
        );
        let scratch = Scratch::new();
        fs::create_dir_all(scratch.folders().local().join(LOG_FILE))
            .expect("a folder in its place");
        let unread = run(&scratch, &["logs", "--follow"], Vec::new());
        assert_eq!(unread.code, 1);
        assert!(
            unread.errors.starts_with("Sniffer couldn't read its log: "),
            "{}",
            unread.errors
        );
    }
}
