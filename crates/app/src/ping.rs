use std::io::Write;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::time::Duration;

use sniffer_engine::ping::{DEFAULT_COUNT, DEFAULT_TIMEOUT, NotOneHost, PingRequest};
use sniffer_engine::storage::{PeerHistory, PeerNotes, Query};

use crate::command::{
    COUNT_FLAG, CommandFailure, Host, Options, PEER_FLAG, Subcommand, TIMEOUT_FLAG, flags, options,
    positional, unwritable, with_pinging, with_storage,
};
use crate::storage::{address, histories};
use crate::wording;

pub(crate) const COMMANDS: &[Subcommand] = &[Subcommand {
    name: "ping",
    usage: wording::PING_USAGE,
    summary: wording::PING_SUMMARY,
    options: wording::PING_OPTIONS,
    examples: wording::PING_EXAMPLES,
    run: ping,
}];

pub(crate) fn echo_address(given: &str) -> Result<IpAddr, CommandFailure> {
    given
        .parse()
        .map_err(|_| CommandFailure::Usage(wording::not_an_echo_address(given)))
}

fn count(options: &Options<'_>) -> Result<u32, CommandFailure> {
    options.get(COUNT_FLAG).map_or(Ok(DEFAULT_COUNT), |given| {
        given
            .parse::<NonZeroU32>()
            .map(NonZeroU32::get)
            .map_err(|_| CommandFailure::Usage(wording::not_a_count(given)))
    })
}

pub(crate) fn timeout(options: &Options<'_>) -> Result<Duration, CommandFailure> {
    options
        .get(TIMEOUT_FLAG)
        .map_or(Ok(DEFAULT_TIMEOUT), |given| {
            given
                .parse::<NonZeroU32>()
                .map(|milliseconds| Duration::from_millis(u64::from(milliseconds.get())))
                .map_err(|_| CommandFailure::Usage(wording::not_a_timeout(given)))
        })
}

pub(crate) fn not_one_host(refused: NotOneHost) -> CommandFailure {
    CommandFailure::Usage(wording::not_one_host(refused.0))
}

struct Listed {
    found: PeerHistory,
    notes: PeerNotes,
}

fn listed(peer: IpAddr, host: &Host<'_>) -> Result<Listed, CommandFailure> {
    with_storage(host, |storage| {
        let notes = storage
            .notes(peer)
            .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))?;
        let found = histories(storage, Query::Peer(peer))?
            .pop()
            .ok_or_else(|| CommandFailure::Usage(wording::not_a_listed_peer(peer)))?;
        Ok(Listed { found, notes })
    })
}

fn peer_lines(listed: &Listed) -> Vec<String> {
    let [label, ..] = wording::peer_notes(&listed.notes);
    let mut lines = Vec::new();
    if listed.notes.label.is_some() {
        lines.push(label);
    }
    lines.push(wording::peer_summary(&listed.found));
    lines
}

fn request(target: IpAddr, options: &Options<'_>) -> Result<PingRequest, CommandFailure> {
    Ok(PingRequest {
        target,
        count: count(options)?,
        timeout: timeout(options)?,
    })
}

fn ping(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let Some((given, rest)) = positional(arguments) else {
        return ping_peer(arguments, output, host);
    };
    let target = echo_address(given)?;
    let options = options(rest, &[COUNT_FLAG, TIMEOUT_FLAG])?;
    send(request(target, &options)?, None, output, host)
}

fn ping_peer(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &flags(wording::PING_OPTIONS))?;
    if options.get(PEER_FLAG).is_none() {
        return Err(CommandFailure::Usage(wording::PING_ARGUMENTS.to_owned()));
    }
    let peer = address(&options)?;
    let request = request(peer, &options)?;
    let listed = listed(peer, host)?;
    send(request, Some(&listed), output, host)
}

fn send(
    request: PingRequest,
    listed: Option<&Listed>,
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let PingRequest {
        target,
        count,
        timeout,
    } = request;
    with_pinging(host, |pinging| {
        let mut run = pinging.ping(request).map_err(not_one_host)?;
        let heading = if listed.is_some() {
            wording::pinging_peer(target, count, timeout)
        } else {
            wording::pinging(target, count, timeout)
        };
        writeln!(output, "{heading}").map_err(|error| unwritable(&error))?;
        for line in listed.map_or_default(peer_lines) {
            writeln!(output, "{line}").map_err(|error| unwritable(&error))?;
        }
        while let Some(reply) = run.next(host.is_interrupted) {
            writeln!(output, "{}", wording::echo_reply(&reply, target, timeout))
                .map_err(|error| unwritable(&error))?;
        }
        let tally = run.tally();
        write!(output, "\n{}", wording::ping_tally(target, count, &tally))
            .map_err(|error| unwritable(&error))?;
        if listed.is_some() && tally.sent > 0 {
            writeln!(
                output,
                "{}",
                wording::peer_verdict(target, tally.answered > 0)
            )
            .map_err(|error| unwritable(&error))?;
        }
        if tally.answered == 0 {
            Err(CommandFailure::Reported)
        } else {
            Ok(())
        }
    })
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{Duration, SystemTime};

    use sniffer_engine::capture::CaptureEvent;
    use sniffer_engine::datagram::{Datagram, Direction};
    use sniffer_engine::folders::FolderError;
    use sniffer_engine::line::{Reply, Unreachable};
    use sniffer_engine::message::Message;
    use sniffer_engine::test_support::{Asked, Scratch, ScriptedPinger};

    use super::ping;
    use crate::capture::tests::wi_fi;
    use crate::command::{
        CommandFailure,
        tests::{Outcome, run_creating, run_creating_with, run_without_engine},
    };
    use crate::lists::tests::kept;
    use crate::test_support::ClosesAt;

    const TARGET: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    const ROUTER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const USAGE: &str =
        "\nUsage: sniffer ping (ADDRESS | --peer ADDRESS) [--count N] [--timeout MILLISECONDS]";
    const FOUR_SECONDS: Duration = Duration::from_secs(4);
    const PING_ARGUMENTS: &str =
        "ping takes one IPv4 or IPv6 address, or --peer and the address of one peer.";

    fn answered(milliseconds: u64) -> Reply {
        Reply::Answered {
            from: TARGET,
            delay: Duration::from_millis(milliseconds),
        }
    }

    fn asked(timeout: Duration, times: usize) -> Vec<Asked> {
        vec![
            Asked {
                target: TARGET,
                timeout,
                hop_limit: None,
            };
            times
        ]
    }

    fn pinged(arguments: &[&str], pinger: &ScriptedPinger) -> Outcome {
        pinged_until(arguments, pinger, crate::test_support::is_never_interrupted)
    }

    fn pinged_until(
        arguments: &[&str],
        pinger: &ScriptedPinger,
        is_interrupted: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Outcome {
        let pinger = pinger.clone();
        let arguments: Vec<&str> = ["ping"].iter().chain(arguments).copied().collect();
        run_creating_with(
            &arguments,
            move || {
                crate::test_support::stepped()
                    .pinging(pinger.clone())
                    .parts()
            },
            "",
            crate::recording::create,
            crate::recording::link,
            is_interrupted,
        )
    }

    fn usage(problem: &str) -> String {
        format!("{problem}{USAGE}\n")
    }

    #[test]
    fn prints_each_reply_then_the_count_and_the_times() {
        let pinger =
            ScriptedPinger::replying([answered(11), Reply::TimedOut, answered(13), answered(0)]);
        let outcome = pinged(&["203.0.113.7"], &pinger);
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert_eq!(
            outcome.output,
            "Pinging 203.0.113.7 with 4 echoes, waiting up to 4000 ms for each.\n\
             Reply from 203.0.113.7: time 11 ms\n\
             No answer from 203.0.113.7 within 4000 ms.\n\
             Reply from 203.0.113.7: time 13 ms\n\
             Reply from 203.0.113.7: time under 1 ms\n\
             \n\
             Sent 4 echoes to 203.0.113.7: 3 answered, 1 lost (25%).\n\
             Time: smallest under 1 ms, average 8 ms, largest 13 ms.\n"
        );
        assert_eq!(outcome.errors, "");
    }

    #[test]
    fn sends_four_echoes_waiting_four_seconds_for_each_when_given_no_options() {
        let pinger = ScriptedPinger::replying([answered(5)]);
        let outcome = pinged(&["203.0.113.7"], &pinger);
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert_eq!(pinger.asked(), asked(FOUR_SECONDS, 4));
    }

    #[test]
    fn takes_a_count_and_a_timeout_in_milliseconds() {
        let pinger = ScriptedPinger::replying([answered(5), answered(6)]);
        let outcome = pinged(
            &["203.0.113.7", "--timeout", "250", "--count", "2"],
            &pinger,
        );
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert_eq!(
            outcome.output.lines().next(),
            Some("Pinging 203.0.113.7 with 2 echoes, waiting up to 250 ms for each.")
        );
        assert_eq!(pinger.asked(), asked(Duration::from_millis(250), 2));
    }

    #[test]
    fn pings_an_ipv6_address_and_names_a_single_echo() {
        let target: IpAddr = "2001:db8::1".parse().expect("an address");
        let pinger = ScriptedPinger::replying([Reply::Answered {
            from: target,
            delay: Duration::from_millis(2),
        }]);
        let outcome = pinged(&["2001:db8::1", "--count", "1"], &pinger);
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert_eq!(
            outcome.output,
            "Pinging 2001:db8::1 with 1 echo, waiting up to 4000 ms for each.\n\
             Reply from 2001:db8::1: time 2 ms\n\
             \n\
             Sent 1 echo to 2001:db8::1: 1 answered, 0 lost (0%).\n\
             Time: smallest 2 ms, average 2 ms, largest 2 ms.\n"
        );
    }

    #[test]
    fn says_what_a_router_or_windows_answered_instead_of_the_target() {
        let pinger = ScriptedPinger::replying([
            Reply::Unreachable {
                from: ROUTER,
                delay: Duration::from_millis(3),
                kind: Unreachable::Host,
            },
            Reply::HopLimitExceeded {
                from: ROUTER,
                delay: Duration::from_millis(4),
            },
            Reply::Failed { code: 11_050 },
        ]);
        let outcome = pinged(&["203.0.113.7", "--count", "3"], &pinger);
        assert_eq!(outcome.code, 1);
        assert_eq!(
            outcome.output,
            "Pinging 203.0.113.7 with 3 echoes, waiting up to 4000 ms for each.\n\
             Reply from 192.0.2.1: the host is unreachable.\n\
             Reply from 192.0.2.1: the hop limit ran out on the way.\n\
             Windows couldn't send the echo to 203.0.113.7: its code is 11050.\n\
             \n\
             Sent 3 echoes to 203.0.113.7: 0 answered, 3 lost (100%).\n"
        );
        assert_eq!(outcome.errors, "");
    }

    #[test]
    fn exits_with_1_when_no_echo_is_answered() {
        let pinger = ScriptedPinger::replying([]);
        let outcome = pinged(&["203.0.113.7", "--count", "2"], &pinger);
        assert_eq!(outcome.code, 1);
        assert!(
            outcome
                .output
                .ends_with("\nSent 2 echoes to 203.0.113.7: 0 answered, 2 lost (100%).\n"),
            "{}",
            outcome.output
        );
        assert_eq!(outcome.errors, "");
    }

    #[test]
    fn stops_at_the_next_echo_when_interrupted_and_says_how_far_it_got() {
        let pinger = ScriptedPinger::replying([answered(9), answered(9), answered(9)]);
        let calls = AtomicU32::new(0);
        let outcome = pinged_until(&["203.0.113.7"], &pinger, move || {
            calls.fetch_add(1, Ordering::SeqCst) >= 1
        });
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert_eq!(pinger.asked().len(), 1);
        assert!(
            outcome.output.ends_with(
                "\nSent 1 echo to 203.0.113.7: 1 answered, 0 lost (0%).\n\
                 Time: smallest 9 ms, average 9 ms, largest 9 ms.\n\
                 You stopped it after 1 of 4 echoes.\n"
            ),
            "{}",
            outcome.output
        );
    }

    #[test]
    fn sends_no_echo_when_interrupted_before_the_first() {
        let pinger = ScriptedPinger::replying([answered(9)]);
        let outcome = pinged_until(&["203.0.113.7"], &pinger, || true);
        assert_eq!(outcome.code, 1);
        assert_eq!(pinger.asked().len(), 0);
        assert!(
            outcome
                .output
                .ends_with("\nSent no echo to 203.0.113.7.\nYou stopped it after 0 of 4 echoes.\n"),
            "{}",
            outcome.output
        );
    }

    #[test]
    fn refuses_what_it_can_not_read_before_any_engine_starts() {
        let refused = [
            (vec!["ping"], usage(PING_ARGUMENTS)),
            (vec!["ping", "--count", "2"], usage(PING_ARGUMENTS)),
            (
                vec!["ping", "example.com"],
                usage("example.com is not an IPv4 or IPv6 address."),
            ),
            (
                vec!["ping", "203.0.113.7", "--count", "0"],
                usage("--count takes a whole number of 1 or more, not 0."),
            ),
            (
                vec!["ping", "203.0.113.7", "--count", "many"],
                usage("--count takes a whole number of 1 or more, not many."),
            ),
            (
                vec!["ping", "203.0.113.7", "--timeout", "0"],
                usage("--timeout takes a whole number of milliseconds, 1 or more, not 0."),
            ),
            (
                vec!["ping", "203.0.113.7", "--timeout", "4s"],
                usage("--timeout takes a whole number of milliseconds, 1 or more, not 4s."),
            ),
            (
                vec!["ping", "203.0.113.7", "--hops", "3"],
                usage("Unknown option --hops."),
            ),
            (
                vec!["ping", "203.0.113.7", "--count"],
                usage("--count needs a value."),
            ),
            (
                vec!["ping", "203.0.113.7", "--count", "1", "--count", "2"],
                usage("--count is given twice."),
            ),
        ];
        for (arguments, message) in refused {
            let outcome = run_without_engine(&arguments);
            assert_eq!(outcome.code, 2, "{arguments:?}");
            assert_eq!(outcome.output, "", "{arguments:?}");
            assert_eq!(outcome.errors, message, "{arguments:?}");
        }
    }

    #[test]
    fn refuses_an_address_that_is_not_one_host_and_sends_nothing() {
        for refused in ["0.0.0.0", "::", "224.0.0.1", "ff02::1", "255.255.255.255"] {
            let pinger = ScriptedPinger::replying([answered(1)]);
            let outcome = pinged(&[refused], &pinger);
            assert_eq!(outcome.code, 2, "{refused}");
            assert_eq!(outcome.output, "", "{refused}");
            assert_eq!(
                outcome.errors,
                usage(&format!(
                    "{refused} is not the address of one host, so Sniffer sends it no echo."
                )),
                "{refused}"
            );
            assert_eq!(pinger.asked().len(), 0, "{refused}");
        }
    }

    fn seeded(root: &Scratch, label: Option<&str>) {
        let sent = CaptureEvent::Datagram(Datagram {
            direction: Direction::Sent,
            time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_762_524_985),
            ..Datagram::sample(TARGET)
        });
        let watched = run_creating(
            &["watch", "--for", "1"],
            kept(root.clone(), vec![wi_fi()], vec![sent]),
            "",
            crate::recording::create,
        );
        assert_eq!(watched.code, 0, "{}{}", watched.output, watched.errors);
        if let Some(text) = label {
            let labelled = run_creating(
                &["label", "--peer", "203.0.113.7", "--text", text],
                kept(root.clone(), vec![wi_fi()], Vec::new()),
                "",
                crate::recording::create,
            );
            assert_eq!(labelled.code, 0, "{}{}", labelled.output, labelled.errors);
        }
    }

    fn pinged_peer(root: &Scratch, arguments: &[&str], pinger: &ScriptedPinger) -> Outcome {
        pinged_peer_until(
            root,
            arguments,
            pinger,
            crate::test_support::is_never_interrupted,
        )
    }

    fn pinged_peer_until(
        root: &Scratch,
        arguments: &[&str],
        pinger: &ScriptedPinger,
        is_interrupted: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Outcome {
        let root = root.clone();
        let pinger = pinger.clone();
        let arguments: Vec<&str> = ["ping"].iter().chain(arguments).copied().collect();
        run_creating_with(
            &arguments,
            move || {
                crate::test_support::stepped()
                    .keeping(&root)
                    .pinging(pinger.clone())
                    .parts()
            },
            "",
            crate::recording::create,
            crate::recording::link,
            is_interrupted,
        )
    }

    #[test]
    fn pings_a_listed_peer_with_its_label_and_says_it_is_still_there() {
        let root = Scratch::new();
        seeded(&root, Some("Friend from GTA"));
        let pinger = ScriptedPinger::replying([answered(9)]);
        let outcome = pinged_peer(&root, &["--peer", "203.0.113.7", "--count", "1"], &pinger);
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert_eq!(
            outcome.output,
            "Pinging peer 203.0.113.7 with 1 echo, waiting up to 4000 ms for each.\n\
             Label: Friend from GTA\n\
             Seen in 1 sniff, 1 join, 0 rejoins, first 2025-11-07 14:16:25 UTC, last 2025-11-07 14:16:25 UTC\n\
             Reply from 203.0.113.7: time 9 ms\n\
             \n\
             Sent 1 echo to 203.0.113.7: 1 answered, 0 lost (0%).\n\
             Time: smallest 9 ms, average 9 ms, largest 9 ms.\n\
             203.0.113.7 answered, so it is still there.\n"
        );
        assert_eq!(pinger.asked(), asked(FOUR_SECONDS, 1));
    }

    #[test]
    fn says_that_no_answer_does_not_prove_a_listed_peer_left() {
        let root = Scratch::new();
        seeded(&root, None);
        let pinger = ScriptedPinger::replying([]);
        let outcome = pinged_peer(
            &root,
            &["--peer", "203.0.113.7", "--count", "2", "--timeout", "300"],
            &pinger,
        );
        assert_eq!(outcome.code, 1);
        assert_eq!(
            outcome.output,
            "Pinging peer 203.0.113.7 with 2 echoes, waiting up to 300 ms for each.\n\
             Seen in 1 sniff, 1 join, 0 rejoins, first 2025-11-07 14:16:25 UTC, last 2025-11-07 14:16:25 UTC\n\
             No answer from 203.0.113.7 within 300 ms.\n\
             No answer from 203.0.113.7 within 300 ms.\n\
             \n\
             Sent 2 echoes to 203.0.113.7: 0 answered, 2 lost (100%).\n\
             203.0.113.7 did not answer. That doesn't mean it left, since a peer's router or console often ignores echoes, and only an answer proves it is up.\n"
        );
        assert_eq!(pinger.asked().len(), 2);
    }

    #[test]
    fn adds_no_verdict_when_a_listed_peer_is_never_pinged() {
        let root = Scratch::new();
        seeded(&root, None);
        let pinger = ScriptedPinger::replying([answered(9)]);
        let outcome = pinged_peer_until(&root, &["--peer", "203.0.113.7"], &pinger, || true);
        assert_eq!(outcome.code, 1);
        assert_eq!(pinger.asked().len(), 0);
        assert!(
            outcome
                .output
                .ends_with("\nSent no echo to 203.0.113.7.\nYou stopped it after 0 of 4 echoes.\n"),
            "{}",
            outcome.output
        );
    }

    #[test]
    fn refuses_a_peer_that_is_not_in_the_history_and_sends_nothing() {
        let root = Scratch::new();
        let pinger = ScriptedPinger::replying([answered(9)]);
        let outcome = pinged_peer(&root, &["--peer", "203.0.113.7"], &pinger);
        assert_eq!(outcome.code, 2);
        assert_eq!(outcome.output, "");
        assert_eq!(
            outcome.errors,
            usage(
                "203.0.113.7 is not in your history, so Sniffer has not listed it as a peer. Leave out --peer to ping any address."
            )
        );
        assert_eq!(pinger.asked().len(), 0);
    }

    #[test]
    fn stops_with_the_storage_problem_when_the_history_cannot_be_read() {
        let pinger = ScriptedPinger::replying([answered(9)]);
        let given = pinger.clone();
        let outcome = run_creating(
            &["ping", "--peer", "203.0.113.7"],
            move || {
                crate::test_support::stepped()
                    .with_folders(Err(FolderError::Windows(Message::new(
                        "Element not found.",
                    ))))
                    .pinging(given.clone())
                    .parts()
            },
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 1);
        assert_eq!(outcome.output, "");
        assert_eq!(
            outcome.errors,
            "Sniffer couldn't find your AppData folders: Element not found.\n"
        );
        assert_eq!(pinger.asked().len(), 0);
    }

    #[test]
    fn refuses_a_peer_option_it_can_not_read_before_any_engine_starts() {
        let refused = [
            (vec!["ping", "--peer"], usage("--peer needs a value.")),
            (
                vec!["ping", "--peer", "friend"],
                usage("--peer takes an IP address, not friend."),
            ),
            (vec!["ping", "--count", "2"], usage(PING_ARGUMENTS)),
            (
                vec!["ping", "--peer", "203.0.113.7", "--count", "0"],
                usage("--count takes a whole number of 1 or more, not 0."),
            ),
            (
                vec!["ping", "--peer", "203.0.113.7", "198.51.100.2"],
                usage("Unknown option 198.51.100.2."),
            ),
            (
                vec!["ping", "198.51.100.2", "--peer", "203.0.113.7"],
                usage("Unknown option --peer."),
            ),
        ];
        for (arguments, message) in refused {
            let outcome = run_without_engine(&arguments);
            assert_eq!(outcome.code, 2, "{arguments:?}");
            assert_eq!(outcome.output, "", "{arguments:?}");
            assert_eq!(outcome.errors, message, "{arguments:?}");
        }
    }

    #[test]
    fn stops_with_a_failure_when_its_output_closes_at_any_line() {
        for at in ["Pinging", "Reply from", "Sent"] {
            let pinger = ScriptedPinger::replying([answered(5)]);
            let parts = || {
                crate::test_support::stepped()
                    .pinging(pinger.clone())
                    .parts()
            };
            let host = crate::test_support::host().assembling(&parts);
            let mut output = ClosesAt::new(at);
            let arguments = vec![
                "203.0.113.7".to_owned(),
                "--count".to_owned(),
                "1".to_owned(),
            ];
            assert_eq!(
                ping(&arguments, &mut output, &host),
                Err(CommandFailure::Unable(
                    "Sniffer couldn't write its output: the pipe closed".to_owned()
                )),
                "{at}"
            );
        }
    }
}
