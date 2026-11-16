use std::io::Write;
use std::net::IpAddr;
use std::num::NonZeroU8;

use sniffer_engine::ping::{DEFAULT_MAXIMUM_HOPS, Ending, Step, TraceRequest};

use crate::command::{
    CommandFailure, HOPS_FLAG, Host, Options, Subcommand, chosen_format, flags, options,
    positional, print, with_pinging,
};
use crate::json::Json;
use crate::ping::{echo_address, not_one_host, reply_members, timeout, unreachable_json};
use crate::wording;

pub(crate) const COMMANDS: &[Subcommand] = &[Subcommand {
    name: "traceroute",
    usage: wording::TRACEROUTE_USAGE,
    summary: wording::TRACEROUTE_SUMMARY,
    options: wording::TRACEROUTE_OPTIONS,
    examples: wording::TRACEROUTE_EXAMPLES,
    run: traceroute,
}];

fn hops(options: &Options<'_>) -> Result<u8, CommandFailure> {
    options
        .get(HOPS_FLAG)
        .map_or(Ok(DEFAULT_MAXIMUM_HOPS), |given| {
            given
                .parse::<NonZeroU8>()
                .map(NonZeroU8::get)
                .map_err(|_| CommandFailure::Usage(wording::not_hops(given)))
        })
}

fn traceroute(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, arguments) = chosen_format(arguments)?;
    let Some((given, rest)) = positional(&arguments) else {
        return Err(CommandFailure::Usage(
            wording::TRACEROUTE_ARGUMENTS.to_owned(),
        ));
    };
    let target: IpAddr = echo_address(given)?;
    let options = options(rest, &flags(wording::TRACEROUTE_OPTIONS))?;
    let request = TraceRequest {
        target,
        maximum_hops: hops(&options)?,
        timeout: timeout(&options)?,
    };
    with_pinging(host, |pinging| {
        let mut trace = pinging.trace(request).map_err(not_one_host)?;
        let maximum_hops = request.maximum_hops;
        print(
            output,
            format,
            || {
                format!(
                    "{}\n",
                    wording::trace_heading(target, maximum_hops, request.timeout)
                )
            },
            || {
                Json::Object(vec![
                    ("kind", Json::text("start")),
                    ("target", Json::address(target)),
                    ("hops", Json::count(maximum_hops)),
                    ("timeout_seconds", Json::Seconds(request.timeout)),
                ])
            },
        )?;
        let mut last_hop = 0;
        let ending = loop {
            match trace.next(host.is_interrupted) {
                Step::Hop(hop) => {
                    print(
                        output,
                        format,
                        || format!("{}\n", wording::trace_hop(&hop)),
                        || {
                            Json::Object(vec![
                                ("kind", Json::text("hop")),
                                ("hop", Json::count(hop.number)),
                                (
                                    "replies",
                                    Json::list(&hop.replies, |reply| {
                                        Json::Object(reply_members(reply))
                                    }),
                                ),
                            ])
                        },
                    )?;
                    last_hop = hop.number;
                }
                Step::Ended(ending) => break ending,
            }
        };
        print(
            output,
            format,
            || {
                format!(
                    "\n{}\n",
                    wording::trace_ending(target, ending, last_hop, maximum_hops)
                )
            },
            || ending_json(ending, last_hop),
        )?;
        if ending == Ending::Reached {
            Ok(())
        } else {
            Err(CommandFailure::Reported)
        }
    })
}

fn ending_json(ending: Ending, last_hop: u8) -> Json {
    let (word, from, unreachable, code) = match ending {
        Ending::Reached => ("reached", None, None, None),
        Ending::Unreachable { from, kind } => ("unreachable", Some(from), Some(kind), None),
        Ending::Failed { code } => ("failed", None, None, Some(code)),
        Ending::OutOfHops => ("out_of_hops", None, None, None),
        Ending::Interrupted => ("interrupted", None, None, None),
    };
    Json::Object(vec![
        ("kind", Json::text("end")),
        ("ending", Json::text(word)),
        ("last_hop", Json::count(last_hop)),
        ("from", Json::optional(from, Json::address)),
        ("unreachable", Json::optional(unreachable, unreachable_json)),
        ("code", Json::optional(code, Json::count)),
    ])
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use sniffer_engine::line::{Reply, Unreachable};
    use sniffer_engine::test_support::{Asked, ScriptedPinger};

    use super::traceroute;
    use crate::command::CommandFailure;
    use crate::test_support::{ClosesAt, Outcome, run_creating_with, run_without_engine};

    const TARGET: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    const ROUTER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    const MIDDLE: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
    const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    const USAGE: &str =
        "\nUsage: sniffer traceroute ADDRESS [--hops N] [--timeout MILLISECONDS] [--json]";
    const FOUR_SECONDS: Duration = Duration::from_secs(4);

    fn milliseconds(milliseconds: u64) -> Duration {
        Duration::from_millis(milliseconds)
    }

    fn expired(from: IpAddr, delay: u64) -> Reply {
        Reply::HopLimitExceeded {
            from,
            delay: milliseconds(delay),
        }
    }

    fn answered(delay: u64) -> Reply {
        Reply::Answered {
            from: TARGET,
            delay: milliseconds(delay),
        }
    }

    fn traced(arguments: &[&str], pinger: &ScriptedPinger) -> Outcome {
        traced_until(arguments, pinger, crate::test_support::is_never_interrupted)
    }

    fn traced_until(
        arguments: &[&str],
        pinger: &ScriptedPinger,
        is_interrupted: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Outcome {
        let pinger = pinger.clone();
        let arguments: Vec<&str> = ["traceroute"].iter().chain(arguments).copied().collect();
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

    fn lines(lines: &[&str]) -> String {
        format!("{}\n", lines.join("\n"))
    }

    fn usage(problem: &str) -> String {
        format!("{problem}{USAGE}\n")
    }

    #[test]
    fn prints_each_hop_with_its_addresses_and_times_then_where_it_ended() {
        let pinger = ScriptedPinger::replying([
            expired(ROUTER, 0),
            expired(ROUTER, 1),
            expired(ROUTER, 0),
            Reply::TimedOut,
            Reply::TimedOut,
            Reply::TimedOut,
            expired(MIDDLE, 12),
            expired(OTHER, 14),
            expired(MIDDLE, 120),
            answered(20),
            answered(21),
            Reply::TimedOut,
        ]);
        let outcome = traced(&["203.0.113.7"], &pinger);
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert_eq!(
            outcome.output,
            lines(&[
                "Tracing the route to 203.0.113.7 over at most 30 hops, waiting up to 4000 ms for each probe.",
                " 1   <1 ms    1 ms   <1 ms  192.0.2.1",
                " 2       *       *       *  No answer.",
                " 3   12 ms   14 ms  120 ms  198.51.100.9, 198.51.100.10",
                " 4   20 ms   21 ms       *  203.0.113.7",
                "",
                "Reached 203.0.113.7 at hop 4.",
            ])
        );
        assert_eq!(outcome.errors, "");
    }

    #[test]
    fn sends_three_probes_a_hop_with_the_hop_number_up_to_thirty_hops_and_four_seconds() {
        let pinger = ScriptedPinger::replying([]);
        let outcome = traced(&["203.0.113.7"], &pinger);
        assert_eq!(outcome.code, 1);
        let asked = pinger.asked();
        assert_eq!(asked.len(), 90);
        assert!(
            asked
                .iter()
                .all(|probe| { probe.target == TARGET && probe.timeout == FOUR_SECONDS })
        );
        assert_eq!(
            asked
                .iter()
                .map(|probe| probe.hop_limit)
                .collect::<Vec<_>>(),
            (1..=30_u8)
                .flat_map(|hop| [Some(hop); 3])
                .collect::<Vec<_>>()
        );
        assert!(
            outcome
                .output
                .ends_with("\n\nDidn't reach 203.0.113.7 within 30 hops.\n"),
            "{}",
            outcome.output
        );
    }

    #[test]
    fn takes_the_most_hops_and_the_time_it_waits_for_each_probe() {
        let pinger = ScriptedPinger::replying([]);
        let outcome = traced(&["203.0.113.7", "--timeout", "250", "--hops", "2"], &pinger);
        assert_eq!(outcome.code, 1);
        assert_eq!(
            outcome.output,
            lines(&[
                "Tracing the route to 203.0.113.7 over at most 2 hops, waiting up to 250 ms for each probe.",
                " 1       *       *       *  No answer.",
                " 2       *       *       *  No answer.",
                "",
                "Didn't reach 203.0.113.7 within 2 hops.",
            ])
        );
        assert_eq!(
            pinger.asked(),
            [1, 1, 1, 2, 2, 2].map(|hop| Asked {
                target: TARGET,
                timeout: milliseconds(250),
                hop_limit: Some(hop),
            })
        );
    }

    #[test]
    fn says_which_router_refuses_to_carry_the_echo_on() {
        let refusal = Reply::Unreachable {
            from: MIDDLE,
            delay: milliseconds(6),
            kind: Unreachable::Network,
        };
        let pinger = ScriptedPinger::replying([
            expired(ROUTER, 1),
            expired(ROUTER, 1),
            expired(ROUTER, 1),
            refusal,
            refusal,
            Reply::TimedOut,
        ]);
        let outcome = traced(&["203.0.113.7"], &pinger);
        assert_eq!(outcome.code, 1);
        assert_eq!(
            outcome.output,
            lines(&[
                "Tracing the route to 203.0.113.7 over at most 30 hops, waiting up to 4000 ms for each probe.",
                " 1    1 ms    1 ms    1 ms  192.0.2.1",
                " 2    6 ms    6 ms       *  198.51.100.9, which says the network is unreachable",
                "",
                "Stopped at hop 2: 198.51.100.9 says the network is unreachable.",
            ])
        );
    }

    #[test]
    fn prints_one_json_object_per_hop_as_it_goes() {
        let refusal = Reply::Unreachable {
            from: MIDDLE,
            delay: milliseconds(6),
            kind: Unreachable::Network,
        };
        let pinger = ScriptedPinger::replying([
            expired(ROUTER, 1),
            expired(ROUTER, 1),
            expired(ROUTER, 1),
            refusal,
            refusal,
            Reply::TimedOut,
        ]);
        let outcome = traced(&["203.0.113.7", "--json"], &pinger);
        assert_eq!(outcome.code, 1);
        assert_eq!(
            outcome.output,
            "{\"kind\":\"start\",\"target\":\"203.0.113.7\",\"hops\":30,\"timeout_seconds\":4}\n{\"kind\":\"hop\",\"hop\":1,\"replies\":[{\"reply\":\"hop_limit_exceeded\",\"from\":\"192.0.2.1\",\"delay_seconds\":0.001,\"unreachable\":null,\"code\":null},{\"reply\":\"hop_limit_exceeded\",\"from\":\"192.0.2.1\",\"delay_seconds\":0.001,\"unreachable\":null,\"code\":null},{\"reply\":\"hop_limit_exceeded\",\"from\":\"192.0.2.1\",\"delay_seconds\":0.001,\"unreachable\":null,\"code\":null}]}\n{\"kind\":\"hop\",\"hop\":2,\"replies\":[{\"reply\":\"unreachable\",\"from\":\"198.51.100.9\",\"delay_seconds\":0.006,\"unreachable\":\"network\",\"code\":null},{\"reply\":\"unreachable\",\"from\":\"198.51.100.9\",\"delay_seconds\":0.006,\"unreachable\":\"network\",\"code\":null},{\"reply\":\"timed_out\",\"from\":null,\"delay_seconds\":null,\"unreachable\":null,\"code\":null}]}\n{\"kind\":\"end\",\"ending\":\"unreachable\",\"last_hop\":2,\"from\":\"198.51.100.9\",\"unreachable\":\"network\",\"code\":null}\n"
        );
        crate::command::tests::reference::assert_documented("traceroute", &outcome.output);
        let pinger = ScriptedPinger::replying([answered(20)]);
        let reached = traced(&["203.0.113.7", "--hops", "1", "--json"], &pinger);
        assert_eq!((reached.code, reached.errors.as_str()), (0, ""));
        assert_eq!(
            reached.output,
            "{\"kind\":\"start\",\"target\":\"203.0.113.7\",\"hops\":1,\"timeout_seconds\":4}\n{\"kind\":\"hop\",\"hop\":1,\"replies\":[{\"reply\":\"answered\",\"from\":\"203.0.113.7\",\"delay_seconds\":0.02,\"unreachable\":null,\"code\":null},{\"reply\":\"timed_out\",\"from\":null,\"delay_seconds\":null,\"unreachable\":null,\"code\":null},{\"reply\":\"timed_out\",\"from\":null,\"delay_seconds\":null,\"unreachable\":null,\"code\":null}]}\n{\"kind\":\"end\",\"ending\":\"reached\",\"last_hop\":1,\"from\":null,\"unreachable\":null,\"code\":null}\n"
        );
    }

    #[test]
    fn stops_when_windows_can_send_nothing() {
        let pinger = ScriptedPinger::replying([Reply::Failed { code: 50 }; 3]);
        let outcome = traced(&["2001:db8::1"], &pinger);
        assert_eq!(outcome.code, 1);
        assert_eq!(
            outcome.output,
            lines(&[
                "Tracing the route to 2001:db8::1 over at most 30 hops, waiting up to 4000 ms for each probe.",
                " 1       *       *       *  Windows couldn't send the echo: its code is 50.",
                "",
                "Stopped at hop 1: Windows couldn't send the echo, its code is 50.",
            ])
        );
        assert_eq!(pinger.asked().len(), 3);
    }

    #[test]
    fn says_where_it_was_when_interrupted() {
        let pinger = ScriptedPinger::replying([
            expired(ROUTER, 1),
            expired(ROUTER, 1),
            expired(ROUTER, 1),
            expired(MIDDLE, 5),
        ]);
        let calls = AtomicU32::new(0);
        let outcome = traced_until(&["203.0.113.7"], &pinger, move || {
            calls.fetch_add(1, Ordering::SeqCst) >= 4
        });
        assert_eq!(outcome.code, 1);
        assert_eq!(
            outcome.output,
            lines(&[
                "Tracing the route to 203.0.113.7 over at most 30 hops, waiting up to 4000 ms for each probe.",
                " 1    1 ms    1 ms    1 ms  192.0.2.1",
                " 2    5 ms  198.51.100.9",
                "",
                "You stopped it at hop 2.",
            ])
        );
        assert_eq!(pinger.asked().len(), 4);
    }

    #[test]
    fn says_so_when_interrupted_before_the_first_hop() {
        let pinger = ScriptedPinger::replying([answered(1)]);
        let outcome = traced_until(&["203.0.113.7"], &pinger, || true);
        assert_eq!(outcome.code, 1);
        assert!(
            outcome
                .output
                .ends_with("\n\nYou stopped it before the first hop.\n"),
            "{}",
            outcome.output
        );
        assert_eq!(pinger.asked().len(), 0);
    }

    #[test]
    fn refuses_what_it_can_not_read_before_any_engine_starts() {
        let refused = [
            (
                vec!["traceroute"],
                usage("traceroute takes one IPv4 or IPv6 address."),
            ),
            (
                vec!["traceroute", "--hops", "3"],
                usage("traceroute takes one IPv4 or IPv6 address."),
            ),
            (
                vec!["traceroute", "example.com"],
                usage("example.com is not an IPv4 or IPv6 address."),
            ),
            (
                vec!["traceroute", "203.0.113.7", "--hops", "0"],
                usage("--hops takes a whole number from 1 to 255, not 0."),
            ),
            (
                vec!["traceroute", "203.0.113.7", "--hops", "256"],
                usage("--hops takes a whole number from 1 to 255, not 256."),
            ),
            (
                vec!["traceroute", "203.0.113.7", "--hops", "many"],
                usage("--hops takes a whole number from 1 to 255, not many."),
            ),
            (
                vec!["traceroute", "203.0.113.7", "--timeout", "0"],
                usage("--timeout takes a whole number of milliseconds, 1 or more, not 0."),
            ),
            (
                vec!["traceroute", "203.0.113.7", "--count", "2"],
                usage("Unknown option --count."),
            ),
            (
                vec!["traceroute", "203.0.113.7", "--hops"],
                usage("--hops needs a value."),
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
            let outcome = traced(&[refused], &pinger);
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

    #[test]
    fn stops_with_a_failure_when_its_output_closes_at_any_line() {
        for at in ["Tracing", "192.0.2.1", "Reached"] {
            let pinger = ScriptedPinger::replying([
                expired(ROUTER, 1),
                expired(ROUTER, 1),
                expired(ROUTER, 1),
                answered(5),
                answered(5),
                answered(5),
            ]);
            let parts = || {
                crate::test_support::stepped()
                    .pinging(pinger.clone())
                    .parts()
            };
            let host = crate::test_support::host().assembling(&parts);
            let mut output = ClosesAt::new(at);
            let arguments = vec!["203.0.113.7".to_owned()];
            assert_eq!(
                traceroute(&arguments, &mut output, &host),
                Err(CommandFailure::Unable(
                    "Sniffer couldn't write its output: the pipe closed".to_owned()
                )),
                "{at}"
            );
        }
    }
}
