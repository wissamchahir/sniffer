mod render;

use std::io::Write;
use std::net::IpAddr;
use std::time::Duration;

use sniffer_engine::adapter::Choice;
use sniffer_engine::capturing::Snapshot;
use sniffer_engine::hiding::{HideError, Refusal, RuleKind, Target};
use sniffer_engine::http::HttpsAddress;
use sniffer_engine::location::Locations;
use sniffer_engine::sniffer::{Need, Readiness, Sniffer};

use crate::capture::stopped;
use crate::command::{
    CONFIRM_FLAG, CommandFailure, FROM_FLAG, Host, Options, Subcommand, TRY_FLAG, adapter_choice,
    deadline_at, flags, options, seconds, unwritable, with_engine,
};
use crate::sightings::{self, SightingsLayout};
use crate::waiting;
use crate::wording;

pub(crate) const COMMANDS: &[Subcommand] = &[
    Subcommand {
        name: "lists",
        usage: wording::LISTS_USAGE,
        summary: wording::LISTS_SUMMARY,
        options: wording::LISTS_OPTIONS,
        examples: wording::LISTS_EXAMPLES,
        run: lists,
    },
    Subcommand {
        name: "type",
        usage: wording::TYPE_USAGE,
        summary: wording::TYPE_SUMMARY,
        options: wording::NO_OPTIONS,
        examples: wording::TYPE_EXAMPLES,
        run: classify,
    },
    Subcommand {
        name: "types",
        usage: wording::TYPES_USAGE,
        summary: wording::TYPES_SUMMARY,
        options: wording::TYPES_OPTIONS,
        examples: wording::TYPES_EXAMPLES,
        run: capture_types,
    },
    Subcommand {
        name: "rules",
        usage: wording::RULES_USAGE,
        summary: wording::RULES_SUMMARY,
        options: wording::NO_OPTIONS,
        examples: wording::RULES_EXAMPLES,
        run: rules,
    },
    Subcommand {
        name: "unhide",
        usage: wording::UNHIDE_USAGE,
        summary: wording::UNHIDE_SUMMARY,
        options: wording::NO_OPTIONS,
        examples: wording::UNHIDE_EXAMPLES,
        run: unhide,
    },
];

fn lists(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &flags(wording::LISTS_OPTIONS))?;
    let longest = seconds(&options)?;
    let asked = match (options.get(TRY_FLAG), options.get(FROM_FLAG)) {
        (Some(key), Some(from)) => Some((
            (*key).to_owned(),
            HttpsAddress::parse_list(from)
                .map_err(|_| CommandFailure::Usage(wording::not_an_https_source(from)))?,
        )),
        (None, None) => None,
        _ => {
            return Err(CommandFailure::Usage(wording::try_without_from()));
        }
    };
    let (text, is_failed) = with_engine(host, |sniffer| {
        let deadline = longest
            .map(|longest| deadline_at(sniffer.now().instant, longest))
            .transpose()?;
        let mut needs = vec![Need::Refreshed];
        needs.extend(asked.iter().map(|(key, from)| Need::Tried {
            key: key.clone(),
            from: from.clone(),
        }));
        let is_tried = match sniffer.ready(&needs, deadline, host.is_interrupted) {
            Readiness::Late(_) => false,
            readiness => {
                waiting::answer(readiness)?;
                true
            }
        };
        let report = sniffer.lists();
        let trial = report
            .trial
            .as_ref()
            .filter(|_| asked.is_none() || is_tried);
        let is_failed = asked.is_some() && trial.is_none_or(|trial| trial.outcome.is_err());
        Ok((
            render::lists(&report, sniffer.now().wall, trial, asked.as_ref()),
            is_failed,
        ))
    })?;
    write!(output, "{text}").map_err(|error| unwritable(&error))?;
    if is_failed {
        Err(CommandFailure::Reported)
    } else {
        Ok(())
    }
}

fn classify(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let addresses = arguments
        .iter()
        .map(|argument| {
            argument
                .parse::<IpAddr>()
                .map_err(|_| CommandFailure::Usage(wording::not_an_ip_address(argument)))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if addresses.is_empty() {
        return Err(CommandFailure::Usage(wording::NO_ADDRESS_GIVEN.to_owned()));
    }
    let text = with_engine(host, |sniffer| {
        waiting::ready(
            sniffer,
            host,
            &[Need::Lists, Need::Addresses(addresses.clone())],
        )?;
        let sightings = sniffer.sightings_of(&addresses);
        Ok(sightings::classification_rows(&sightings))
    })?;
    write!(output, "{text}").map_err(|error| unwritable(&error))
}

pub(crate) fn collect(
    sniffer: &Sniffer,
    choice: &Choice,
    longest: Duration,
    host: &Host<'_>,
) -> Result<Snapshot, CommandFailure> {
    waiting::ready(sniffer, host, &[Need::Started(Some(choice.clone()))])?;
    if !sniffer.capture().state.is_over() {
        let deadline = Some(deadline_at(sniffer.now().instant, longest)?);
        match sniffer.ready(&[Need::Failed], deadline, host.is_interrupted) {
            Readiness::Late(_) => {}
            readiness => waiting::answer(readiness)?,
        }
    }
    stopped(sniffer)?;
    Ok(sniffer.capture())
}

fn report(
    sniffer: &Sniffer,
    capture: &Snapshot,
    locations: &Locations,
    output: &mut dyn Write,
) -> Result<(), CommandFailure> {
    let sightings = sniffer.sightings();
    let text = sightings::render(
        capture,
        &sightings,
        sniffer.now().wall,
        locations,
        SightingsLayout::Types,
        None,
        None,
    );
    write!(output, "{text}").map_err(|error| unwritable(&error))
}

fn capture_types(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &flags(wording::TYPES_OPTIONS))?;
    let longest =
        seconds(&options)?.ok_or_else(|| CommandFailure::Usage(wording::no_duration()))?;
    let approvals = approvals(&options)?;
    let confirmations = confirmations(&options)?;
    let choice = adapter_choice(&options).unwrap_or(Choice::Automatic);
    with_engine(host, |sniffer| {
        waiting::ready(sniffer, host, &[Need::Notebook, Need::Lists])?;
        let locations = sniffer.locations();
        hide(sniffer, &approvals, &confirmations)?;
        let capture = collect(sniffer, &choice, longest, host)?;
        report(sniffer, &capture, &locations, output)?;
        if capture.state.is_over() {
            Err(CommandFailure::Reported)
        } else {
            Ok(())
        }
    })
}

fn rules(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    options(arguments, &[])?;
    let text = with_engine(host, |sniffer| {
        let kept = crate::storage::rules(sniffer)?;
        if kept.is_empty() {
            return Ok(format!("{}\n", wording::NO_RULES_KEPT));
        }
        Ok(kept.iter().fold(String::new(), |mut text, rule| {
            text.push_str(&wording::rule_line(rule));
            text.push('\n');
            text
        }))
    })?;
    write!(output, "{text}").map_err(|error| unwritable(&error))
}

fn unhide(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let [kind, given] = arguments else {
        return Err(CommandFailure::Usage(wording::UNHIDE_ARGUMENTS.to_owned()));
    };
    let kind = RuleKind::named(kind)
        .ok_or_else(|| CommandFailure::Usage(wording::not_a_rule_kind(kind)))?;
    let target = parsed_target(kind, given).ok_or_else(|| {
        CommandFailure::Usage(wording::not_an_unhide_rule(
            kind.name(),
            &wording::rule_expects(kind),
            given,
        ))
    })?;
    with_engine(host, |sniffer| {
        let id = crate::storage::rules(sniffer)?
            .iter()
            .find(|rule| rule.target == target)
            .map(|rule| rule.id)
            .ok_or_else(|| CommandFailure::Unable(wording::no_rule_hides(&target)))?;
        sniffer
            .remove_rule(id)
            .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))?;
        writeln!(output, "{}", wording::unhidden(&target)).map_err(|error| unwritable(&error))
    })
}

fn parsed_target(kind: RuleKind, given: &str) -> Option<Target> {
    Target::parse(kind, given).or_else(|| {
        (kind == RuleKind::Type)
            .then(|| wording::ip_type_named(given.trim()))
            .flatten()
            .map(Target::Type)
    })
}

struct Approval {
    named: String,
    target: Target,
}

struct Confirmation<'given> {
    given: &'given str,
    target: Target,
}

fn approvals(options: &Options<'_>) -> Result<Vec<Approval>, CommandFailure> {
    options
        .iter()
        .filter_map(|(name, given)| RuleKind::of_option(name).map(|kind| (kind, given)))
        .map(|(kind, given)| {
            let refused = || {
                CommandFailure::Usage(wording::not_a_rule(
                    kind.option(),
                    &wording::rule_expects(kind),
                    given,
                ))
            };
            let target = parsed_target(kind, given).ok_or_else(refused)?;
            Ok(Approval {
                named: format!("{} {given}", kind.option()),
                target,
            })
        })
        .collect()
}

fn confirmations<'given>(
    options: &Options<'given>,
) -> Result<Vec<Confirmation<'given>>, CommandFailure> {
    confirmed(options)
        .into_iter()
        .map(|given| {
            Target::from_entry(given)
                .map(|target| Confirmation { given, target })
                .ok_or_else(|| stray(given))
        })
        .collect()
}

fn stray(given: &str) -> CommandFailure {
    CommandFailure::Usage(wording::stray_confirmation(given))
}

fn confirmed<'given>(options: &Options<'given>) -> Vec<&'given str> {
    let Some(given) = options.get(CONFIRM_FLAG) else {
        return Vec::new();
    };
    let mut confirmations = Vec::new();
    let mut start = 0;
    for (comma, _) in given.match_indices(',') {
        let rest = given.get(comma + 1..).unwrap_or_default();
        let is_rule = rest
            .split_once(':')
            .is_some_and(|(kind, _)| RuleKind::named(kind).is_some());
        if is_rule {
            confirmations.push(given.get(start..comma).unwrap_or_default());
            start = comma + 1;
        }
    }
    confirmations.push(given.get(start..).unwrap_or_default());
    confirmations
}

fn hide(
    sniffer: &Sniffer,
    approvals: &[Approval],
    confirmations: &[Confirmation<'_>],
) -> Result<(), CommandFailure> {
    let targets = approvals
        .iter()
        .map(|approval| approval.target.clone())
        .collect();
    let confirmed: Vec<Target> = confirmations
        .iter()
        .map(|confirmation| confirmation.target.clone())
        .collect();
    match sniffer.hide(targets, &confirmed) {
        Ok(_) => Ok(()),
        Err(HideError::Refused(Refusal::Unconfirmed { target, networks })) => {
            let named = approvals
                .iter()
                .find(|approval| approval.target == target)
                .map_or_default(|approval| approval.named.as_str());
            Err(CommandFailure::Usage(wording::unconfirmed(
                named, &networks, &target,
            )))
        }
        Err(HideError::Refused(Refusal::Stray(target))) => Err(stray(
            confirmations
                .iter()
                .find(|confirmation| confirmation.target == target)
                .map_or_default(|confirmation| confirmation.given),
        )),
        Err(HideError::Unsaved(problem)) => {
            Err(CommandFailure::Unable(wording::storage_problem(&problem)))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::mpsc::{RecvTimeoutError, TryRecvError};
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread;

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use sniffer_engine::VariantArray;
    use sniffer_engine::block::AddressBlock;
    use sniffer_engine::hiding::{Protocol, RuleKind, Target};
    use sniffer_engine::http::HttpsAddress;
    use sniffer_engine::lists::KnownDigests;
    use sniffer_engine::lists::ip_types::IpType;
    use sniffer_engine::local_time::ScriptedZoneClock;
    use sniffer_engine::location::{AsNumber, Country};
    use sniffer_engine::lookups::ScriptedLookups;
    use sniffer_engine::message::Message;
    use sniffer_engine::network::{Hold, NO_SERVER, ScriptedNetwork};
    use sniffer_engine::service::Cause;
    use sniffer_engine::sniffer::{Need, Parts, Readiness, Sniffer, Why};
    use sniffer_engine::storage::refuse_rule;

    use sniffer_engine::adapter::Adapter;
    use sniffer_engine::capture::CaptureEvent;
    use sniffer_engine::datagram::Datagram;

    use super::{confirmed, parsed_target};
    use crate::capture::tests::{Opening, TestCapture, wi_fi};
    use crate::command::CONFIRM_FLAG;
    use crate::command::tests::{now, run_creating, run_creating_with, run_without_engine};
    use sniffer_engine::test_support::{
        PATIENCE, Page, Scratch, ServedPages,
        fixtures::{CLOUDFLARE, COUNTRIES},
        waiting_for,
    };

    const MOBILE_ADDRESS: Ipv4Addr = Ipv4Addr::new(81, 2, 69, 160);
    const MOBILE_NAME: &str = "109.56.0.1.mobile.3.dk";
    const CITIES: &[u8] = include_bytes!("../tests/cities.mmdb.gz");
    const ZONED_CITIES: &[u8] = include_bytes!("../tests/cities-zones.mmdb.gz");
    const REGISTRY: &[u8] = b"Registry,Assignment,Organization Name,Organization Address\r\nMA-L,286FB9,\"Nokia Shanghai Bell Co., Ltd.\",Shanghai\r\n";
    const COUNTRIES_CHECKSUM: &[u8] =
        b"96f60dfbe497b04691503e3544431c368ebdbcac30f3d90ee382bdab3be3e898  user-country.mmdb\n";
    const ORIGIN_ASN_CHECKSUM: &[u8] =
        b"9eaee397bad5d2b3aac15bd3b9699d4d412a907ff30e259b1c50ed0b86c94acc  origin-asn.mmdb\n";
    const BOOTSTRAP: &[u8] =
        b"{\"services\":[[[\"8.0.0.0/8\",\"173.245.48.0/20\"],[\"https://rdap.arin.net/registry/\"]]]}";

    pub(crate) fn served_network() -> ScriptedNetwork {
        ScriptedNetwork::serving(pages())
    }

    fn pages() -> ServedPages {
        pages_serving(CITIES)
    }

    fn pages_serving(cities: &'static [u8]) -> ServedPages {
        let pages = ServedPages::default();
        pages.panics_on("example.com/panic");
        pages.serve_containing("client/v4/ips", Page::answering(200, CLOUDFLARE));
        pages.serve_containing("dbip-city-lite", Page::answering(200, cities));
        pages.serve_containing("oui.csv", Page::answering(200, REGISTRY));
        pages.serve_containing("rdap/ipv4.json", Page::answering(200, BOOTSTRAP));
        pages.serve(
            "https://github.com/sapics/ip-location-db/releases/download/checksum/user-country.mmdb.sha256",
            Page::answering(200, COUNTRIES_CHECKSUM),
        );
        pages.serve(
            "https://github.com/sapics/ip-location-db/releases/download/latest/user-country.mmdb",
            Page::answering(200, COUNTRIES),
        );
        pages.serve(
            "https://github.com/sapics/ip-location-db/releases/download/checksum/origin-asn.mmdb.sha256",
            Page::answering(200, ORIGIN_ASN_CHECKSUM),
        );
        pages.serve(
            "https://github.com/sapics/ip-location-db/releases/download/latest/origin-asn.mmdb",
            Page::answering(200, b"not a database"),
        );
        pages.serve_containing("example.com/slow", Page::answering(200, b"").slowing());
        pages.serve_containing("example.com", Page::answering(200, b"<html>"));
        pages
    }

    pub(crate) fn fresh() -> Scratch {
        Scratch::new()
    }

    pub(crate) fn kept(
        root: Scratch,
        adapters: Vec<Adapter>,
        events: Vec<CaptureEvent>,
    ) -> impl Fn() -> Parts + Send + 'static {
        kept_with(root, adapters, events, ScriptedLookups::default())
    }

    fn kept_with(
        root: Scratch,
        adapters: Vec<Adapter>,
        events: Vec<CaptureEvent>,
        lookups: ScriptedLookups,
    ) -> impl Fn() -> Parts + Send + 'static {
        move || {
            crate::test_support::stepped()
                .keeping(&root)
                .watching(served_network())
                .resolving(lookups.clone())
                .capturing(TestCapture::with(
                    adapters.clone(),
                    Opening::Delivers(events.clone()),
                ))
                .parts()
        }
    }

    fn zoned(root: Scratch) -> impl Fn() -> Parts + Send + 'static {
        move || {
            crate::test_support::stepped()
                .keeping(&root)
                .watching(ScriptedNetwork::serving(pages_serving(ZONED_CITIES)))
                .zoning(
                    ScriptedZoneClock::default()
                        .keeping("America/Chicago", -360)
                        .keeping("America/Denver", -420),
                )
                .capturing(TestCapture::with(Vec::new(), Opening::Delivers(Vec::new())))
                .parts()
        }
    }

    fn served() -> impl Fn() -> Parts + Send + 'static {
        kept(fresh(), Vec::new(), Vec::new())
    }

    type Seen = Arc<Mutex<Vec<(Result<(), RecvTimeoutError>, Result<(), TryRecvError>)>>>;

    fn released_when_waiting_for_the_lists(
        entered: mpsc::Receiver<()>,
        release: mpsc::Sender<()>,
        opened: &Arc<Mutex<mpsc::Receiver<()>>>,
    ) -> (impl Fn() -> bool + Send + Sync + 'static, Seen) {
        let seen = Seen::default();
        let record = Arc::clone(&seen);
        let opened = Arc::clone(opened);
        let entered = Mutex::new(entered);
        let release = Mutex::new(Some(release));
        let is_interrupted = move || {
            if waiting_for() == Some(Need::Lists)
                && let Some(release) = release.lock().expect("the release").take()
            {
                record.lock().expect("the record").push((
                    entered.lock().expect("the entry").recv_timeout(PATIENCE),
                    opened.lock().expect("the opening").try_recv(),
                ));
                let _ = release.send(());
            }
            false
        };
        (is_interrupted, seen)
    }

    #[test]
    fn types_waits_for_the_lists_before_it_starts_capturing() {
        let root = fresh();
        let (held, entered, release) = held_root();
        let (opened_sender, opened) = mpsc::channel();
        let opened = Arc::new(Mutex::new(opened));
        let parts = move || {
            crate::test_support::stepped()
                .keeping(&root)
                .watching(held.clone())
                .capturing(TestCapture {
                    opening_reporter: Some(Arc::new(Mutex::new(opened_sender.clone()))),
                    ..TestCapture::with(vec![wi_fi()], Opening::Delivers(Vec::new()))
                })
                .parts()
        };
        let (is_interrupted, seen) = released_when_waiting_for_the_lists(entered, release, &opened);
        let outcome = run_creating_with(
            &["types", "--for", "1", "--hide-address", "9.9.9.9"],
            parts,
            "",
            crate::recording::create,
            crate::recording::link,
            is_interrupted,
        );
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert_eq!(
            *seen.lock().expect("the record"),
            vec![(Ok(()), Err(TryRecvError::Empty))],
            "the lists start was held and the capture hadn't opened when types waited for the lists"
        );
        assert_eq!(
            opened.lock().expect("the opening").try_recv(),
            Ok(()),
            "the capture starts after the lists start"
        );
    }

    fn peer_datagram() -> CaptureEvent {
        CaptureEvent::Datagram(Datagram {
            ports: sniffer_engine::datagram::Ports {
                local: 6672,
                remote: 6672,
            },
            local: Ipv4Addr::new(192, 168, 137, 23).into(),
            hardware: Some([0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03]),
            time: now(),
            ..Datagram::sample(Ipv4Addr::new(1, 2, 3, 4).into())
        })
    }

    fn held_root() -> (ScriptedNetwork, mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (hold, entered, release) = Hold::new();
        (
            ScriptedNetwork::refusing(NO_SERVER).holding("lists", hold),
            entered,
            release,
        )
    }

    #[test]
    fn watch_reads_the_cached_lists_before_its_first_frame() {
        let root = fresh();
        assert_eq!(
            run_creating(
                &["lists"],
                kept(root.clone(), vec![wi_fi()], Vec::new()),
                "",
                crate::recording::create
            )
            .code,
            0
        );
        let (held, entered, release) = held_root();
        let (opened_sender, opened) = mpsc::channel();
        let opened = Arc::new(Mutex::new(opened));
        let parts = move || {
            crate::test_support::stepped()
                .keeping(&root)
                .watching(held.clone())
                .capturing(TestCapture {
                    opening_reporter: Some(Arc::new(Mutex::new(opened_sender.clone()))),
                    ..TestCapture::with(vec![wi_fi()], Opening::Delivers(vec![peer_datagram()]))
                })
                .parts()
        };
        let (is_interrupted, seen) = released_when_waiting_for_the_lists(entered, release, &opened);
        let outcome = run_creating_with(
            &["watch", "--for", "1"],
            parts,
            "",
            crate::recording::create,
            crate::recording::link,
            is_interrupted,
        );
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert_eq!(
            *seen.lock().expect("the record"),
            vec![(Ok(()), Ok(()))],
            "the capture started while the lists start was held, before watch waited for the lists"
        );
        let first = outcome.output.split("\n\n").next().expect("a frame");
        for expected in [
            "Helsinki, Uusimaa",
            "Device 192.168.137.23, Nokia Shanghai Bell Co., Ltd.",
        ] {
            assert!(first.contains(expected), "{first}");
        }
    }

    #[test]
    fn says_no_watch_problem_when_the_served_network_watches_reach() {
        let root = fresh();
        let outcome = run_creating(
            &["lists"],
            kept(root, Vec::new(), Vec::new()),
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert!(
            !outcome.output.contains("couldn't watch"),
            "{}",
            outcome.output
        );
    }

    #[test]
    fn details_reads_the_cached_lists_before_it_names_a_place() {
        let root = fresh();
        assert_eq!(
            run_creating(
                &["lists"],
                kept(root.clone(), Vec::new(), Vec::new()),
                "",
                crate::recording::create
            )
            .code,
            0
        );
        let (held, entered, release) = held_root();
        let parts = move || {
            crate::test_support::stepped()
                .keeping(&root)
                .watching(held.clone())
                .capturing(TestCapture::with(vec![], Opening::Panics))
                .parts()
        };
        let (_opener, opened) = mpsc::channel();
        let (is_interrupted, seen) =
            released_when_waiting_for_the_lists(entered, release, &Arc::new(Mutex::new(opened)));
        let outcome = run_creating_with(
            &["details", "1.2.3.4"],
            parts,
            "",
            crate::recording::create,
            crate::recording::link,
            is_interrupted,
        );
        assert_eq!(
            *seen.lock().expect("the record"),
            vec![(Ok(()), Err(TryRecvError::Empty))],
            "details waited for the lists while the lists start was held"
        );
        assert!(
            outcome
                .output
                .contains("Region and city     Helsinki, Uusimaa"),
            "{}",
            outcome.output
        );
    }

    #[test]
    fn names_the_zone_and_the_local_time_of_two_cities_and_none_for_a_city_without_a_point() {
        let root = fresh();
        let listed = run_creating(
            &["lists"],
            zoned(root.clone()),
            "",
            crate::recording::create,
        );
        assert_eq!(listed.code, 0, "{}", listed.errors);
        for (address, city, zone, local) in [
            (
                "5.6.7.8",
                "Dallas, Texas",
                "America/Chicago",
                "Saturday 6:00 AM, UTC-6",
            ),
            (
                "9.10.11.12",
                "Denver, Colorado",
                "America/Denver",
                "Saturday 5:00 AM, UTC-7",
            ),
        ] {
            let details = run_creating(
                &["details", address],
                zoned(root.clone()),
                "",
                crate::recording::create,
            );
            assert!(
                details.output.contains(&format!(
                    "  Region and city     {city}\n  Time zone           {zone}, from GeoNames cities5000, 2026-11-15\n  Local time          {local}, from Windows' time zone rules\n"
                )),
                "{}",
                details.output
            );
            let peer = run_creating(
                &["peer", "--peer", address],
                zoned(root.clone()),
                "",
                crate::recording::create,
            );
            let lines: Vec<&str> = peer.output.lines().collect();
            for line in [
                format!("Time zone: {zone}, from GeoNames cities5000, 2026-11-15"),
                format!("Local time: {local}, from Windows' time zone rules"),
            ] {
                assert!(lines.contains(&line.as_str()), "{line}\n{}", peer.output);
            }
        }
        let details = run_creating(
            &["details", "13.14.15.16"],
            zoned(root.clone()),
            "",
            crate::recording::create,
        );
        assert!(
            details.output.contains(
                "  Region and city     Helsinki, Uusimaa\n  Time zone           Unknown\n  Local time          Unknown\n"
            ),
            "{}",
            details.output
        );
        let peer = run_creating(
            &["peer", "--peer", "13.14.15.16"],
            zoned(root),
            "",
            crate::recording::create,
        );
        assert!(
            peer.output
                .lines()
                .any(|line| line.starts_with("Region and city: Helsinki, Uusimaa, from ")),
            "{}",
            peer.output
        );
        assert!(
            !peer
                .output
                .lines()
                .any(|line| line.starts_with("Time zone") || line.starts_with("Local time")),
            "{}",
            peer.output
        );
    }

    #[test]
    fn types_each_address_from_the_lists_it_kept() {
        let root = fresh();
        assert_eq!(
            run_creating(
                &["lists"],
                kept(root.clone(), Vec::new(), Vec::new()),
                "",
                crate::recording::create
            )
            .code,
            0
        );
        let outcome = run_creating(
            &[
                "type",
                "173.245.48.1",
                "192.168.1.1",
                "8.8.8.8",
                "2001:db8::1",
                "104.28.0.5",
            ],
            kept(root, Vec::new(), Vec::new()),
            "",
            crate::recording::create,
        );
        assert_eq!(
            outcome.output,
            "173.245.48.1     Hosting, Cloudflare\n192.168.1.1      Local, IANA\n8.8.8.8          Unknown (provisional)\n2001:db8::1      Local, IANA\n104.28.0.5       Unknown (provisional)\n"
        );
        for (arguments, error) in [
            (vec!["type"], "Give at least one IPv4 or IPv6 address."),
            (
                vec!["type", "nowhere"],
                "nowhere is no IPv4 or IPv6 address.",
            ),
            (vec!["types"], "--for is needed, in seconds."),
        ] {
            let outcome = run_creating(&arguments, || unreachable!(), "", crate::recording::create);
            assert_eq!(outcome.code, 2);
            assert!(outcome.errors.starts_with(error), "{}", outcome.errors);
        }
    }

    #[test]
    fn types_a_mobile_address_from_the_lookups_it_asks() {
        let root = fresh();
        assert_eq!(
            run_creating(
                &["lists"],
                kept(root.clone(), Vec::new(), Vec::new()),
                "",
                crate::recording::create
            )
            .code,
            0
        );
        let outcome = run_creating(
            &["type", "81.2.69.160"],
            kept_with(
                root,
                Vec::new(),
                Vec::new(),
                ScriptedLookups::default()
                    .pointing(IpAddr::V4(MOBILE_ADDRESS), &[MOBILE_NAME])
                    .addressing(MOBILE_NAME, &[IpAddr::V4(MOBILE_ADDRESS)]),
            ),
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert_eq!(
            outcome.output,
            "81.2.69.160      Mobile, reverse DNS (location unreliable)\n"
        );
    }

    #[test]
    fn shows_each_peers_city_and_each_local_devices_maker() {
        let root = fresh();
        assert_eq!(
            run_creating(
                &["lists"],
                kept(root.clone(), vec![wi_fi()], Vec::new()),
                "",
                crate::recording::create
            )
            .code,
            0
        );
        let from = |local: [u8; 4], hardware: [u8; 6], remote: [u8; 4]| {
            CaptureEvent::Datagram(Datagram {
                ports: sniffer_engine::datagram::Ports {
                    local: 6672,
                    remote: 6672,
                },
                local: Ipv4Addr::from(local).into(),
                hardware: Some(hardware),
                time: now(),
                ..Datagram::sample(Ipv4Addr::from(remote).into())
            })
        };
        let outcome = run_creating(
            &["watch", "--for", "1"],
            kept(
                root,
                vec![wi_fi()],
                vec![
                    from(
                        [192, 168, 137, 23],
                        [0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03],
                        [1, 2, 3, 4],
                    ),
                    from(
                        [192, 168, 137, 50],
                        [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                        [9, 9, 9, 9],
                    ),
                ],
            ),
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        for expected in [
            "Country  City",
            "Helsinki, Uusimaa",
            "Device 192.168.137.23, Nokia Shanghai Bell Co., Ltd., from IEEE ieee-oui, ",
            "Device 192.168.137.50\n",
        ] {
            assert!(outcome.output.contains(expected), "{}", outcome.output);
        }
    }

    #[test]
    fn types_every_peer_of_a_capture() {
        let root = fresh();
        assert_eq!(
            run_creating(
                &["lists"],
                kept(root.clone(), Vec::new(), Vec::new()),
                "",
                crate::recording::create
            )
            .code,
            0
        );
        let peer = CaptureEvent::Datagram(Datagram {
            time: now(),
            ..Datagram::sample(Ipv4Addr::new(173, 245, 48, 1).into())
        });
        let outcome = run_creating(
            &["types", "--for", "1"],
            kept(root.clone(), vec![wi_fi()], vec![peer]),
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 0);
        assert!(
            outcome.output.contains("\n1 peer\n")
                && outcome
                    .output
                    .ends_with("\n173.245.48.1     Hosting, Cloudflare\n"),
            "{}",
            outcome.output
        );
        let unable = run_creating(
            &["types", "--for", "60"],
            kept(root, Vec::new(), Vec::new()),
            "",
            crate::recording::create,
        );
        assert_eq!(unable.code, 1);
        assert!(
            unable
                .output
                .contains("No console adapter and no internet connection"),
            "{}",
            unable.output
        );
    }

    #[test]
    fn says_when_the_capture_service_stops_like_watch() {
        let outcome = run_creating(
            &["types", "--for", "1"],
            || {
                crate::test_support::engine(TestCapture::with(vec![wi_fi()], Opening::Panics))
                    .parts()
            },
            "",
            crate::recording::create,
        );
        assert_eq!(
            (outcome.code, outcome.errors.as_str()),
            (
                1,
                "Sniffer's capturing service stopped: the capture can't open\n"
            )
        );
    }

    #[test]
    fn says_when_the_capture_stops_after_it_starts() {
        let (release, gate) = mpsc::channel();
        let gate = Arc::new(Mutex::new(gate));
        let (opened_sender, opened) = mpsc::channel();
        let parts = move || {
            crate::test_support::engine(TestCapture {
                opening_reporter: Some(Arc::new(Mutex::new(opened_sender.clone()))),
                opening_gate: Some(Arc::clone(&gate)),
                ..TestCapture::with(vec![wi_fi()], Opening::Panics)
            })
            .parts()
        };
        let runner = thread::spawn(move || {
            run_creating(
                &["types", "--for", "1"],
                parts,
                "",
                crate::recording::create,
            )
        });
        opened.recv_timeout(PATIENCE).expect("the capture starts");
        release.send(()).expect("the capture continues");
        let outcome = runner.join().expect("the command ends");
        assert_eq!(
            (outcome.code, outcome.errors.as_str()),
            (
                1,
                "Sniffer's capturing service stopped: the capture can't open\n"
            )
        );
    }

    fn datagram(remote: [u8; 4]) -> CaptureEvent {
        CaptureEvent::Datagram(Datagram {
            time: now(),
            ..Datagram::sample(Ipv4Addr::from(remote).into())
        })
    }

    #[test]
    fn hides_peers_by_rule_and_still_counts_them() {
        let root = fresh();
        assert_eq!(
            run_creating(
                &["lists"],
                kept(root.clone(), Vec::new(), Vec::new()),
                "",
                crate::recording::create
            )
            .code,
            0
        );
        let outcome = run_creating(
            &[
                "types",
                "--for",
                "1",
                "--hide-type",
                "hosting",
                "--hide-block",
                "8.8.8.0/24",
                "--hide-organization",
                "Example Hosting",
            ],
            kept(
                root,
                vec![wi_fi()],
                vec![
                    datagram([173, 245, 48, 1]),
                    datagram([8, 8, 8, 8]),
                    datagram([9, 9, 9, 9]),
                ],
            ),
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert!(outcome.output.contains("\n3 peers\n"), "{}", outcome.output);
        for hidden in ["173.245.48.1", "8.8.8.8"] {
            assert_eq!(
                outcome.output.matches(hidden).count(),
                1,
                "{}",
                outcome.output
            );
        }
        assert!(
            outcome.output.ends_with(
                "9.9.9.9          Unknown (provisional)\n\
                 2 hidden\n\
                 173.245.48.1     Hosting, Cloudflare, hidden by rule 1: type Hosting\n\
                 8.8.8.8          Unknown (provisional), hidden by rule 2: block 8.8.8.0/24\n"
            ),
            "{}",
            outcome.output
        );
    }

    #[test]
    fn keeps_each_hide_rule_for_the_next_run() {
        let root = fresh();
        let run = |arguments: &[&str]| {
            run_creating(
                arguments,
                kept(root.clone(), vec![wi_fi()], vec![datagram([9, 9, 9, 9])]),
                "",
                crate::recording::create,
            )
        };
        assert_eq!(run(&["lists"]).code, 0);
        let hiding = ["types", "--for", "1", "--hide-address", "9.9.9.9"];
        for outcome in [run(&hiding), run(&hiding), run(&["types", "--for", "1"])] {
            assert_eq!(outcome.code, 0, "{}", outcome.errors);
            assert!(
                outcome.output.ends_with(
                    "1 hidden\n\
                     9.9.9.9          Unknown (provisional), hidden by rule 1: address 9.9.9.9\n"
                ),
                "{}",
                outcome.output
            );
        }
    }

    #[test]
    fn hides_peers_by_country_and_by_port_keeps_both_rules_and_removes_each() {
        let root = fresh();
        let run = |arguments: &[&str]| {
            run_creating(
                arguments,
                kept(
                    root.clone(),
                    vec![wi_fi()],
                    vec![peer_datagram(), datagram([9, 9, 9, 9])],
                ),
                "",
                crate::recording::create,
            )
        };
        assert_eq!(run(&["lists"]).code, 0);
        let hiding = run(&[
            "types",
            "--for",
            "1",
            "--hide-country",
            "fi",
            "--hide-port",
            "3074/udp",
        ]);
        assert_eq!(hiding.code, 0, "{}", hiding.errors);
        assert!(hiding.output.contains("\n2 hidden\n"), "{}", hiding.output);
        assert!(
            hiding.output.contains("hidden by rule 1: country FI"),
            "{}",
            hiding.output
        );
        assert!(
            hiding.output.contains("hidden by rule 2: port 3074/udp"),
            "{}",
            hiding.output
        );
        let kept_for_next_run = run(&["types", "--for", "1"]);
        assert_eq!(kept_for_next_run.output, hiding.output);
        let listed = run(&["rules"]);
        assert_eq!(listed.code, 0, "{}", listed.errors);
        assert_eq!(listed.output, "rule 1: country FI\nrule 2: port 3074/udp\n");
        let removed = run(&["unhide", "country", "FI"]);
        assert_eq!(removed.code, 0, "{}", removed.errors);
        assert_eq!(
            removed.output,
            "The rule for country FI hides no peer from now on.\n"
        );
        let after = run(&["types", "--for", "1"]);
        assert!(after.output.contains("\n1 hidden\n"), "{}", after.output);
        assert!(!after.output.contains("country FI"), "{}", after.output);
        let removed = run(&["unhide", "port", "3074/udp"]);
        assert_eq!(removed.code, 0, "{}", removed.errors);
        assert!(!run(&["types", "--for", "1"]).output.contains("hidden"));
        assert_eq!(run(&["unhide", "port", "3074/udp"]).code, 1);
        assert_eq!(run(&["rules"]).output, "No hide rules are kept.\n");
        let refused = run(&["rules", "--for", "1"]);
        assert_eq!(refused.code, 2);
        assert!(refused.errors.contains("--for"), "{}", refused.errors);
    }

    #[test]
    fn refuses_a_country_or_port_rule_it_cannot_read() {
        for (option, given, expects) in [
            (
                "--hide-country",
                "Finland",
                "a two-letter country code like FI",
            ),
            ("--hide-port", "70000", "a port from 0 to 65535"),
            ("--hide-port", "3074/icmp", "a port from 0 to 65535"),
        ] {
            let refused = run_creating(
                &["types", "--for", "1", option, given],
                served(),
                "",
                crate::recording::create,
            );
            assert_eq!(refused.code, 2, "{option} {given}");
            assert!(
                refused
                    .errors
                    .starts_with(&format!("{option} takes {expects}")),
                "{}",
                refused.errors
            );
        }
    }

    #[test]
    fn a_refused_types_command_keeps_no_hide_rule() {
        let root = fresh();
        let run = |arguments: &[&str]| {
            run_creating(
                arguments,
                kept(root.clone(), Vec::new(), Vec::new()),
                "",
                crate::recording::create,
            )
        };
        let refused = run(&[
            "types",
            "--for",
            "0",
            "--hide-address",
            "9.9.9.9",
            "--hide-network",
            "AS46555",
        ]);
        assert_eq!(refused.code, 2, "{}", refused.errors);
        assert!(
            refused.errors.contains("add network:AS46555 to --confirm."),
            "{}",
            refused.errors
        );
        let unhidden = run(&["unhide", "address", "9.9.9.9"]);
        assert_eq!(
            unhidden.errors, "No kept hide rule hides address 9.9.9.9.\n",
            "the refused command kept its first rule: {}",
            unhidden.output
        );
        let stray = run(&[
            "types",
            "--for",
            "0",
            "--hide-address",
            "1.1.1.1",
            "--confirm",
            "address:1.1.1.1",
        ]);
        assert_eq!(stray.code, 2, "{}", stray.errors);
        let unhidden = run(&["unhide", "address", "1.1.1.1"]);
        assert_eq!(
            unhidden.errors, "No kept hide rule hides address 1.1.1.1.\n",
            "the refused command kept its rule: {}",
            unhidden.output
        );
    }

    #[test]
    fn a_types_command_that_cannot_save_every_rule_saves_none() {
        let root = fresh();
        let run = |arguments: &[&str]| {
            run_creating(
                arguments,
                kept(root.clone(), Vec::new(), Vec::new()),
                "",
                crate::recording::create,
            )
        };
        assert_eq!(run(&["lists"]).code, 0);
        assert_eq!(refuse_rule(&root.folders(), "203.0.113.9"), Ok(()));
        let refused = run(&[
            "types",
            "--for",
            "0",
            "--hide-type",
            "hosting",
            "--hide-address",
            "203.0.113.9",
        ]);
        assert_eq!(refused.code, 1, "{}", refused.errors);
        assert_eq!(refused.errors, "That hide rule already exists.\n");
        let unhidden = run(&["unhide", "type", "hosting"]);
        assert_eq!(
            unhidden.errors, "No kept hide rule hides type Hosting.\n",
            "the refused command kept its first rule: {}",
            unhidden.output
        );
    }

    #[test]
    fn saves_and_removes_an_ipv6_address_and_block_rule() {
        let root = fresh();
        let run = |arguments: &[&str]| {
            run_creating(
                arguments,
                kept(root.clone(), vec![wi_fi()], Vec::new()),
                "",
                crate::recording::create,
            )
        };
        for (option, kind, given) in [
            ("--hide-address", "address", "2001:4860:4860::8888"),
            ("--hide-block", "block", "2001:4860::/32"),
        ] {
            let added = run(&["types", "--for", "1", option, given]);
            assert_eq!(added.code, 0, "{}", added.errors);
            let removed = run(&["unhide", kind, given]);
            assert_eq!(removed.code, 0, "{}", removed.errors);
            assert!(
                removed
                    .output
                    .contains(&format!("The rule for {kind} {given} hides no peer")),
                "{}",
                removed.output
            );
            assert_eq!(run(&["unhide", kind, given]).code, 1);
        }
    }

    #[test]
    fn warns_before_hiding_a_game_server_network_until_confirmed() {
        for (rule, confirmation, warning) in [
            (
                ["--hide-network", "AS46555"],
                "network:AS46555",
                "--hide-network AS46555 would hide Game server networks: Rockstar AS46555.",
            ),
            (
                ["--hide-type", "game-server"],
                "type:game-server",
                "--hide-type game-server would hide Game server networks: Rockstar AS46555, Rockstar AS202021,",
            ),
        ] {
            let mut arguments = vec!["types", "--for", "0"];
            arguments.extend(rule);
            let warned = run_creating(&arguments, served(), "", crate::recording::create);
            assert_eq!(warned.code, 2);
            assert!(
                warned.errors.starts_with(warning)
                    && warned
                        .errors
                        .contains(&format!("add {confirmation} to --confirm.")),
                "{}",
                warned.errors
            );
            arguments.extend(["--confirm", confirmation]);
            let confirmed = run_creating(&arguments, served(), "", crate::recording::create);
            assert_eq!(confirmed.code, 1, "{}", confirmed.errors);
            assert!(confirmed.errors.is_empty(), "{}", confirmed.errors);
        }
        let both = run_creating(
            &[
                "types",
                "--for",
                "0",
                "--hide-network",
                "AS46555",
                "--hide-type",
                "game-server",
                "--confirm",
                "type:game-server,network:AS46555",
            ],
            served(),
            "",
            crate::recording::create,
        );
        assert!(both.errors.is_empty(), "{}", both.errors);
        let unneeded = run_creating(
            &[
                "types",
                "--for",
                "0",
                "--hide-address",
                "1.1.1.1",
                "--confirm",
                "address:1.1.1.1",
            ],
            served(),
            "",
            crate::recording::create,
        );
        assert_eq!(unneeded.code, 2);
        assert!(
            unneeded
                .errors
                .starts_with("--confirm address:1.1.1.1 confirms no rule that warns."),
            "{}",
            unneeded.errors
        );
    }

    #[test]
    fn refuses_each_hiding_rule_it_cannot_read() {
        for (rule, error) in [
            (
                ["--hide-address", "nowhere"],
                "--hide-address takes an IP address, not nowhere.",
            ),
            (
                ["--hide-block", "1.2.3.4/40"],
                "--hide-block takes an IP block like 203.0.113.0/24 or 2001:db8::/32, not 1.2.3.4/40.",
            ),
            (
                ["--hide-network", "ASX"],
                "--hide-network takes an AS number like AS46555, not ASX.",
            ),
            (
                ["--hide-organization", " "],
                "--hide-organization takes an organization's name, not  .",
            ),
            (
                ["--confirm", "nonsense"],
                "--confirm nonsense confirms no rule that warns.",
            ),
            (
                ["--hide-type", "robots"],
                "--hide-type takes one of local, game-server, relay, vpn, satellite, hosting, mobile, education, isp, unknown, not robots.",
            ),
        ] {
            let mut arguments = vec!["types", "--for", "0"];
            arguments.extend(rule);
            let refused = run_creating(&arguments, || unreachable!(), "", crate::recording::create);
            assert_eq!(refused.code, 2);
            assert!(refused.errors.starts_with(error), "{}", refused.errors);
        }
    }

    #[test]
    fn reads_a_hidden_type_by_its_key_or_its_shown_name() {
        for (typed, ip_type) in [
            ("game-server", IpType::GameServer),
            ("Game server", IpType::GameServer),
            ("  vpn ", IpType::Vpn),
            ("ISP", IpType::Isp),
        ] {
            assert_eq!(
                parsed_target(RuleKind::Type, typed),
                Some(Target::Type(ip_type)),
                "{typed}"
            );
        }
        assert_eq!(parsed_target(RuleKind::Type, "robots"), None);
        assert_eq!(parsed_target(RuleKind::Network, "Game server"), None);
    }

    #[test]
    fn reads_types_and_confirmations_through_one_grammar() {
        for typed in ["hosting", "Hosting"] {
            let accepted = run_creating(
                &["types", "--for", "0", "--hide-type", typed],
                served(),
                "",
                crate::recording::create,
            );
            assert_eq!(accepted.code, 1, "{}", accepted.errors);
            assert!(accepted.errors.is_empty(), "{}", accepted.errors);
        }
        let confirmed = run_creating(
            &[
                "types",
                "--for",
                "0",
                "--hide-network",
                "46555",
                "--confirm",
                "network:AS46555",
            ],
            served(),
            "",
            crate::recording::create,
        );
        assert_eq!(confirmed.code, 1, "{}", confirmed.errors);
        assert!(confirmed.errors.is_empty(), "{}", confirmed.errors);
    }

    #[test]
    fn names_unhide_when_the_rule_is_not_one() {
        let refused = run_creating(
            &["unhide", "address", "nowhere"],
            served(),
            "",
            crate::recording::create,
        );
        assert_eq!(refused.code, 2);
        assert!(
            refused
                .errors
                .starts_with("unhide address takes an IP address, not nowhere."),
            "{}",
            refused.errors
        );
    }

    #[test]
    fn warns_before_hiding_a_game_server_address_block_or_organization_until_confirmed() {
        for (rule, confirmation, warning) in [
            (
                ["--hide-address", "104.255.104.10"],
                "address:104.255.104.10",
                "--hide-address 104.255.104.10 would hide Game server networks: Rockstar AS46555.",
            ),
            (
                ["--hide-block", "104.255.104.0/24"],
                "block:104.255.104.0/24",
                "--hide-block 104.255.104.0/24 would hide Game server networks: Rockstar AS46555.",
            ),
            (
                ["--hide-organization", "Rockstar"],
                "organization:Rockstar",
                "--hide-organization Rockstar would hide Game server networks: Rockstar AS46555, Rockstar AS202021.",
            ),
            (
                ["--hide-organization", "Rockstar Games, Inc."],
                "organization:Rockstar Games, Inc.",
                "--hide-organization Rockstar Games, Inc. would hide Game server networks: Rockstar AS46555, Rockstar AS202021.",
            ),
        ] {
            let mut arguments = vec!["types", "--for", "0"];
            arguments.extend(rule);
            let warned = run_creating(&arguments, served(), "", crate::recording::create);
            assert_eq!(warned.code, 2);
            assert!(
                warned.errors.starts_with(warning)
                    && warned
                        .errors
                        .contains(&format!("add {confirmation} to --confirm.")),
                "{}",
                warned.errors
            );
            arguments.extend(["--confirm", confirmation]);
            let confirmed = run_creating(&arguments, served(), "", crate::recording::create);
            assert_eq!(confirmed.code, 1, "{}", confirmed.errors);
            assert!(confirmed.errors.is_empty(), "{}", confirmed.errors);
        }
    }

    #[test]
    fn prints_every_list_with_its_age_records_and_last_error() {
        let outcome = run_creating(&["lists"], served(), "", crate::recording::create);
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        let lines: Vec<&str> = outcome.output.lines().collect();
        assert!(
            lines.iter().any(|line| line.starts_with("cloudflare ")
                && line.contains("Updated ")
                && line.contains("  4")),
            "{}",
            outcome.output
        );
        assert!(lines.iter().any(|line| line.starts_with("nordvpn ")
            && line.contains("Not downloaded yet")
            && line.ends_with("the server answered 404")));
        assert!(
            lines
                .iter()
                .any(|line| line.starts_with("iana ") && line.contains("Built in"))
        );
        assert!(
            outcome.output.contains(
                "\nCredits\n\ngluetun:\nMIT License\n\nCopyright (c) 2026 Quentin McGaw\n"
            )
        );
        assert!(outcome.output.contains("\n\nbrianhama:\nMIT License\n"));
        assert!(
            outcome
                .output
                .contains("DB-IP:\nIP Geolocation by DB-IP, https://db-ip.com, under CC BY 4.0, https://creativecommons.org/licenses/by/4.0/.")
        );
    }

    #[test]
    fn tries_a_list_once_from_another_address_and_keeps_nothing() {
        let parts = served();
        let refused = run_creating(
            &[
                "lists",
                "--try",
                "cloudflare",
                "--from",
                "https://example.com/page",
            ],
            parts,
            "",
            crate::recording::create,
        );
        assert!(refused.output.contains("Tried cloudflare once from https://example.com/page: refused, the download isn't the list: not JSON at byte 0; the list in use is unchanged."), "{}", refused.output);
        assert!(
            refused
                .output
                .lines()
                .any(|line| line.starts_with("cloudflare ") && line.contains("  4"))
        );
        let accepted = run_creating(
            &[
                "lists",
                "--try",
                "cloudflare",
                "--from",
                "https://api.cloudflare.com/client/v4/ips",
            ],
            served(),
            "",
            crate::recording::create,
        );
        assert!(
            accepted
                .output
                .contains("it reads as 4 records, and Sniffer kept nothing from it."),
            "{}",
            accepted.output
        );
        assert_eq!(accepted.code, 0, "{}", accepted.errors);
        let unknown = run_creating(
            &[
                "lists",
                "--try",
                "nothing",
                "--from",
                "https://example.com/",
            ],
            served(),
            "",
            crate::recording::create,
        );
        assert!(
            unknown
                .output
                .contains("refused, no list is named nothing;")
        );
    }

    #[test]
    fn a_trial_that_is_refused_exits_with_1() {
        let unknown = run_creating(
            &[
                "lists",
                "--try",
                "nothing",
                "--from",
                "https://example.com/",
            ],
            served(),
            "",
            crate::recording::create,
        );
        assert!(
            unknown
                .output
                .contains("refused, no list is named nothing;"),
            "{}",
            unknown.output
        );
        assert_eq!(unknown.code, 1);
    }

    #[test]
    fn refuses_options_it_cannot_follow() {
        for (arguments, message) in [
            (
                vec!["lists", "--try", "cloudflare"],
                "--try and --from go together.",
            ),
            (
                vec![
                    "lists",
                    "--try",
                    "cloudflare",
                    "--from",
                    "http://example.com/",
                ],
                "--from takes an HTTPS address, not http://example.com/.",
            ),
            (
                vec!["lists", "--for", "soon"],
                "--for takes a whole number of seconds, not soon.",
            ),
        ] {
            let outcome = run_creating(&arguments, || unreachable!(), "", crate::recording::create);
            assert_eq!(outcome.code, 2);
            assert!(outcome.errors.starts_with(message), "{}", outcome.errors);
        }
    }

    #[test]
    fn refuses_a_duration_no_deadline_can_hold() {
        for arguments in [
            ["lists", "--for", "18446744073709551615"],
            ["types", "--for", "18446744073709551615"],
        ] {
            let outcome = run_without_engine(&arguments);
            assert_eq!(outcome.code, 2);
            assert_eq!(outcome.output, "");
            assert!(
                outcome.errors.starts_with(
                    "--for takes a number of seconds Sniffer can wait, not 18446744073709551615.\nUsage: sniffer "
                ),
                "{}",
                outcome.errors
            );
        }
    }

    #[test]
    fn says_when_a_trial_thread_stops_before_it_answers() {
        let outcome = run_creating(
            &[
                "lists",
                "--try",
                "cloudflare",
                "--from",
                "https://example.com/panic",
            ],
            served(),
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 1, "{}", outcome.errors);
        assert!(
            outcome.output.contains(
                "Tried cloudflare once from https://example.com/panic: refused, Sniffer's trial thread stopped before it answered; the list in use is unchanged."
            ),
            "{}",
            outcome.output
        );
    }

    #[test]
    fn a_trial_stops_with_the_reason_its_lists_service_stopped() {
        let outcome = run_creating(
            &[
                "lists",
                "--try",
                "cloudflare",
                "--from",
                "https://example.com/",
            ],
            || {
                crate::test_support::engine(TestCapture::with(vec![wi_fi()], Opening::Panics))
                    .with_folders(Err(sniffer_engine::folders::FolderError::Windows(
                        sniffer_engine::message::Message::new("this test keeps no lists"),
                    )))
                    .watching(
                        ScriptedNetwork::refusing(NO_SERVER)
                            .without_watch()
                            .dying_in_exchange("the lists service died during a trial"),
                    )
                    .parts()
            },
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 1, "{}", outcome.errors);
        assert_eq!(outcome.output, "");
        assert_eq!(
            outcome.errors,
            "Sniffer's lists service stopped: the lists service died during a trial\n"
        );
    }

    #[test]
    fn an_interrupt_ends_the_wait_for_a_trial_answer() {
        let sniffer = Sniffer::assemble(
            crate::test_support::engine(TestCapture::with(vec![wi_fi()], Opening::Panics)).parts(),
            None,
        )
        .expect("the Sniffer starts");
        assert_eq!(
            sniffer.ready(
                &[Need::Tried {
                    key: "cloudflare".to_owned(),
                    from: HttpsAddress::parse("https://example.com/").expect("an HTTPS address"),
                }],
                None,
                &is_always_interrupted
            ),
            Readiness::Interrupted
        );
        let _ = sniffer.stop();
    }

    #[test]
    fn a_trial_does_not_read_an_earlier_trials_answer() {
        let root = fresh();
        let sniffer = Sniffer::assemble(
            crate::test_support::engine(TestCapture::with(vec![wi_fi()], Opening::Panics))
                .keeping(&root)
                .watching(served_network())
                .parts(),
            None,
        )
        .expect("the Sniffer starts");
        let tried = Need::Tried {
            key: "cloudflare".to_owned(),
            from: HttpsAddress::parse("https://api.cloudflare.com/client/v4/ips")
                .expect("an HTTPS address"),
        };
        assert_eq!(
            sniffer.ready(
                std::slice::from_ref(&tried),
                None,
                &crate::test_support::is_never_interrupted
            ),
            Readiness::Ready
        );
        assert_eq!(
            sniffer.lists().trial.map(|trial| trial.key),
            Some("cloudflare".to_owned())
        );
        let slow = Need::Tried {
            key: "cloudflare".to_owned(),
            from: HttpsAddress::parse("https://example.com/slow").expect("an HTTPS address"),
        };
        assert_eq!(
            sniffer.ready(
                std::slice::from_ref(&slow),
                Some(sniffer.now().instant),
                &crate::test_support::is_never_interrupted
            ),
            Readiness::Late(slow)
        );
        assert!(
            sniffer
                .lists()
                .trial
                .is_some_and(|trial| trial.key == "cloudflare"),
            "the earlier trial is still kept, which the lists command must not show"
        );
        let _ = sniffer.stop();
    }

    #[test]
    fn stops_waiting_at_its_deadline() {
        let outcome = run_creating(
            &[
                "lists",
                "--for",
                "1",
                "--try",
                "cloudflare",
                "--from",
                "https://example.com/slow",
            ],
            served(),
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 1);
        assert!(outcome.output.starts_with("List "), "{}", outcome.output);
        assert!(
            outcome.output.contains(
                "The trial of cloudflare from https://example.com/slow hadn't finished when Sniffer stopped waiting."
            ),
            "{}",
            outcome.output
        );
    }

    fn is_always_interrupted() -> bool {
        true
    }

    #[test]
    fn a_lists_service_that_loaded_and_then_stopped_still_stops_a_command() {
        let root = fresh();
        let sniffer = Sniffer::assemble(
            crate::test_support::stepped()
                .keeping(&root)
                .watching(
                    ScriptedNetwork::refusing(NO_SERVER)
                        .without_watch()
                        .dying_in_exchange("the lists service died after it loaded"),
                )
                .capturing(TestCapture::with(vec![wi_fi()], Opening::Panics))
                .parts(),
            None,
        )
        .expect("the Sniffer starts");
        let readiness = || {
            sniffer.ready(
                &[Need::Lists],
                None,
                &crate::test_support::is_never_interrupted,
            )
        };
        assert!(crate::test_support::until_true(&sniffer, || readiness() != Readiness::Ready));
        let readiness = readiness();
        assert!(
            matches!(
                &readiness,
                Readiness::Stopped(Why::Service(stopped))
                    if stopped.thread == "lists"
                        && stopped.cause
                        == Cause::Said(Message::new(
                            "the lists service died after it loaded",
                        ))
            ),
            "{readiness:?}"
        );
        assert_eq!(
            crate::waiting::answer(readiness),
            Err(crate::command::CommandFailure::Unable(
                "Sniffer's lists service stopped: the lists service died after it loaded"
                    .to_owned()
            ))
        );
        let _ = sniffer.stop();
    }

    #[test]
    fn stops_with_the_reason_its_lists_service_stopped() {
        for arguments in [
            vec!["lists"],
            vec!["type", "192.168.1.1"],
            vec!["types", "--for", "0"],
            vec!["watch", "--for", "0"],
        ] {
            let outcome = run_creating(
                &arguments,
                || {
                    crate::test_support::engine(TestCapture::with(
                        vec![wi_fi()],
                        Opening::Delivers(Vec::new()),
                    ))
                    .watching(
                        ScriptedNetwork::refusing(NO_SERVER)
                            .dying_in_watch("lists", "the lists service died"),
                    )
                    .parts()
                },
                "",
                crate::recording::create,
            );
            assert_eq!(outcome.code, 1, "{}", outcome.errors);
            assert_eq!(outcome.output, "");
            assert_eq!(
                outcome.errors,
                "Sniffer's lists service stopped: the lists service died\n"
            );
        }
    }

    #[test]
    fn types_stops_with_the_reason_its_capture_service_stopped() {
        let outcome = run_creating(
            &["types", "--for", "3"],
            || {
                crate::test_support::engine(TestCapture {
                    panics_on_list: Some(2),
                    ..TestCapture::with(vec![wi_fi()], Opening::Lists(vec![wi_fi()]))
                })
                .parts()
            },
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 1, "{}", outcome.errors);
        assert_eq!(outcome.output, "");
        assert_eq!(
            outcome.errors,
            "Sniffer's capturing service stopped: the adapter list can't be read\n"
        );
    }

    #[test]
    fn says_what_keeps_it_from_refreshing() {
        let outcome = run_creating(
            &[
                "lists",
                "--try",
                "cloudflare",
                "--from",
                "https://api.cloudflare.com/client/v4/ips",
            ],
            || {
                crate::test_support::stepped()
                    .with_folders(Err(sniffer_engine::folders::FolderError::Windows(
                        sniffer_engine::message::Message::new("this test keeps no history"),
                    )))
                    .watching(ScriptedNetwork::offline())
                    .capturing(TestCapture::with(Vec::new(), Opening::Delivers(Vec::new())))
                    .parts()
            },
            "",
            crate::recording::create,
        );
        for expected in [
            "\ncloudflare ",
            "Sniffer couldn't find its cache folder: this test keeps no history",
            "refused, Sniffer couldn't open Windows' HTTP stack: the tests reach no server;",
            "IP Geolocation by DB-IP",
        ] {
            assert!(outcome.output.contains(expected), "{}", outcome.output);
        }
    }

    #[test]
    fn says_when_it_cannot_hash_a_list_download() {
        let root = fresh();
        let refusing = move || {
            crate::test_support::stepped()
                .capturing(TestCapture::with(Vec::new(), Opening::Delivers(Vec::new())))
                .keeping(&root)
                .watching(served_network())
                .hashing(KnownDigests::refusing())
                .parts()
        };
        let outcome = run_creating(&["lists"], refusing, "", crate::recording::create);
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert!(
            outcome
                .output
                .lines()
                .any(|line| line.starts_with("origin-asn ")
                    && line.contains("Sniffer couldn't hash the download to check it")),
            "{}",
            outcome.output
        );
    }

    fn fixed(cases: u32) -> ProptestConfig {
        ProptestConfig {
            cases,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    fn a_target() -> impl Strategy<Value = Target> {
        prop_oneof![
            any::<u32>().prop_map(|bits| Target::Address(Ipv4Addr::from_bits(bits).into())),
            (any::<u32>(), 0_u8..=32).prop_map(|(bits, prefix_length)| Target::Block(
                AddressBlock::new(Ipv4Addr::from_bits(bits), prefix_length).expect("a block")
            )),
            any::<u32>().prop_map(|number| Target::Network(AsNumber(number))),
            "[a-z][a-z ]{0,10}[a-z]".prop_map(Target::Organization),
            prop::sample::select(IpType::VARIANTS.to_vec()).prop_map(Target::Type),
            "[A-Z]{2}".prop_map(|code| Target::Country(Country { code })),
            (
                any::<u16>(),
                prop::option::of(prop::sample::select(Protocol::VARIANTS))
            )
                .prop_map(|(port, protocol)| Target::Port { port, protocol }),
        ]
    }

    proptest! {
        #![proptest_config(fixed(256))]

        #[test]
        fn reads_back_every_confirmation_it_writes(
            targets in prop::collection::vec(a_target(), 1..4),
        ) {
            let entries: Vec<String> = targets.iter().map(Target::entry).collect();
            for (target, entry) in targets.iter().zip(&entries) {
                prop_assert_eq!(Target::from_entry(entry), Some(target.clone()), "{}", entry);
            }
            let given = entries.join(",");
            let arguments = [CONFIRM_FLAG.to_owned(), given.clone()];
            let options =
                crate::command::options(&arguments, &[CONFIRM_FLAG]).expect("a confirmation");
            let expected: Vec<&str> = entries.iter().map(String::as_str).collect();
            prop_assert_eq!(confirmed(&options), expected, "{}", given);
        }

        #[test]
        fn splits_only_at_a_comma_before_a_rule_kind(given in any::<String>()) {
            prop_assume!(!given.starts_with("--"));
            let arguments = [CONFIRM_FLAG.to_owned(), given.clone()];
            let options =
                crate::command::options(&arguments, &[CONFIRM_FLAG]).expect("a confirmation");
            let parts = confirmed(&options);
            prop_assert_eq!(parts.join(","), given.as_str(), "{}", given);
            for part in parts.iter().skip(1) {
                let (kind, _) = part.split_once(':').expect("a later rule's kind");
                prop_assert!(
                    RuleKind::named(kind).is_some_and(|named| named.name().eq_ignore_ascii_case(kind)),
                    "{}",
                    given
                );
            }
            for part in &parts {
                for (comma, _) in part.match_indices(',') {
                    let rest = part.get(comma + 1..).unwrap_or_default();
                    let is_rule = rest
                        .split_once(':')
                        .is_some_and(|(kind, _)| RuleKind::named(kind).is_some());
                    prop_assert!(!is_rule, "{}", given);
                }
            }
            let _ = Target::from_entry(&given);
        }
    }
}
