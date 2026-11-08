use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Write;
use std::iter;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant, SystemTime};

use sniffer_engine::adapter::Choice;
use sniffer_engine::capturing::CaptureState;
use sniffer_engine::http::HttpsAddress;
use sniffer_engine::lists::details::Place;
use sniffer_engine::lists::hiding::{Observed, Proposal, RuleBook, Sorted, Target};
use sniffer_engine::lists::ip_types::{Classification, Lookups, Matched};
use sniffer_engine::lists::{Age, Command as ListsCommand, ListStatus, Lists, Trial, TrialAnswer};
use sniffer_engine::location;
use sniffer_engine::peers::Peers;
use sniffer_engine::service::{Reply, Stopped};
use sniffer_engine::sniffer::Sniffer;
use sniffer_engine::storage::{RuleKey, RuleKind, Stored, StoredRules};

use crate::capture::{await_started, stopped};
use crate::command::{
    Command, Failure, Host, chosen, deadline_after, options, seconds, unwritable, with_engine,
};
use crate::frame::Frame;
use crate::lookups::settle;
use crate::table;
use crate::waiting;

const UNITS: [(u64, &str); 4] = [
    (24 * 60 * 60, "day"),
    (60 * 60, "hour"),
    (60, "minute"),
    (1, "second"),
];

const LISTS_STOPPED: &str = "Sniffer's lists service stopped.";

pub(crate) const COMMANDS: &[Command<'static>] = &[
    Command {
        name: "lists",
        usage: "sniffer lists [--for N] [--try LIST --from ADDRESS]",
        summary: "Refreshes the lists that are due and prints each one's age, records and last error; --try fetches one list once from another HTTPS address and keeps nothing",
        run: lists,
    },
    Command {
        name: "type",
        usage: "sniffer type ADDRESS...",
        summary: "Prints each IPv4 address's IP type and whose list matched",
        run: type_of,
    },
    Command {
        name: "types",
        usage: "sniffer types --for N [--adapter ID] [--hide-KIND RULE, once per kind] [--confirm KIND:RULE,...]",
        summary: "Captures like watch for N seconds, then prints each peer's IP type and whose list matched, hiding peers by address, block, network, organization or type",
        run: types,
    },
    Command {
        name: "unhide",
        usage: "sniffer unhide KIND RULE",
        summary: "Removes the kept hide rule for that address, block, network, organization or type, as a hidden peer's rule names it",
        run: unhide,
    },
];

fn lists(arguments: &[String], output: &mut dyn Write, host: &Host<'_>) -> Result<(), Failure> {
    let options = options(arguments, &["--for", "--try", "--from"])?;
    let longest = seconds(&options)?;
    let asked = match (options.get("--try"), options.get("--from")) {
        (Some(key), Some(from)) => Some((
            (*key).to_owned(),
            HttpsAddress::parse(from).map_err(|_| {
                Failure::Usage(format!("--from takes an HTTPS address, not {from}."))
            })?,
        )),
        (None, None) => None,
        _ => return Err(Failure::Usage("--try and --from go together.".to_owned())),
    };
    let text = with_engine(host, |sniffer| {
        let deadline = longest.map(deadline_after).transpose()?;
        wait(sniffer, host, deadline, Lists::is_idle)?.ready(LISTS_STOPPED)?;
        if let Some((key, from)) = &asked {
            let (reply, _) = Reply::channel(TrialAnswer::Stopped);
            sniffer.lists.send(ListsCommand::Try {
                key: key.clone(),
                from: from.clone(),
                reply,
            });
            wait(sniffer, host, deadline, |lists| lists.trial().is_some())?.ready(LISTS_STOPPED)?;
        }
        Ok(sniffer
            .lists
            .read(|lists| render(lists, (host.clock)(), asked.as_ref())))
    })?;
    write!(output, "{text}").map_err(|error| unwritable(&error))
}

fn type_of(arguments: &[String], output: &mut dyn Write, host: &Host<'_>) -> Result<(), Failure> {
    let addresses = arguments
        .iter()
        .map(|argument| {
            argument
                .parse::<Ipv4Addr>()
                .map_err(|_| Failure::Usage(format!("{argument} is no IPv4 address.")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if addresses.is_empty() {
        return Err(Failure::Usage("Give at least one IPv4 address.".to_owned()));
    }
    let text = with_engine(host, |sniffer| {
        wait_loaded(sniffer, host)?;
        settle(sniffer, host, addresses.iter().copied())?;
        let answered = sniffer
            .lookups
            .read(|lookups| lookups.answered(addresses.iter().copied()));
        Ok(sniffer
            .lists
            .read(|lists| typed_rows(lists, addresses, &answered)))
    })?;
    write!(output, "{text}").map_err(|error| unwritable(&error))
}

fn types(arguments: &[String], output: &mut dyn Write, host: &Host<'_>) -> Result<(), Failure> {
    let mut names = vec!["--adapter", "--for", "--confirm"];
    names.extend(RuleKind::ALL.iter().map(|kind| kind.option()));
    let options = options(arguments, &names)?;
    let longest = seconds(&options)?
        .ok_or_else(|| Failure::Usage("--for is needed, in seconds.".to_owned()))?;
    let confirmed = confirmed(&options);
    let approvals = approvals(arguments, &options, &confirmed)?;
    let choice = chosen(&options).unwrap_or(Choice::Automatic);
    with_engine(host, |sniffer| {
        let mut book = RuleBook::open(Box::new(
            StoredRules::open(&sniffer.storage)
                .map_err(|problem| Failure::Unable(problem.to_string()))?,
        ))
        .map_err(Failure::Unable)?;
        wait_loaded(sniffer, host)?;
        approve(&mut book, approvals, confirmed)?;
        let started = await_started(sniffer, host.is_interrupted, Some(&choice))?;
        if !matches!(
            started.state,
            CaptureState::Stopped | CaptureState::Failed { .. }
        ) {
            let deadline = Some(deadline_after(longest)?);
            let _ = waiting::until(
                &sniffer.changes,
                &sniffer.capture,
                deadline,
                host.is_interrupted,
                |capturing| matches!(capturing.state(), CaptureState::Failed { .. }).then_some(()),
            );
        }
        stopped(sniffer)?;
        let frame = sniffer.capture.read(Frame::of);
        let sorted = sorted(sniffer, &book, &frame.peers);
        let mut rows = sorted.shown.iter().fold(String::new(), |mut rows, peer| {
            let _ = writeln!(rows, "{}", typed_row(peer));
            rows
        });
        rows.push_str(&hidden_rows(&sorted));
        let text = frame.render_shown((host.clock)(), location::locate, |address| {
            sorted.shown.iter().any(|peer| peer.address == address)
        });
        write!(output, "{text}{rows}").map_err(|error| unwritable(&error))?;
        if matches!(
            frame.state,
            CaptureState::Stopped | CaptureState::Failed { .. }
        ) {
            Err(Failure::Reported)
        } else {
            Ok(())
        }
    })
}

fn unhide(arguments: &[String], output: &mut dyn Write, host: &Host<'_>) -> Result<(), Failure> {
    let [kind, given] = arguments else {
        return Err(Failure::Usage(
            "unhide takes a kind and its rule, as a hidden peer's rule names them.".to_owned(),
        ));
    };
    let kind = RuleKind::named(kind).ok_or_else(|| {
        Failure::Usage(format!(
            "{kind} is no kind of rule: address, block, network, organization or type."
        ))
    })?;
    let (key, target) = RuleKey::parse(kind, given).ok_or_else(|| {
        Failure::Usage(format!(
            "unhide {} takes {}, not {given}.",
            kind.name(),
            kind.expects()
        ))
    })?;
    with_engine(host, |sniffer| {
        if let Some(problem) = sniffer.storage.read(|stored| stored.unavailable.clone()) {
            return Err(Failure::Unable(problem.to_string()));
        }
        let mut book = RuleBook::open(Box::new(
            StoredRules::open(&sniffer.storage)
                .map_err(|problem| Failure::Unable(problem.to_string()))?,
        ))
        .map_err(Failure::Unable)?;
        let id = book
            .rules()
            .iter()
            .find(|rule| rule.target == target)
            .map(|rule| rule.id)
            .ok_or_else(|| Failure::Unable(format!("No kept hide rule hides {key}.")))?;
        book.remove(id).map_err(Failure::Unable)?;
        writeln!(output, "The rule for {key} hides no peer from now on.")
            .map_err(|error| unwritable(&error))
    })
}

pub(crate) fn sorted<'book>(
    sniffer: &Sniffer,
    book: &'book RuleBook,
    peers: &Peers,
) -> Sorted<'book> {
    let addresses: Vec<Ipv4Addr> = peers.iter().map(|peer| peer.address).collect();
    let answered = sniffer
        .lookups
        .read(|lookups| lookups.answered(addresses.iter().copied()));
    let observed: Vec<Observed> = sniffer.lists.read(|lists| {
        addresses
            .iter()
            .map(|address| lists.observe(*address, &answered))
            .collect()
    });
    book.sort(observed)
}

pub(crate) fn hidden_rows(sorted: &Sorted<'_>) -> String {
    if sorted.hidden.is_empty() {
        return String::new();
    }
    let mut rows = format!("{} hidden\n", sorted.hidden.len());
    for (peer, rule) in &sorted.hidden {
        let _ = writeln!(
            rows,
            "{}, hidden by rule {}: {}",
            typed_row(peer),
            rule.id.0,
            describe(&rule.target)
        );
    }
    rows
}

pub(crate) fn joined(
    sniffer: &Sniffer,
    shown: &[Observed],
    stored: &Stored,
) -> HashMap<Ipv4Addr, [String; 4]> {
    let places: HashMap<Ipv4Addr, String> = sniffer.lists.read(|lists| {
        shown
            .iter()
            .map(|peer| (peer.address, place_text(lists.place(peer.address))))
            .collect()
    });
    shown
        .iter()
        .map(|peer| {
            let label = stored
                .notebook
                .peer(peer.address)
                .and_then(|notes| notes.label.as_ref());
            (
                peer.address,
                [
                    places
                        .get(&peer.address)
                        .cloned()
                        .unwrap_or("Unknown".to_owned()),
                    typed(peer.classification),
                    peer.organization
                        .as_deref()
                        .map_or_else(|| "Unknown".to_owned(), crate::storage::shown),
                    label.map_or_else(String::new, |label| crate::storage::shown(&label.text)),
                ],
            )
        })
        .collect()
}

pub(crate) fn place_text(place: Option<Place>) -> String {
    match place {
        Some(Place { region, city }) => match (city, region) {
            (Some(city), Some(region)) => format!("{city}, {region}"),
            (Some(text), None) | (None, Some(text)) => text,
            (None, None) => "Unknown".to_owned(),
        },
        None => "Unknown".to_owned(),
    }
}

fn typed_rows(lists: &Lists, addresses: Vec<Ipv4Addr>, lookups: &dyn Lookups) -> String {
    addresses
        .into_iter()
        .fold(String::new(), |mut rows, address| {
            let _ = writeln!(rows, "{}", typed_row(&lists.observe(address, lookups)));
            rows
        })
}

fn typed_row(peer: &Observed) -> String {
    format!(
        "{:15}  {}",
        peer.address.to_string(),
        typed(peer.classification)
    )
}

struct Approval {
    named: String,
    key: RuleKey,
    target: Target,
}

fn approvals(
    arguments: &[String],
    options: &HashMap<&str, &str>,
    confirmed: &[&str],
) -> Result<Vec<Approval>, Failure> {
    let approvals: Vec<Approval> = arguments
        .iter()
        .filter_map(|argument| {
            RuleKind::of_option(argument)
                .and_then(|kind| options.get(argument.as_str()).map(|given| (kind, *given)))
        })
        .map(|(kind, given)| {
            let refused = || {
                Failure::Usage(format!(
                    "{} takes {}, not {given}.",
                    kind.option(),
                    kind.expects()
                ))
            };
            let (key, target) = RuleKey::parse(kind, given).ok_or_else(refused)?;
            Ok(Approval {
                named: format!("{} {given}", kind.option()),
                key,
                target,
            })
        })
        .collect::<Result<_, Failure>>()?;
    match confirmed.iter().find(|rule| {
        !approvals
            .iter()
            .any(|approval| RuleKey::from_entry(rule).as_ref() == Some(&approval.key))
    }) {
        Some(stray) => Err(Failure::Usage(format!(
            "--confirm {stray} confirms no rule that warns."
        ))),
        None => Ok(approvals),
    }
}

fn confirmed<'options>(options: &'options HashMap<&str, &str>) -> Vec<&'options str> {
    options
        .get("--confirm")
        .map(|confirmed| confirmed.split(',').collect())
        .unwrap_or_default()
}

fn approve(
    book: &mut RuleBook,
    approvals: Vec<Approval>,
    confirmed: Vec<&str>,
) -> Result<(), Failure> {
    let mut confirmed = confirmed;
    for approval in approvals {
        let approved = match RuleBook::propose(approval.target.clone(), None) {
            Proposal::Clear(approved) => approved,
            Proposal::Warn(warned)
                if confirmed.iter().any(|confirmed| {
                    RuleKey::from_entry(confirmed).as_ref() == Some(&approval.key)
                }) =>
            {
                confirmed.retain(|confirmed| {
                    RuleKey::from_entry(confirmed).as_ref() != Some(&approval.key)
                });
                warned.confirm()
            }
            Proposal::Warn(warned) => {
                let networks: Vec<String> = warned
                    .networks
                    .iter()
                    .map(|(company, network)| format!("{company} AS{network}"))
                    .collect();
                return Err(Failure::Usage(format!(
                    "{} would hide Game server networks: {}. Game relays live there, and players behind a relay show only as that relay. To hide them anyway, add {} to --confirm.",
                    approval.named,
                    networks.join(", "),
                    approval.key.entry()
                )));
            }
        };
        match book
            .rules()
            .iter()
            .find(|kept| kept.target == approval.target)
        {
            Some(kept) if kept.is_on => {}
            Some(kept) => {
                let id = kept.id;
                book.switch(id, true).map_err(Failure::Unable)?;
            }
            None => {
                book.add(approved).map_err(Failure::Unable)?;
            }
        }
    }
    match confirmed.first() {
        Some(stray) => Err(Failure::Usage(format!(
            "--confirm {stray} confirms no rule that warns."
        ))),
        None => Ok(()),
    }
}

fn describe(target: &Target) -> String {
    RuleKey::of(target).to_string()
}

fn typed(classification: Classification<'_>) -> String {
    let typing = classification.typing();
    let name = typing.ip_type.name();
    let matched = match typing.matched {
        Matched::List(owner) => format!(", {owner}"),
        Matched::Company { name, network } => format!(", {name} AS{network}"),
        Matched::Network { owner, network } => format!(", {owner} AS{network}"),
        Matched::HostName => ", reverse DNS".to_owned(),
        Matched::Registration => ", RDAP".to_owned(),
        Matched::Nothing => String::new(),
    };
    let marks: Vec<&str> = [
        (typing.is_stale, "stale"),
        (
            matches!(classification, Classification::Provisional(_)),
            "provisional",
        ),
    ]
    .into_iter()
    .filter_map(|(is_marked, mark)| is_marked.then_some(mark))
    .collect();
    if marks.is_empty() {
        format!("{name}{matched}")
    } else {
        format!("{name}{matched} ({})", marks.join(", "))
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Waited {
    Done,
    Stopped(Option<Stopped>),
    TimedOut,
}

impl Waited {
    fn ready(self, stopped: &str) -> Result<(), Failure> {
        match self {
            Self::Stopped(Some(stopped)) => Err(Failure::Unable(stopped.to_string())),
            Self::Stopped(None) => Err(Failure::Unable(stopped.to_owned())),
            Self::Done | Self::TimedOut => Ok(()),
        }
    }
}

fn wait(
    sniffer: &Sniffer,
    host: &Host<'_>,
    deadline: Option<Instant>,
    is_done: impl Fn(&Lists) -> bool,
) -> Result<Waited, Failure> {
    if !sniffer.lists.is_running() {
        return Ok(Waited::Stopped(sniffer.lists.died()));
    }
    match waiting::until(
        &sniffer.changes,
        &sniffer.lists,
        deadline,
        host.is_interrupted,
        |lists| is_done(lists).then_some(()),
    ) {
        waiting::Waited::Ready(()) => Ok(Waited::Done),
        waiting::Waited::Stopped(died) => Ok(Waited::Stopped(died)),
        waiting::Waited::Late => Ok(Waited::TimedOut),
        waiting::Waited::Interrupted => Err(Failure::Reported),
    }
}

pub(crate) fn wait_loaded(sniffer: &Sniffer, host: &Host<'_>) -> Result<(), Failure> {
    if !sniffer.lists.read(Lists::is_loaded) || !sniffer.lists.is_running() {
        wait(sniffer, host, None, Lists::is_loaded)?.ready(LISTS_STOPPED)?;
    }
    Ok(())
}

fn render(lists: &Lists, now: SystemTime, asked: Option<&(String, HttpsAddress)>) -> String {
    let statuses = lists.statuses();
    let rows = iter::once(["List", "Owner", "Age", "Records", "Last error"].map(str::to_owned))
        .chain(statuses.iter().map(|status| row(status, now)))
        .map(Vec::from);
    let mut text = String::new();
    for line in table::lines(rows) {
        text.push_str(&line);
        text.push('\n');
    }
    if let Some(problem) = lists.problem() {
        let _ = write!(text, "\n{problem}\n");
    }
    match (lists.trial(), asked) {
        (Some(trial), _) => {
            let _ = write!(text, "\n{}\n", tried(trial));
        }
        (None, Some((key, from))) => {
            let _ = write!(
                text,
                "\nThe trial of {key} from {} hadn't finished when Sniffer stopped waiting.\n",
                from.text()
            );
        }
        (None, None) => {}
    }
    let credits: Vec<String> = statuses
        .iter()
        .filter_map(|status| {
            status
                .credit
                .map(|credit| format!("{}:\n{}", status.owner, credit.trim_end()))
        })
        .collect();
    let _ = write!(text, "\nCredits\n\n{}\n", credits.join("\n\n"));
    text
}

fn row(status: &ListStatus<'_>, now: SystemTime) -> [String; 5] {
    let age = match status.age {
        Age::NotDownloadedYet => "Not downloaded yet".to_owned(),
        Age::BuiltIn => "Built in".to_owned(),
        Age::Updated(updated) => format!(
            "Updated {} ago",
            span(now.duration_since(updated).unwrap_or_default())
        ),
        Age::Unknown => "Downloaded, age unknown".to_owned(),
    };
    let stale = if status.is_stale { ", stale" } else { "" };
    let fetching = if status.is_fetching {
        ", refreshing"
    } else {
        ""
    };
    [
        status.key.to_owned(),
        status.owner.to_owned(),
        format!("{age}{stale}{fetching}"),
        status
            .records
            .map_or_else(String::new, |records| records.to_string()),
        status.error.clone().unwrap_or_default(),
    ]
}

fn span(duration: Duration) -> String {
    let seconds = duration.as_secs();
    let (size, unit) = UNITS
        .iter()
        .find(|(size, _)| seconds >= *size)
        .copied()
        .unwrap_or((1, "second"));
    let count = seconds / size;
    let plural = if count == 1 { "" } else { "s" };
    format!("{count} {unit}{plural}")
}

fn tried(trial: &Trial) -> String {
    match &trial.outcome {
        Ok(records) => format!(
            "Tried {} once from {}: it reads as {records} records, and Sniffer kept nothing from it.",
            trial.key, trial.from
        ),
        Err(reason) => format!(
            "Tried {} once from {}: refused, {reason}; the list in use is unchanged.",
            trial.key, trial.from
        ),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{self, Read};
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::{Duration, Instant, SystemTime};
    use std::{env, fs, thread};

    use sniffer_engine::connectivity::Reach;
    use sniffer_engine::folders::Folders;
    use sniffer_engine::http::{Exchange, Incoming, Outgoing};
    use sniffer_engine::lists::{Age, ListStatus, ListsSystem};
    use sniffer_engine::lookups::{LookupSystem, Question, Reply};
    use sniffer_engine::service::Sink;
    use sniffer_engine::sniffer::{Parts, Sniffer};

    use sniffer_engine::adapter::Adapter;
    use sniffer_engine::capture::CaptureEvent;
    use sniffer_engine::datagram::{Datagram, Direction};
    use sniffer_engine::lists::ip_types::{Classification, IpType, Matched, Typing};

    use sniffer_engine::lists::details::Place;
    use sniffer_engine::lists::hiding::Target;

    use super::{Waited, describe, place_text, row, span, typed, wait, wait_loaded};
    use crate::capture::tests::{Opening, Pc, wi_fi};
    use crate::command::Host;
    use crate::command::tests::{now, run_with, run_without_engine};

    const MOBILE_ADDRESS: Ipv4Addr = Ipv4Addr::new(81, 2, 69, 160);
    const MOBILE_NAME: &str = "109.56.0.1.mobile.3.dk";
    const CLOUDFLARE: &[u8] = b"173.245.48.0/20\n103.21.244.0/22\n103.22.200.0/22\n103.31.4.0/22";
    const CITIES: &[u8] = include_bytes!("../tests/cities.mmdb.gz");
    const REGISTRY: &[u8] = b"Registry,Assignment,Organization Name,Organization Address\r\nMA-L,286FB9,\"Nokia Shanghai Bell Co., Ltd.\",Shanghai\r\n";

    pub(crate) struct Unplugged;

    impl ListsSystem for Unplugged {
        fn folders(&self) -> Result<Folders, String> {
            Err("the tests keep no cache".to_owned())
        }

        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            Err("the tests reach no server".to_owned())
        }

        fn sha256(&self, _bytes: &[u8]) -> Option<[u8; 32]> {
            None
        }

        fn watch_reach(&self, _changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            None
        }
    }

    struct Died;

    impl ListsSystem for Died {
        fn folders(&self) -> Result<Folders, String> {
            panic!("the lists service died")
        }

        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            Err("the tests reach no server".to_owned())
        }

        fn sha256(&self, _bytes: &[u8]) -> Option<[u8; 32]> {
            None
        }

        fn watch_reach(&self, _changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            None
        }
    }

    struct LoadedThenDied(PathBuf);

    impl ListsSystem for LoadedThenDied {
        fn folders(&self) -> Result<Folders, String> {
            Ok(Folders::under(
                &self.0.join("Roaming"),
                &self.0.join("Local"),
            ))
        }

        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            panic!("the lists service died after it loaded")
        }

        fn sha256(&self, _bytes: &[u8]) -> Option<[u8; 32]> {
            None
        }

        fn watch_reach(&self, _changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            None
        }
    }

    struct Served(PathBuf);

    impl ListsSystem for Served {
        fn folders(&self) -> Result<Folders, String> {
            Ok(Folders::under(
                &self.0.join("Roaming"),
                &self.0.join("Local"),
            ))
        }

        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            Ok(Box::new(Server))
        }

        fn sha256(&self, _bytes: &[u8]) -> Option<[u8; 32]> {
            None
        }

        fn watch_reach(&self, _changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            None
        }
    }

    struct Server;

    impl Exchange for Server {
        fn exchange(&mut self, outgoing: &Outgoing<'_>) -> Result<Incoming<'_>, String> {
            let address = outgoing.address.text().to_owned();
            let (status, body): (u16, Box<dyn Read>) = if address.contains("ips-v4") {
                (200, Box::new(CLOUDFLARE))
            } else if address.contains("dbip-city-lite") {
                (200, Box::new(CITIES))
            } else if address.contains("oui.csv") {
                (200, Box::new(REGISTRY))
            } else if address.contains("example.com/slow") {
                (200, Box::new(Slow))
            } else if address.contains("example.com/panic") {
                panic!("the fetch gave up")
            } else if address.contains("example.com") {
                (200, Box::new(b"<html>".as_slice()))
            } else {
                (404, Box::new(io::empty()))
            };
            Ok(Incoming {
                status,
                final_address: address,
                received: SystemTime::now(),
                entity_tag: None,
                last_modified: None,
                retry_after: None,
                content_length: None,
                body,
            })
        }
    }

    struct Slow;

    impl Read for Slow {
        fn read(&mut self, _bytes: &mut [u8]) -> io::Result<usize> {
            thread::sleep(Duration::from_hours(1));
            Ok(0)
        }
    }

    fn fresh(test: &str) -> PathBuf {
        let root = env::temp_dir().join(format!("sniffer-app-lists-{test}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        root
    }

    fn kept(
        root: PathBuf,
        adapters: Vec<Adapter>,
        events: Vec<CaptureEvent>,
    ) -> impl Fn() -> Parts + Send + 'static {
        kept_with(root, adapters, events, || {
            Box::new(sniffer_engine::lookups::Unplugged)
        })
    }

    fn kept_with(
        root: PathBuf,
        adapters: Vec<Adapter>,
        events: Vec<CaptureEvent>,
        lookups: impl Fn() -> Box<dyn LookupSystem> + Send + 'static,
    ) -> impl Fn() -> Parts + Send + 'static {
        move || Parts {
            folders: Ok(Folders::under(&root.join("Roaming"), &root.join("Local"))),
            lookups: lookups(),
            capture: Box::new(Pc::with(
                adapters.clone(),
                Opening::Delivers(events.clone()),
            )),
            lists: Arc::new(Served(root.clone())),
        }
    }

    struct Mobile;

    impl LookupSystem for Mobile {
        fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            changes.deliver(Reach::Internet);
            Some(Box::new(()))
        }

        fn resolve(&self, question: &Question, reply: Sink<Reply>) {
            reply.deliver(match question {
                Question::Pointer(_) => Reply::Names {
                    names: vec![MOBILE_NAME.to_owned()],
                    lifetime: Duration::from_mins(1),
                },
                Question::Address(_) => Reply::Addresses {
                    addresses: vec![MOBILE_ADDRESS],
                    lifetime: Duration::from_mins(1),
                },
            });
        }

        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            Err("the tests reach no registry".to_owned())
        }

        fn shelf(&self) -> Result<Option<sniffer_engine::cache::Shelf>, String> {
            Ok(None)
        }
    }

    fn served(test: &str) -> impl Fn() -> Parts + Send + 'static {
        kept(fresh(test), Vec::new(), Vec::new())
    }

    struct Held {
        folders: PathBuf,
        entered: Mutex<mpsc::Sender<()>>,
        release: Mutex<mpsc::Receiver<()>>,
    }

    impl ListsSystem for Held {
        fn folders(&self) -> Result<Folders, String> {
            let _ = self.entered.lock().expect("the entry reporter").send(());
            let _ = self.release.lock().expect("the release").recv();
            Ok(Folders::under(
                &self.folders.join("Roaming"),
                &self.folders.join("Local"),
            ))
        }

        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            Err("the tests reach no server".to_owned())
        }

        fn sha256(&self, _bytes: &[u8]) -> Option<[u8; 32]> {
            None
        }

        fn watch_reach(&self, _changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            None
        }
    }

    #[test]
    fn types_waits_for_the_lists_before_it_starts_capturing() {
        let root = fresh("lists-before-capture");
        let (entered_sender, entered) = mpsc::channel();
        let (release, release_receiver) = mpsc::channel();
        let (opened_sender, opened) = mpsc::channel();
        let held = Arc::new(Held {
            folders: root.clone(),
            entered: Mutex::new(entered_sender),
            release: Mutex::new(release_receiver),
        });
        let lists = Arc::clone(&held);
        let parts = move || Parts {
            folders: Ok(Folders::under(&root.join("Roaming"), &root.join("Local"))),
            lookups: Box::new(sniffer_engine::lookups::Unplugged),
            capture: Box::new(Pc {
                opening_reporter: Some(Mutex::new(opened_sender.clone())),
                ..Pc::with(vec![wi_fi()], Opening::Delivers(Vec::new()))
            }),
            lists: lists.clone(),
        };
        let runner = thread::spawn(move || {
            run_with(&["types", "--for", "1", "--hide-address", "9.9.9.9"], parts)
        });
        entered
            .recv_timeout(Duration::from_secs(5))
            .expect("the lists load starts");
        assert_eq!(
            opened.recv_timeout(Duration::from_secs(1)).err(),
            Some(mpsc::RecvTimeoutError::Timeout)
        );
        release.send(()).expect("the lists load continues");
        opened
            .recv_timeout(Duration::from_secs(5))
            .expect("the capture starts after the lists load");
        let outcome = runner.join().expect("the command ends");
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert_eq!(held.sha256(b"abc"), None);
    }

    fn peer_datagram() -> CaptureEvent {
        CaptureEvent::Datagram(Datagram {
            ports: sniffer_engine::datagram::Ports {
                local: 6672,
                remote: 6672,
            },
            remote: Ipv4Addr::new(1, 2, 3, 4),
            local: Ipv4Addr::new(192, 168, 137, 23),
            hardware: Some([0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03]),
            direction: Direction::Sent,
            bytes: 100,
            time: now(),
        })
    }

    fn held_root(root: PathBuf) -> (Arc<Held>, mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (entered_sender, entered) = mpsc::channel();
        let (release, release_receiver) = mpsc::channel();
        let held = Arc::new(Held {
            folders: root,
            entered: Mutex::new(entered_sender),
            release: Mutex::new(release_receiver),
        });
        (held, entered, release)
    }

    #[test]
    fn watch_reads_the_cached_lists_before_its_first_frame() {
        let root = fresh("watch-lists-loaded");
        assert_eq!(
            run_with(&["lists"], kept(root.clone(), vec![wi_fi()], Vec::new())).code,
            0
        );
        let (held, entered, release) = held_root(root.clone());
        let (opened_sender, opened) = mpsc::channel();
        let lists = Arc::clone(&held);
        let parts = move || Parts {
            folders: Ok(Folders::under(&root.join("Roaming"), &root.join("Local"))),
            lookups: Box::new(sniffer_engine::lookups::Unplugged),
            capture: Box::new(Pc {
                opening_reporter: Some(Mutex::new(opened_sender.clone())),
                ..Pc::with(vec![wi_fi()], Opening::Delivers(vec![peer_datagram()]))
            }),
            lists: lists.clone(),
        };
        let runner = thread::spawn(move || run_with(&["watch", "--for", "1"], parts));
        entered
            .recv_timeout(Duration::from_secs(5))
            .expect("the lists load starts");
        opened
            .recv_timeout(Duration::from_secs(5))
            .expect("the capture starts while the lists load");
        thread::sleep(Duration::from_millis(250));
        release.send(()).expect("the lists load continues");
        let outcome = runner.join().expect("the command ends");
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        let first = outcome.output.split("\n\n").next().expect("a frame");
        for expected in [
            "Helsinki, Uusimaa",
            "Device 192.168.137.23, Nokia Shanghai Bell Co., Ltd.",
        ] {
            assert!(first.contains(expected), "{first}");
        }
    }

    #[test]
    fn details_reads_the_cached_lists_before_it_names_a_place() {
        let root = fresh("details-lists-loaded");
        assert_eq!(
            run_with(&["lists"], kept(root.clone(), Vec::new(), Vec::new())).code,
            0
        );
        let (held, entered, release) = held_root(root.clone());
        let lists = Arc::clone(&held);
        let parts = move || Parts {
            folders: Ok(Folders::under(&root.join("Roaming"), &root.join("Local"))),
            lookups: Box::new(sniffer_engine::lookups::Unplugged),
            capture: Box::new(Pc::with(vec![], Opening::Panics)),
            lists: lists.clone(),
        };
        let runner = thread::spawn(move || run_with(&["details", "1.2.3.4"], parts));
        entered
            .recv_timeout(Duration::from_secs(5))
            .expect("the lists load starts");
        thread::sleep(Duration::from_millis(250));
        release.send(()).expect("the lists load continues");
        let outcome = runner.join().expect("the command ends");
        assert!(
            outcome
                .output
                .contains("Region and city     Helsinki, Uusimaa"),
            "{}",
            outcome.output
        );
    }

    #[test]
    fn types_each_address_from_the_lists_it_kept() {
        let root = fresh("type");
        assert_eq!(
            run_with(&["lists"], kept(root.clone(), Vec::new(), Vec::new())).code,
            0
        );
        let outcome = run_with(
            &["type", "173.245.48.1", "192.168.1.1", "8.8.8.8"],
            kept(root, Vec::new(), Vec::new()),
        );
        assert_eq!(
            outcome.output,
            "173.245.48.1     Hosting, Cloudflare\n192.168.1.1      Local, IANA\n8.8.8.8          Unknown (provisional)\n"
        );
        for (arguments, error) in [
            (vec!["type"], "Give at least one IPv4 address."),
            (vec!["type", "nowhere"], "nowhere is no IPv4 address."),
            (vec!["types"], "--for is needed, in seconds."),
        ] {
            let outcome = run_with(&arguments, || -> Parts { unreachable!("no engine") });
            assert_eq!(outcome.code, 2);
            assert!(outcome.errors.starts_with(error), "{}", outcome.errors);
        }
    }

    #[test]
    fn types_a_mobile_address_from_the_lookups_it_asks() {
        let root = fresh("type-mobile");
        assert_eq!(
            run_with(&["lists"], kept(root.clone(), Vec::new(), Vec::new())).code,
            0
        );
        let outcome = run_with(
            &["type", "81.2.69.160"],
            kept_with(root, Vec::new(), Vec::new(), || Box::new(Mobile)),
        );
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert_eq!(outcome.output, "81.2.69.160      Mobile, reverse DNS\n");
    }

    #[test]
    fn names_a_place_by_its_city_and_region_or_unknown() {
        let place = |region: Option<&str>, city: Option<&str>| {
            place_text(Some(Place {
                region: region.map(str::to_owned),
                city: city.map(str::to_owned),
            }))
        };
        assert_eq!(
            [
                place(Some("Île-de-France"), Some("Paris")),
                place(None, Some("Singapore (Bishan)")),
                place(Some("Uusimaa"), None),
                place(None, None),
            ],
            [
                "Paris, Île-de-France",
                "Singapore (Bishan)",
                "Uusimaa",
                "Unknown"
            ]
            .map(str::to_owned)
        );
        assert_eq!(place_text(None), "Unknown");
    }

    #[test]
    fn shows_each_peers_city_and_each_local_devices_maker() {
        let root = fresh("city-maker");
        assert_eq!(
            run_with(&["lists"], kept(root.clone(), vec![wi_fi()], Vec::new())).code,
            0
        );
        let from = |local: [u8; 4], hardware: [u8; 6], remote: [u8; 4]| {
            CaptureEvent::Datagram(Datagram {
                ports: sniffer_engine::datagram::Ports {
                    local: 6672,
                    remote: 6672,
                },
                remote: Ipv4Addr::from(remote),
                local: Ipv4Addr::from(local),
                hardware: Some(hardware),
                direction: Direction::Sent,
                bytes: 100,
                time: now(),
            })
        };
        let outcome = run_with(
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
        );
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        for expected in [
            "Country  City",
            "Helsinki, Uusimaa",
            "Device 192.168.137.23, Nokia Shanghai Bell Co., Ltd.\n",
            "Device 192.168.137.50\n",
        ] {
            assert!(outcome.output.contains(expected), "{}", outcome.output);
        }
    }

    #[test]
    fn types_every_peer_of_a_capture() {
        let root = fresh("types");
        assert_eq!(
            run_with(&["lists"], kept(root.clone(), Vec::new(), Vec::new())).code,
            0
        );
        let peer = CaptureEvent::Datagram(Datagram {
            ports: sniffer_engine::datagram::Ports {
                local: 3074,
                remote: 3074,
            },
            remote: Ipv4Addr::new(173, 245, 48, 1),
            local: Ipv4Addr::new(192, 168, 18, 17),
            hardware: None,
            direction: Direction::Sent,
            bytes: 100,
            time: now(),
        });
        let outcome = run_with(
            &["types", "--for", "1"],
            kept(root.clone(), vec![wi_fi()], vec![peer]),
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
        let unable = run_with(
            &["types", "--for", "60"],
            kept(root, Vec::new(), Vec::new()),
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
        let outcome = run_with(&["types", "--for", "1"], || {
            Pc::with(vec![wi_fi()], Opening::Panics).parts()
        });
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
            Pc {
                opening_reporter: Some(Mutex::new(opened_sender.clone())),
                opening_gate: Some(Arc::clone(&gate)),
                ..Pc::with(vec![wi_fi()], Opening::Panics)
            }
            .parts()
        };
        let runner = thread::spawn(move || run_with(&["types", "--for", "1"], parts));
        opened
            .recv_timeout(Duration::from_secs(5))
            .expect("the capture starts");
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
            ports: sniffer_engine::datagram::Ports {
                local: 3074,
                remote: 3074,
            },
            remote: Ipv4Addr::from(remote),
            local: Ipv4Addr::new(192, 168, 18, 17),
            hardware: None,
            direction: Direction::Sent,
            bytes: 100,
            time: now(),
        })
    }

    #[test]
    fn hides_peers_by_rule_and_still_counts_them() {
        let root = fresh("hiding");
        assert_eq!(
            run_with(&["lists"], kept(root.clone(), Vec::new(), Vec::new())).code,
            0
        );
        let outcome = run_with(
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
        let root = fresh("kept-rules");
        let run = |arguments: &[&str]| {
            run_with(
                arguments,
                kept(root.clone(), vec![wi_fi()], vec![datagram([9, 9, 9, 9])]),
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
    fn warns_before_hiding_a_game_server_network_until_confirmed() {
        for (case, (rule, confirmation, warning)) in [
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
        ]
        .into_iter()
        .enumerate()
        {
            let mut arguments = vec!["types", "--for", "0"];
            arguments.extend(rule);
            let warned = run_with(&arguments, served(&format!("warned-network-{case}")));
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
            let confirmed = run_with(&arguments, served("confirmed"));
            assert_eq!(confirmed.code, 1, "{}", confirmed.errors);
            assert!(confirmed.errors.is_empty(), "{}", confirmed.errors);
        }
        let both = run_with(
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
            served("both-confirmed"),
        );
        assert!(both.errors.is_empty(), "{}", both.errors);
        let unneeded = run_with(
            &[
                "types",
                "--for",
                "0",
                "--hide-address",
                "1.1.1.1",
                "--confirm",
                "address:1.1.1.1",
            ],
            served("unneeded-confirm"),
        );
        assert_eq!(unneeded.code, 2);
        assert!(
            unneeded
                .errors
                .starts_with("--confirm address:1.1.1.1 confirms no rule that warns."),
            "{}",
            unneeded.errors
        );
        for (rule, error) in [
            (
                ["--hide-address", "nowhere"],
                "--hide-address takes an IPv4 address, not nowhere.",
            ),
            (
                ["--hide-block", "1.2.3.4/40"],
                "--hide-block takes an IPv4 block like 203.0.113.0/24, not 1.2.3.4/40.",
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
                "--hide-type takes one of local, game-server, vpn, satellite, hosting, mobile, isp, unknown, not robots.",
            ),
        ] {
            let mut arguments = vec!["types", "--for", "0"];
            arguments.extend(rule);
            let refused = run_with(&arguments, || -> Parts { unreachable!("no engine") });
            assert_eq!(refused.code, 2);
            assert!(refused.errors.starts_with(error), "{}", refused.errors);
        }
    }

    #[test]
    fn reads_types_and_confirmations_through_one_grammar() {
        for typed in ["hosting", "Hosting"] {
            let accepted = run_with(
                &["types", "--for", "0", "--hide-type", typed],
                served("typed"),
            );
            assert_eq!(accepted.code, 1, "{}", accepted.errors);
            assert!(accepted.errors.is_empty(), "{}", accepted.errors);
        }
        let confirmed = run_with(
            &[
                "types",
                "--for",
                "0",
                "--hide-network",
                "46555",
                "--confirm",
                "network:AS46555",
            ],
            served("confirmed-bare-network"),
        );
        assert_eq!(confirmed.code, 1, "{}", confirmed.errors);
        assert!(confirmed.errors.is_empty(), "{}", confirmed.errors);
    }

    #[test]
    fn names_unhide_when_the_rule_is_not_one() {
        let refused = run_with(&["unhide", "address", "nowhere"], served("unhide-nowhere"));
        assert_eq!(refused.code, 2);
        assert!(
            refused
                .errors
                .starts_with("unhide address takes an IPv4 address, not nowhere."),
            "{}",
            refused.errors
        );
    }

    #[test]
    fn warns_before_hiding_a_game_server_address_block_or_organization_until_confirmed() {
        for (case, (rule, confirmation, warning)) in [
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
        ]
        .into_iter()
        .enumerate()
        {
            let mut arguments = vec!["types", "--for", "0"];
            arguments.extend(rule);
            let warned = run_with(&arguments, served(&format!("warned-block-{case}")));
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
            let confirmed = run_with(&arguments, served("hide-game-networks"));
            assert_eq!(confirmed.code, 1, "{}", confirmed.errors);
            assert!(confirmed.errors.is_empty(), "{}", confirmed.errors);
        }
    }

    #[test]
    fn describes_each_rule_it_names() {
        for (target, text) in [
            (
                Target::Address(Ipv4Addr::new(1, 1, 1, 1)),
                "address 1.1.1.1",
            ),
            (Target::Network(16_509), "network AS16509"),
            (
                Target::Organization("Example Hosting".to_owned()),
                "organization Example Hosting",
            ),
        ] {
            assert_eq!(describe(&target), text);
        }
    }

    #[test]
    fn names_each_type_with_whose_list_matched_and_its_marks() {
        let typing = |ip_type, matched| Typing {
            ip_type,
            matched,
            is_stale: false,
        };
        for (classification, text) in [
            (
                Classification::Known(typing(IpType::Vpn, Matched::List("NordVPN"))),
                "VPN, NordVPN",
            ),
            (
                Classification::Provisional(Typing {
                    is_stale: true,
                    ..typing(
                        IpType::GameServer,
                        Matched::Company {
                            name: "Rockstar",
                            network: 46_555,
                        },
                    )
                }),
                "Game server, Rockstar AS46555 (stale, provisional)",
            ),
            (
                Classification::Known(Typing {
                    is_stale: true,
                    ..typing(
                        IpType::Isp,
                        Matched::Network {
                            owner: "APNIC",
                            network: 3_320,
                        },
                    )
                }),
                "ISP, APNIC AS3320 (stale)",
            ),
            (
                Classification::Known(typing(IpType::Mobile, Matched::HostName)),
                "Mobile, reverse DNS",
            ),
            (
                Classification::Known(typing(IpType::Mobile, Matched::Registration)),
                "Mobile, RDAP",
            ),
            (
                Classification::Known(typing(IpType::Satellite, Matched::List("Starlink"))),
                "Satellite, Starlink",
            ),
            (
                Classification::Known(typing(IpType::Hosting, Matched::List("AWS"))),
                "Hosting, AWS",
            ),
            (
                Classification::Known(typing(IpType::Local, Matched::List("IANA"))),
                "Local, IANA",
            ),
            (
                Classification::Provisional(typing(IpType::Unknown, Matched::Nothing)),
                "Unknown (provisional)",
            ),
        ] {
            assert_eq!(typed(classification), text);
        }
    }

    #[test]
    fn prints_every_list_with_its_age_records_and_last_error() {
        let outcome = run_with(&["lists"], served("table"));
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
                .any(|line| line.starts_with("cloudflare-warp ") && line.contains("Built in"))
        );
        assert!(
            outcome
                .output
                .contains("\nCredits\n\nbrianhama:\nMIT License\n")
        );
        assert!(
            outcome
                .output
                .contains("DB-IP:\nIP Geolocation by DB-IP, https://db-ip.com, under CC BY 4.0, https://creativecommons.org/licenses/by/4.0/.")
        );
    }

    #[test]
    fn tries_a_list_once_from_another_address_and_keeps_nothing() {
        let parts = served("trial");
        let refused = run_with(
            &[
                "lists",
                "--try",
                "cloudflare",
                "--from",
                "https://example.com/page",
            ],
            parts,
        );
        assert!(refused.output.contains("Tried cloudflare once from https://example.com/page: refused, the download isn't the list: line 1 holds no address block; the list in use is unchanged."), "{}", refused.output);
        assert!(
            refused
                .output
                .lines()
                .any(|line| line.starts_with("cloudflare ") && line.contains("  4"))
        );
        let accepted = run_with(
            &[
                "lists",
                "--try",
                "cloudflare",
                "--from",
                "https://www.cloudflare.com/ips-v4",
            ],
            served("trial-accepted"),
        );
        assert!(
            accepted
                .output
                .contains("it reads as 4 records, and Sniffer kept nothing from it."),
            "{}",
            accepted.output
        );
        let unknown = run_with(
            &[
                "lists",
                "--try",
                "nothing",
                "--from",
                "https://example.com/",
            ],
            served("trial-unknown"),
        );
        assert!(
            unknown
                .output
                .contains("refused, no list is named nothing;")
        );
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
            let outcome = run_with(&arguments, || -> Parts { unreachable!("no engine") });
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
        let outcome = run_with(
            &[
                "lists",
                "--try",
                "cloudflare",
                "--from",
                "https://example.com/panic",
            ],
            served("trial-panic"),
        );
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert!(
            outcome.output.contains(
                "Tried cloudflare once from https://example.com/panic: refused, Sniffer's trial thread stopped before it answered; the list in use is unchanged."
            ),
            "{}",
            outcome.output
        );
    }

    #[test]
    fn stops_waiting_at_its_deadline() {
        let outcome = run_with(
            &[
                "lists",
                "--for",
                "1",
                "--try",
                "cloudflare",
                "--from",
                "https://example.com/slow",
            ],
            served("deadline"),
        );
        assert_eq!(outcome.code, 0);
        assert!(outcome.output.starts_with("List "), "{}", outcome.output);
        assert!(
            outcome.output.contains(
                "The trial of cloudflare from https://example.com/slow hadn't finished when Sniffer stopped waiting."
            ),
            "{}",
            outcome.output
        );
    }

    #[test]
    fn an_interrupt_ends_the_wait_with_no_reason() {
        let sniffer = Sniffer::assemble(Pc::with(vec![wi_fi()], Opening::Panics).parts(), None)
            .expect("the Sniffer starts");
        let parts = || -> Parts { unreachable!("no engine") };
        let host = Host {
            parts: &parts,
            clock: &now,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            is_interrupted: &is_always_interrupted,
        };
        sniffer.changes.doorbell().ring();
        assert_eq!(
            wait(&sniffer, &host, None, |_| false),
            Err(crate::command::Failure::Reported)
        );
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn a_stop_without_a_cause_reports_the_fallback_sentence() {
        assert_eq!(
            Waited::Stopped(None).ready("the lists service stopped"),
            Err(crate::command::Failure::Unable(
                "the lists service stopped".to_owned()
            ))
        );
    }

    fn is_always_interrupted() -> bool {
        true
    }

    fn is_never_interrupted() -> bool {
        false
    }

    #[test]
    fn a_lists_service_that_loaded_and_then_stopped_still_stops_a_command() {
        let root = fresh("lists-loaded-then-died");
        let sniffer = Sniffer::assemble(
            Parts {
                folders: Err(sniffer_engine::folders::FolderError(
                    "this test keeps no history".to_owned(),
                )),
                lookups: Box::new(sniffer_engine::lookups::Unplugged),
                capture: Box::new(Pc::with(vec![wi_fi()], Opening::Panics)),
                lists: Arc::new(LoadedThenDied(root.clone())),
            },
            None,
        )
        .expect("the Sniffer starts");
        let waited = crate::waiting::until(
            &sniffer.changes,
            &sniffer.lists,
            Some(Instant::now() + Duration::from_secs(5)),
            &is_never_interrupted,
            |_| None::<()>,
        );
        assert!(
            matches!(
                &waited,
                crate::waiting::Waited::Stopped(Some(stopped))
                    if stopped.thread == "lists"
                        && stopped.cause == "the lists service died after it loaded"
            ),
            "{waited:?}"
        );
        let parts = || -> Parts { unreachable!("no engine") };
        let host = Host {
            parts: &parts,
            clock: &now,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            is_interrupted: &is_never_interrupted,
        };
        assert_eq!(
            wait_loaded(&sniffer, &host),
            Err(crate::command::Failure::Unable(
                "Sniffer's lists service stopped: the lists service died after it loaded"
                    .to_owned()
            ))
        );
        assert!(matches!(
            wait(&sniffer, &host, None, |_| false),
            Ok(Waited::Stopped(Some(stopped)))
                if stopped.cause == "the lists service died after it loaded"
        ));
        let loaded = LoadedThenDied(root.clone());
        assert_eq!(loaded.sha256(b"abc"), None);
        assert!(loaded.watch_reach(Sink::new(|_| true)).is_none());
        let _ = sniffer.stop();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn stops_with_the_reason_its_lists_service_stopped() {
        for arguments in [
            vec!["lists"],
            vec!["type", "192.168.1.1"],
            vec!["types", "--for", "0"],
            vec!["watch", "--for", "0"],
        ] {
            let outcome = run_with(&arguments, || Parts {
                lists: Arc::new(Died),
                ..Pc::with(vec![wi_fi()], Opening::Delivers(Vec::new())).parts()
            });
            assert_eq!(outcome.code, 1, "{}", outcome.errors);
            assert_eq!(outcome.output, "");
            assert_eq!(
                outcome.errors,
                "Sniffer's lists service stopped: the lists service died\n"
            );
        }
        assert!(Died.exchange().is_err());
        assert_eq!(Died.sha256(b"abc"), None);
    }

    #[test]
    fn types_stops_with_the_reason_its_capture_service_stopped() {
        let outcome = run_with(&["types", "--for", "3"], || {
            Pc {
                panics_on_list: Some(1),
                ..Pc::with(
                    vec![wi_fi()],
                    Opening::ListsAfter(Duration::from_millis(100), vec![wi_fi()]),
                )
            }
            .parts()
        });
        assert_eq!(outcome.code, 1, "{}", outcome.errors);
        assert_eq!(outcome.output, "");
        assert_eq!(
            outcome.errors,
            "Sniffer's capturing service stopped: the adapter list can't be read\n"
        );
    }

    #[test]
    fn says_what_keeps_it_from_refreshing() {
        let outcome = run_with(
            &[
                "lists",
                "--try",
                "cloudflare",
                "--from",
                "https://www.cloudflare.com/ips-v4",
            ],
            || Parts {
                folders: Err(sniffer_engine::folders::FolderError(
                    "this test keeps no history".to_owned(),
                )),
                lookups: Box::new(sniffer_engine::lookups::Unplugged),
                capture: Box::new(Pc::with(Vec::new(), Opening::Delivers(Vec::new()))),
                lists: Arc::new(Unplugged),
            },
        );
        for expected in [
            "\ncloudflare ",
            "Sniffer couldn't find its cache folder: the tests keep no cache",
            "refused, the server can't be reached: the tests reach no server;",
            "IP Geolocation by DB-IP",
        ] {
            assert!(outcome.output.contains(expected), "{}", outcome.output);
        }
    }

    #[test]
    fn hashes_nothing_on_a_test_pc() {
        assert!(Unplugged.exchange().is_err());
        assert_eq!(Unplugged.sha256(b"abc"), None);
        assert_eq!(Served(env::temp_dir()).sha256(b"abc"), None);
    }

    #[test]
    fn marks_a_stale_or_refreshing_list_and_names_its_age_in_whole_units() {
        let status = ListStatus {
            key: "aws",
            owner: "AWS",
            records: Some(10_743),
            age: Age::Updated(now() - Duration::from_secs(3 * 24 * 60 * 60 + 5)),
            is_stale: true,
            is_fetching: true,
            error: None,
            credit: None,
        };
        assert_eq!(
            row(&status, now()),
            [
                "aws",
                "AWS",
                "Updated 3 days ago, stale, refreshing",
                "10743",
                ""
            ]
            .map(str::to_owned)
        );
        assert_eq!(
            row(
                &ListStatus {
                    age: Age::Unknown,
                    is_stale: false,
                    is_fetching: false,
                    ..status
                },
                now()
            )[2],
            "Downloaded, age unknown"
        );
        assert_eq!(span(Duration::from_secs(3_600)), "1 hour");
        assert_eq!(span(Duration::from_mins(121)), "2 hours");
        assert_eq!(span(Duration::from_secs(61)), "1 minute");
        assert_eq!(span(Duration::from_secs(5)), "5 seconds");
        assert_eq!(span(Duration::ZERO), "0 seconds");
    }
}
