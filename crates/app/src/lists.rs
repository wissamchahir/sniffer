use std::fmt::Write as _;
use std::io::Write;
use std::iter;
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime};

use sniffer_engine::adapter::Choice;
use sniffer_engine::http::HttpsAddress;
use sniffer_engine::lists::hiding::{Proposal, RuleBook, Target};
use sniffer_engine::lists::{Age, Command as ListsCommand, ListStatus, Lists, Trial, TrialAnswer};
use sniffer_engine::location::Locations;
use sniffer_engine::service::{Reply, Stopped};
use sniffer_engine::sniffer::Sniffer;
use sniffer_engine::storage::{RuleKey, RuleKind, StoredRules};

use crate::capture::{await_started, stopped};
use crate::command::{
    ADAPTER_FLAG, CONFIRM_FLAG, CommandFailure, FOR_FLAG, FROM_FLAG, Host, Options, Subcommand,
    TRY_FLAG, adapter_choice, deadline_after, options, seconds, unwritable, with_engine,
};
use crate::frame::Frame;
use crate::lookups::settle;
use crate::sightings::{self, SightingsLayout};
use crate::table;
use crate::waiting;
use crate::wording;

const LISTS_STOPPED: &str = "Sniffer's lists service stopped.";

pub(crate) const COMMANDS: &[Subcommand] = &[
    Subcommand {
        name: "lists",
        usage: "sniffer lists [--for N] [--try LIST --from ADDRESS]",
        summary: "Refreshes the lists that are due and prints each one's age, records and last error; --try fetches one list once from another HTTPS address and keeps nothing",
        run: lists,
    },
    Subcommand {
        name: "type",
        usage: "sniffer type ADDRESS...",
        summary: "Prints each IPv4 or IPv6 address's IP type and whose list matched",
        run: classify,
    },
    Subcommand {
        name: "types",
        usage: "sniffer types --for N [--adapter ID] [--hide-KIND RULE, once per kind] [--confirm KIND:RULE,...]",
        summary: "Captures like watch for N seconds, then prints each peer's IP type and whose list matched, hiding peers by address, block, network, organization or type",
        run: capture_types,
    },
    Subcommand {
        name: "unhide",
        usage: "sniffer unhide KIND RULE",
        summary: "Removes the kept hide rule for that address, block, network, organization or type, as a hidden peer's rule names it",
        run: unhide,
    },
];

fn lists(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &[FOR_FLAG, TRY_FLAG, FROM_FLAG])?;
    let longest = seconds(&options)?;
    let asked = match (options.get(TRY_FLAG), options.get(FROM_FLAG)) {
        (Some(key), Some(from)) => Some((
            (*key).to_owned(),
            HttpsAddress::parse_list(from).map_err(|_| {
                CommandFailure::Usage(format!("{FROM_FLAG} takes an HTTPS address, not {from}."))
            })?,
        )),
        (None, None) => None,
        _ => {
            return Err(CommandFailure::Usage(format!(
                "{TRY_FLAG} and {FROM_FLAG} go together."
            )));
        }
    };
    let text = with_engine(host, |sniffer| {
        let deadline = longest.map(deadline_after).transpose()?;
        wait(sniffer, host, deadline, Lists::is_idle)?.ready(LISTS_STOPPED)?;
        let trial = match &asked {
            Some((key, from)) => trial_within(sniffer, host, key, from, deadline)?,
            None => None,
        };
        Ok(sniffer.lists.read(|lists| {
            let trial = if asked.is_some() {
                trial.as_ref()
            } else {
                lists.trial()
            };
            render(lists, (host.clock)(), trial, asked.as_ref())
        }))
    })?;
    write!(output, "{text}").map_err(|error| unwritable(&error))
}

fn trial_within(
    sniffer: &Sniffer,
    host: &Host<'_>,
    key: &str,
    from: &HttpsAddress,
    deadline: Option<Instant>,
) -> Result<Option<Trial>, CommandFailure> {
    let (reply, answer) = Reply::channel(TrialAnswer::Stopped);
    sniffer.lists.has_sent(ListsCommand::Try {
        key: key.to_owned(),
        from: from.clone(),
        reply,
    });
    match waiting::answer(&answer, deadline, host.is_interrupted) {
        waiting::Waited::Ready(TrialAnswer::Tried(trial)) => Ok(Some(trial)),
        waiting::Waited::Ready(TrialAnswer::Stopped) | waiting::Waited::Stopped(_) => {
            waiting::until(
                &sniffer.changes,
                &sniffer.lists,
                deadline,
                host.is_interrupted,
                |_| None::<()>,
            )
            .ready(LISTS_STOPPED)
            .map(|()| None)
        }
        waiting::Waited::Late => Ok(None),
        waiting::Waited::Interrupted => Err(CommandFailure::Reported),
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
            argument.parse::<IpAddr>().map_err(|_| {
                CommandFailure::Usage(format!("{argument} is no IPv4 or IPv6 address."))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if addresses.is_empty() {
        return Err(CommandFailure::Usage(
            "Give at least one IPv4 or IPv6 address.".to_owned(),
        ));
    }
    let text = with_engine(host, |sniffer| {
        wait_loaded(sniffer, host)?;
        settle(sniffer, host, addresses.iter().copied())?;
        let sightings = sniffer.sightings_of(&addresses);
        Ok(sightings::classification_rows(&sightings))
    })?;
    write!(output, "{text}").map_err(|error| unwritable(&error))
}

fn collect(
    sniffer: &Sniffer,
    choice: &Choice,
    longest: Duration,
    host: &Host<'_>,
) -> Result<Frame, CommandFailure> {
    let started = await_started(sniffer, host.is_interrupted, Some(choice))?;
    if !started.snapshot.state.is_over() {
        let deadline = Some(deadline_after(longest)?);
        let _ = waiting::until(
            &sniffer.changes,
            &sniffer.capture,
            deadline,
            host.is_interrupted,
            |capturing| capturing.state().failure().is_some().then_some(()),
        );
    }
    stopped(sniffer)?;
    Ok(sniffer.capture.read(Frame::of))
}

fn report(
    sniffer: &Sniffer,
    book: &RuleBook,
    frame: &Frame,
    locations: &Locations,
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let sightings = sniffer.sightings(book);
    let text = sightings::render(
        frame,
        &sightings,
        (host.clock)(),
        locations,
        SightingsLayout::Types,
    );
    write!(output, "{text}").map_err(|error| unwritable(&error))
}

fn capture_types(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let mut names = vec![ADAPTER_FLAG, FOR_FLAG, CONFIRM_FLAG];
    names.extend(RuleKind::ALL.iter().map(|kind| kind.option()));
    let options = options(arguments, &names)?;
    let longest = seconds(&options)?
        .ok_or_else(|| CommandFailure::Usage(format!("{FOR_FLAG} is needed, in seconds.")))?;
    let confirmed = confirmed(&options);
    let approvals = approvals(&options, &confirmed)?;
    let choice = adapter_choice(&options).unwrap_or(Choice::Automatic);
    with_engine(host, |sniffer| {
        let mut book = RuleBook::open(Box::new(
            StoredRules::open(&sniffer.storage)
                .map_err(|problem| CommandFailure::Unable(problem.to_string()))?,
        ))
        .map_err(|error| CommandFailure::Unable(error.to_string()))?;
        wait_loaded(sniffer, host)?;
        let locations = sniffer.lists.read(Lists::locations);
        approve(&mut book, approvals, confirmed, &locations)?;
        let frame = collect(sniffer, &choice, longest, host)?;
        report(sniffer, &book, &frame, &locations, output, host)?;
        if frame.snapshot.state.is_over() {
            Err(CommandFailure::Reported)
        } else {
            Ok(())
        }
    })
}

fn unhide(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let [kind, given] = arguments else {
        return Err(CommandFailure::Usage(
            "unhide takes a kind and its rule, as a hidden peer's rule names them.".to_owned(),
        ));
    };
    let kind = RuleKind::named(kind).ok_or_else(|| {
        CommandFailure::Usage(format!(
            "{kind} is no kind of rule: address, block, network, organization or type."
        ))
    })?;
    let (key, target) = RuleKey::parse(kind, given).ok_or_else(|| {
        CommandFailure::Usage(format!(
            "unhide {} takes {}, not {given}.",
            kind.name(),
            kind.expects()
        ))
    })?;
    with_engine(host, |sniffer| {
        if let Some(problem) = sniffer
            .storage
            .read(|stored| stored.notebook_problem.clone())
        {
            return Err(CommandFailure::Unable(problem.to_string()));
        }
        let mut book = RuleBook::open(Box::new(
            StoredRules::open(&sniffer.storage)
                .map_err(|problem| CommandFailure::Unable(problem.to_string()))?,
        ))
        .map_err(|error| CommandFailure::Unable(error.to_string()))?;
        let id = book
            .rules()
            .iter()
            .find(|rule| rule.target == target)
            .map(|rule| rule.id)
            .ok_or_else(|| CommandFailure::Unable(format!("No kept hide rule hides {key}.")))?;
        book.remove(id)
            .map_err(|error| CommandFailure::Unable(error.to_string()))?;
        writeln!(output, "The rule for {key} hides no peer from now on.")
            .map_err(|error| unwritable(&error))
    })
}

struct Approval {
    named: String,
    key: RuleKey,
    target: Target,
}

fn approvals(options: &Options<'_>, confirmed: &[&str]) -> Result<Vec<Approval>, CommandFailure> {
    let approvals: Vec<Approval> = options
        .iter()
        .filter_map(|(name, given)| RuleKind::of_option(name).map(|kind| (kind, given)))
        .map(|(kind, given)| {
            let refused = || {
                CommandFailure::Usage(format!(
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
        .collect::<Result<_, CommandFailure>>()?;
    match confirmed.iter().find(|rule| {
        !approvals
            .iter()
            .any(|approval| RuleKey::from_entry(rule).as_ref() == Some(&approval.key))
    }) {
        Some(stray) => Err(CommandFailure::Usage(format!(
            "{CONFIRM_FLAG} {stray} confirms no rule that warns."
        ))),
        None => Ok(approvals),
    }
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

fn approve(
    book: &mut RuleBook,
    approvals: Vec<Approval>,
    confirmed: Vec<&str>,
    locations: &Locations,
) -> Result<(), CommandFailure> {
    let mut confirmed = confirmed;
    for approval in approvals {
        let approved = match RuleBook::propose(approval.target.clone(), locations) {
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
                    .map(|company_network| {
                        format!(
                            "{} {}",
                            company_network.company,
                            wording::as_number(company_network.network)
                        )
                    })
                    .collect();
                return Err(CommandFailure::Usage(format!(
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
                book.turn_on(id)
                    .map_err(|error| CommandFailure::Unable(error.to_string()))?;
            }
            None => {
                book.add(approved)
                    .map_err(|error| CommandFailure::Unable(error.to_string()))?;
            }
        }
    }
    match confirmed.first() {
        Some(stray) => Err(CommandFailure::Usage(format!(
            "{CONFIRM_FLAG} {stray} confirms no rule that warns."
        ))),
        None => Ok(()),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ListWaited {
    Done,
    Stopped(Option<Stopped>),
    TimedOut,
}

impl ListWaited {
    fn ready(self, stopped: &str) -> Result<(), CommandFailure> {
        match self {
            Self::Stopped(Some(stopped)) => {
                Err(CommandFailure::Unable(wording::stopped_text(&stopped)))
            }
            Self::Stopped(None) => Err(CommandFailure::Unable(stopped.to_owned())),
            Self::Done | Self::TimedOut => Ok(()),
        }
    }
}

fn wait(
    sniffer: &Sniffer,
    host: &Host<'_>,
    deadline: Option<Instant>,
    is_done: impl Fn(&Lists) -> bool,
) -> Result<ListWaited, CommandFailure> {
    if !sniffer.lists.is_running() {
        return Ok(ListWaited::Stopped(sniffer.lists.died()));
    }
    match waiting::until(
        &sniffer.changes,
        &sniffer.lists,
        deadline,
        host.is_interrupted,
        |lists| is_done(lists).then_some(()),
    ) {
        waiting::Waited::Ready(()) => Ok(ListWaited::Done),
        waiting::Waited::Stopped(died) => Ok(ListWaited::Stopped(died)),
        waiting::Waited::Late => Ok(ListWaited::TimedOut),
        waiting::Waited::Interrupted => Err(CommandFailure::Reported),
    }
}

pub(crate) fn wait_loaded(sniffer: &Sniffer, host: &Host<'_>) -> Result<(), CommandFailure> {
    if !sniffer.lists.read(Lists::is_loaded) || !sniffer.lists.is_running() {
        wait(sniffer, host, None, Lists::is_loaded)?.ready(LISTS_STOPPED)?;
    }
    Ok(())
}

fn layout(lists: &Lists, now: SystemTime) -> String {
    let statuses = lists.statuses();
    let rows = iter::once(["List", "Owner", "Age", "Records", "Last error"].map(str::to_owned))
        .chain(
            statuses
                .iter()
                .map(|status| ListRow::of(status, now).cells()),
        )
        .map(Vec::from);
    let mut text = String::new();
    for line in table::lines(rows) {
        text.push_str(&line);
        text.push('\n');
    }
    text
}

fn notices(lists: &Lists, trial: Option<&Trial>, asked: Option<&(String, HttpsAddress)>) -> String {
    let mut text = String::new();
    if let Some(problem) = lists.problem() {
        let _ = write!(text, "\n{}\n", wording::lists_problem(problem));
    }
    match (trial, asked) {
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
    let _ = write!(text, "\nCredits\n\n{}\n", wording::credits());
    text
}

fn render(
    lists: &Lists,
    now: SystemTime,
    trial: Option<&Trial>,
    asked: Option<&(String, HttpsAddress)>,
) -> String {
    let mut text = layout(lists, now);
    text.push_str(&notices(lists, trial, asked));
    text
}

struct ListRow {
    key: String,
    owner: String,
    age: String,
    records: String,
    error: String,
}

impl ListRow {
    fn of(status: &ListStatus<'_>, now: SystemTime) -> Self {
        let age = match status.age {
            Age::NotDownloadedYet => "Not downloaded yet".to_owned(),
            Age::BuiltIn => "Built in".to_owned(),
            Age::Updated(updated) => format!("Updated {}", wording::ago(now, updated)),
            Age::Unknown => "Downloaded, age unknown".to_owned(),
        };
        let stale = if status.is_stale { ", stale" } else { "" };
        let fetching = if status.is_fetching {
            ", refreshing"
        } else {
            ""
        };
        Self {
            key: status.key.to_owned(),
            owner: status.owner.to_owned(),
            age: format!("{age}{stale}{fetching}"),
            records: status
                .records
                .map_or_else(String::new, |records| records.to_string()),
            error: status
                .error
                .as_ref()
                .map(wording::list_failure)
                .unwrap_or_default(),
        }
    }

    fn cells(self) -> [String; 5] {
        [self.key, self.owner, self.age, self.records, self.error]
    }
}

fn tried(trial: &Trial) -> String {
    match &trial.outcome {
        Ok(records) => format!(
            "Tried {} once from {}: it reads as {}, and Sniffer kept nothing from it.",
            trial.key,
            trial.from,
            wording::counted(*records, "record", "records")
        ),
        Err(reason) => format!(
            "Tried {} once from {}: refused, {}; the list in use is unchanged.",
            trial.key,
            trial.from,
            wording::list_failure(reason)
        ),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{self, Read};
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::{Duration, Instant, SystemTime};
    use std::{env, fs, thread};

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use sniffer_engine::block::AddressBlock;
    use sniffer_engine::connectivity::Reach;
    use sniffer_engine::folders::Folders;
    use sniffer_engine::http::{Exchange, Headers, HttpsAddress, Incoming, Outgoing};
    use sniffer_engine::lists::hiding::Target;
    use sniffer_engine::lists::ip_types::IpType;
    use sniffer_engine::lists::{Age, ListStatus, ListsSystem, SHA_256_BYTES};
    use sniffer_engine::location::AsNumber;
    use sniffer_engine::lookups::{DnsReply, LookupSystem, Question};
    use sniffer_engine::message::Message;
    use sniffer_engine::network::Network;
    use sniffer_engine::service::{Cause, Sink};
    use sniffer_engine::sniffer::{Parts, Sniffer};
    use sniffer_engine::storage::{RuleKey, RuleKind};

    use sniffer_engine::adapter::Adapter;
    use sniffer_engine::capture::CaptureEvent;
    use sniffer_engine::datagram::{Datagram, Direction};
    use sniffer_engine::time::SECONDS_PER_DAY;

    use super::{ListRow, ListWaited, confirmed, trial_within, wait, wait_loaded};
    use crate::capture::tests::{IntoParts, Opening, TestCapture, wi_fi};
    use crate::command::tests::{now, run_creating, run_without_engine};
    use crate::command::{CONFIRM_FLAG, Host};
    use sniffer_engine::test_support::fixtures::CLOUDFLARE;

    const MOBILE_ADDRESS: Ipv4Addr = Ipv4Addr::new(81, 2, 69, 160);
    const MOBILE_NAME: &str = "109.56.0.1.mobile.3.dk";
    const CITIES: &[u8] = include_bytes!("../tests/cities.mmdb.gz");
    const REGISTRY: &[u8] = b"Registry,Assignment,Organization Name,Organization Address\r\nMA-L,286FB9,\"Nokia Shanghai Bell Co., Ltd.\",Shanghai\r\n";
    const BOOTSTRAP: &[u8] =
        b"{\"services\":[[[\"8.0.0.0/8\",\"173.245.48.0/20\"],[\"https://rdap.arin.net/registry/\"]]]}";

    pub(crate) struct Unplugged;

    impl ListsSystem for Unplugged {
        fn sha256(&self, _bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]> {
            None
        }
    }

    impl Network for Unplugged {
        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            Err("the tests reach no server".to_owned())
        }

        fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            changes.has_delivered(Reach::Offline);
            Some(Box::new(()))
        }
    }

    struct Died;

    impl ListsSystem for Died {
        fn sha256(&self, _bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]> {
            None
        }
    }

    impl Network for Died {
        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            Err("the tests reach no server".to_owned())
        }

        fn watch_reach(&self, _changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            panic!("the lists service died")
        }
    }

    struct LoadedThenDied;

    impl ListsSystem for LoadedThenDied {
        fn sha256(&self, _bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]> {
            None
        }
    }

    impl Network for LoadedThenDied {
        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            panic!("the lists service died after it loaded")
        }

        fn watch_reach(&self, _changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            None
        }
    }

    struct TrialDying;

    impl ListsSystem for TrialDying {
        fn sha256(&self, _bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]> {
            None
        }
    }

    impl Network for TrialDying {
        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            panic!("the lists service died during a trial")
        }

        fn watch_reach(&self, _changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            None
        }
    }

    struct Served;

    impl ListsSystem for Served {
        fn sha256(&self, _bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]> {
            None
        }
    }

    impl Network for Served {
        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            Ok(Box::new(Server))
        }

        fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            changes.has_delivered(Reach::Internet);
            Some(Box::new(()))
        }
    }

    struct Server;

    impl Exchange for Server {
        fn exchange(&mut self, outgoing: &Outgoing<'_>) -> Result<Incoming<'_>, String> {
            let address = outgoing.address().text().to_owned();
            let (status, body): (u16, Box<dyn Read>) = if address.contains("ips-v4") {
                (200, Box::new(CLOUDFLARE))
            } else if address.contains("dbip-city-lite") {
                (200, Box::new(CITIES))
            } else if address.contains("oui.csv") {
                (200, Box::new(REGISTRY))
            } else if address.contains("rdap/ipv4.json") {
                (200, Box::new(BOOTSTRAP))
            } else if address.contains("example.com/slow") {
                (200, Box::new(Slow))
            } else if address.contains("example.com/panic") {
                panic!("the fetch gave up")
            } else if address.contains("example.com") {
                (200, Box::new(b"<html>".as_slice()))
            } else {
                (404, Box::new(io::empty()))
            };
            Ok(Incoming::new(
                status,
                address,
                SystemTime::now(),
                Headers::default(),
                body,
            ))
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
            Box::new(crate::test_support::UnpluggedLookups)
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
            network: Arc::new(Served),
            lookups: lookups(),
            capture: Box::new(TestCapture::with(
                adapters.clone(),
                Opening::Delivers(events.clone()),
            )),
            lists: Arc::new(Served),
        }
    }

    struct Mobile;

    impl LookupSystem for Mobile {
        fn resolve(&self, question: &Question, reply: Sink<DnsReply>) {
            reply.has_delivered(match question {
                Question::Pointer(_) => DnsReply::Names {
                    names: vec![MOBILE_NAME.to_owned()],
                    lifetime: Duration::from_mins(1),
                },
                Question::Address { .. } => DnsReply::Addresses {
                    addresses: vec![IpAddr::V4(MOBILE_ADDRESS)],
                    lifetime: Duration::from_mins(1),
                },
            });
        }
    }

    fn served(test: &str) -> impl Fn() -> Parts + Send + 'static {
        kept(fresh(test), Vec::new(), Vec::new())
    }

    struct Held {
        entered: Mutex<mpsc::Sender<()>>,
        release: Mutex<mpsc::Receiver<()>>,
    }

    impl ListsSystem for Held {
        fn sha256(&self, _bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]> {
            None
        }
    }

    impl Network for Held {
        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            Err("the tests reach no server".to_owned())
        }

        fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            if thread::current().name() == Some("lists") {
                let _ = self.entered.lock().expect("the entry reporter").send(());
                let _ = self.release.lock().expect("the release").recv();
            }
            changes.has_delivered(Reach::Internet);
            Some(Box::new(()))
        }
    }

    #[test]
    fn types_waits_for_the_lists_before_it_starts_capturing() {
        let root = fresh("lists-before-capture");
        let (entered_sender, entered) = mpsc::channel();
        let (release, release_receiver) = mpsc::channel();
        let (opened_sender, opened) = mpsc::channel();
        let held = Arc::new(Held {
            entered: Mutex::new(entered_sender),
            release: Mutex::new(release_receiver),
        });
        let lists = Arc::clone(&held);
        let parts = move || Parts {
            folders: Ok(Folders::under(&root.join("Roaming"), &root.join("Local"))),
            network: lists.clone(),
            lookups: Box::new(crate::test_support::UnpluggedLookups),
            capture: Box::new(TestCapture {
                opening_reporter: Some(Arc::new(Mutex::new(opened_sender.clone()))),
                ..TestCapture::with(vec![wi_fi()], Opening::Delivers(Vec::new()))
            }),
            lists: lists.clone(),
        };
        let runner = thread::spawn(move || {
            run_creating(
                &["types", "--for", "1", "--hide-address", "9.9.9.9"],
                parts,
                "",
                crate::recording::create,
            )
        });
        entered
            .recv_timeout(Duration::from_secs(5))
            .expect("the lists start waits");
        assert_eq!(
            opened.recv_timeout(Duration::from_secs(1)).err(),
            Some(mpsc::RecvTimeoutError::Timeout)
        );
        release.send(()).expect("the lists start continues");
        opened
            .recv_timeout(Duration::from_secs(5))
            .expect("the capture starts after the lists start");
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
            remote: Ipv4Addr::new(1, 2, 3, 4).into(),
            reading: sniffer_engine::datagram::AddressReading::Ipv4Header,
            local: Ipv4Addr::new(192, 168, 137, 23).into(),
            hardware: Some([0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03]),
            direction: Direction::Sent,
            bytes: 100,
            time: now(),
        })
    }

    fn held_root() -> (Arc<Held>, mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (entered_sender, entered) = mpsc::channel();
        let (release, release_receiver) = mpsc::channel();
        let held = Arc::new(Held {
            entered: Mutex::new(entered_sender),
            release: Mutex::new(release_receiver),
        });
        (held, entered, release)
    }

    #[test]
    fn watch_reads_the_cached_lists_before_its_first_frame() {
        let root = fresh("watch-lists-loaded");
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
        let lists = Arc::clone(&held);
        let parts = move || Parts {
            folders: Ok(Folders::under(&root.join("Roaming"), &root.join("Local"))),
            network: lists.clone(),
            lookups: Box::new(crate::test_support::UnpluggedLookups),
            capture: Box::new(TestCapture {
                opening_reporter: Some(Arc::new(Mutex::new(opened_sender.clone()))),
                ..TestCapture::with(vec![wi_fi()], Opening::Delivers(vec![peer_datagram()]))
            }),
            lists: lists.clone(),
        };
        let runner = thread::spawn(move || {
            run_creating(
                &["watch", "--for", "1"],
                parts,
                "",
                crate::recording::create,
            )
        });
        entered
            .recv_timeout(Duration::from_secs(5))
            .expect("the lists start waits");
        opened
            .recv_timeout(Duration::from_secs(5))
            .expect("the capture starts while the lists start waits");
        thread::sleep(Duration::from_millis(250));
        release.send(()).expect("the lists start continues");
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
    fn says_no_watch_problem_when_the_served_network_watches_reach() {
        let root = fresh("served-watch");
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
        let root = fresh("details-lists-loaded");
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
        let lists = Arc::clone(&held);
        let parts = move || Parts {
            folders: Ok(Folders::under(&root.join("Roaming"), &root.join("Local"))),
            network: lists.clone(),
            lookups: Box::new(crate::test_support::UnpluggedLookups),
            capture: Box::new(TestCapture::with(vec![], Opening::Panics)),
            lists: lists.clone(),
        };
        let runner = thread::spawn(move || {
            run_creating(&["details", "1.2.3.4"], parts, "", crate::recording::create)
        });
        entered
            .recv_timeout(Duration::from_secs(5))
            .expect("the lists start waits");
        thread::sleep(Duration::from_millis(250));
        release.send(()).expect("the lists start continues");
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
            ],
            kept(root, Vec::new(), Vec::new()),
            "",
            crate::recording::create,
        );
        assert_eq!(
            outcome.output,
            "173.245.48.1     Hosting, Cloudflare\n192.168.1.1      Local, IANA\n8.8.8.8          Unknown (provisional)\n2001:db8::1      Local, IANA\n"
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
        let root = fresh("type-mobile");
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
            kept_with(root, Vec::new(), Vec::new(), || Box::new(Mobile)),
            "",
            crate::recording::create,
        );
        assert_eq!(outcome.code, 0, "{}", outcome.errors);
        assert_eq!(outcome.output, "81.2.69.160      Mobile, reverse DNS\n");
    }

    #[test]
    fn shows_each_peers_city_and_each_local_devices_maker() {
        let root = fresh("city-maker");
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
                remote: Ipv4Addr::from(remote).into(),
                reading: sniffer_engine::datagram::AddressReading::Ipv4Header,
                local: Ipv4Addr::from(local).into(),
                hardware: Some(hardware),
                direction: Direction::Sent,
                bytes: 100,
                time: now(),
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
            ports: sniffer_engine::datagram::Ports {
                local: 3074,
                remote: 3074,
            },
            remote: Ipv4Addr::new(173, 245, 48, 1).into(),
            reading: sniffer_engine::datagram::AddressReading::Ipv4Header,
            local: Ipv4Addr::new(192, 168, 18, 17).into(),
            hardware: None,
            direction: Direction::Sent,
            bytes: 100,
            time: now(),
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
            || TestCapture::with(vec![wi_fi()], Opening::Panics).parts(),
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
            TestCapture {
                opening_reporter: Some(Arc::new(Mutex::new(opened_sender.clone()))),
                opening_gate: Some(Arc::clone(&gate)),
                ..TestCapture::with(vec![wi_fi()], Opening::Panics)
            }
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
            remote: Ipv4Addr::from(remote).into(),
            reading: sniffer_engine::datagram::AddressReading::Ipv4Header,
            local: Ipv4Addr::new(192, 168, 18, 17).into(),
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
        let root = fresh("kept-rules");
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
    fn saves_and_removes_an_ipv6_address_and_block_rule() {
        let root = fresh("ipv6-rules");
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
            let warned = run_creating(&arguments, served(&format!("warned-network-{case}")), "", crate::recording::create);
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
            let confirmed = run_creating(&arguments, served("confirmed"), "", crate::recording::create);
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
            served("both-confirmed"),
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
            served("unneeded-confirm"),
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
                "--hide-type takes one of local, game-server, vpn, satellite, hosting, mobile, isp, unknown, not robots.",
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
    fn reads_types_and_confirmations_through_one_grammar() {
        for typed in ["hosting", "Hosting"] {
            let accepted = run_creating(
                &["types", "--for", "0", "--hide-type", typed],
                served("typed"),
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
            served("confirmed-bare-network"),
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
            served("unhide-nowhere"),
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
            (
                ["--hide-organization", "Rockstar Games, Inc."],
                "organization:Rockstar Games, Inc.",
                "--hide-organization Rockstar Games, Inc. would hide Game server networks: Rockstar AS46555, Rockstar AS202021.",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let mut arguments = vec!["types", "--for", "0"];
            arguments.extend(rule);
            let warned = run_creating(&arguments, served(&format!("warned-block-{case}")), "", crate::recording::create);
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
            let confirmed = run_creating(&arguments, served("hide-game-networks"), "", crate::recording::create);
            assert_eq!(confirmed.code, 1, "{}", confirmed.errors);
            assert!(confirmed.errors.is_empty(), "{}", confirmed.errors);
        }
    }

    #[test]
    fn prints_every_list_with_its_age_records_and_last_error() {
        let outcome = run_creating(&["lists"], served("table"), "", crate::recording::create);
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
        assert!(refused.output.contains("Tried cloudflare once from https://example.com/page: refused, the download isn't the list: line 1 holds no address block; the list in use is unchanged."), "{}", refused.output);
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
                "https://www.cloudflare.com/ips-v4",
            ],
            served("trial-accepted"),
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
        let unknown = run_creating(
            &[
                "lists",
                "--try",
                "nothing",
                "--from",
                "https://example.com/",
            ],
            served("trial-unknown"),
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
            served("trial-panic"),
            "",
            crate::recording::create,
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
    fn a_trial_stops_with_the_reason_its_lists_service_stopped() {
        assert!(TrialDying.sha256(b"abc").is_none());
        let outcome = run_creating(
            &[
                "lists",
                "--try",
                "cloudflare",
                "--from",
                "https://example.com/",
            ],
            || Parts {
                folders: Err(sniffer_engine::folders::FolderError::Windows(
                    "this test keeps no lists".to_owned(),
                )),
                network: Arc::new(TrialDying),
                lists: Arc::new(TrialDying),
                ..TestCapture::with(vec![wi_fi()], Opening::Panics).parts()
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
    fn a_lists_wait_that_runs_late_says_it_timed_out() {
        let sniffer = Sniffer::assemble(
            Parts {
                lists: Arc::new(Unplugged),
                ..TestCapture::with(vec![wi_fi()], Opening::Panics).parts()
            },
            None,
        )
        .expect("the Sniffer starts");
        let parts = || -> Parts { unreachable!("the engine is already assembled") };
        let host = Host {
            parts: &parts,
            clock: &now,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            is_interrupted: &is_never_interrupted,
        };
        assert_eq!(
            wait(&sniffer, &host, Some(Instant::now()), |_| false),
            Ok(ListWaited::TimedOut)
        );
        let _ = sniffer.stop();
    }

    #[test]
    fn an_interrupt_ends_the_wait_for_a_trial_answer() {
        let sniffer = Sniffer::assemble(
            Parts {
                lists: Arc::new(Unplugged),
                ..TestCapture::with(vec![wi_fi()], Opening::Panics).parts()
            },
            None,
        )
        .expect("the Sniffer starts");
        let parts = || -> Parts { unreachable!("the engine is already assembled") };
        let host = Host {
            parts: &parts,
            clock: &now,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            is_interrupted: &is_always_interrupted,
        };
        assert_eq!(
            trial_within(
                &sniffer,
                &host,
                "cloudflare",
                &HttpsAddress::parse("https://example.com/").expect("an HTTPS address"),
                None
            ),
            Err(crate::command::CommandFailure::Reported)
        );
        let _ = sniffer.stop();
    }

    #[test]
    fn a_trial_does_not_read_an_earlier_trials_answer() {
        let root = fresh("trial-own");
        let sniffer = Sniffer::assemble(
            Parts {
                folders: Ok(Folders::under(&root.join("Roaming"), &root.join("Local"))),
                network: Arc::new(Served),
                lists: Arc::new(Served),
                ..TestCapture::with(vec![wi_fi()], Opening::Panics).parts()
            },
            None,
        )
        .expect("the Sniffer starts");
        let (reply, answer) =
            sniffer_engine::service::Reply::channel(sniffer_engine::lists::TrialAnswer::Stopped);
        assert!(sniffer.lists.has_sent(sniffer_engine::lists::Command::Try {
            key: "cloudflare".to_owned(),
            from:
                HttpsAddress::parse("https://www.cloudflare.com/ips-v4").expect("an HTTPS address"),
            reply,
        }));
        assert!(matches!(
            answer.recv_timeout(Duration::from_secs(5)),
            Ok(sniffer_engine::lists::TrialAnswer::Tried(_))
        ));
        let parts = || -> Parts { unreachable!("the engine is already assembled") };
        let host = Host {
            parts: &parts,
            clock: &now,
            typed: &Mutex::new(None),
            create: &crate::recording::create,
            is_interrupted: &is_never_interrupted,
        };
        assert_eq!(
            trial_within(
                &sniffer,
                &host,
                "cloudflare",
                &HttpsAddress::parse("https://example.com/slow").expect("an HTTPS address"),
                Some(Instant::now() + Duration::from_millis(50))
            ),
            Ok(None)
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
            served("deadline"),
            "",
            crate::recording::create,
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
        let sniffer = Sniffer::assemble(
            TestCapture::with(vec![wi_fi()], Opening::Panics).parts(),
            None,
        )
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
            Err(crate::command::CommandFailure::Reported)
        );
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn a_stop_without_a_cause_reports_the_fallback_sentence() {
        assert_eq!(
            ListWaited::Stopped(None).ready("the lists service stopped"),
            Err(crate::command::CommandFailure::Unable(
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
                folders: Ok(Folders::under(&root.join("Roaming"), &root.join("Local"))),
                network: Arc::new(LoadedThenDied),
                lookups: Box::new(crate::test_support::UnpluggedLookups),
                capture: Box::new(TestCapture::with(vec![wi_fi()], Opening::Panics)),
                lists: Arc::new(LoadedThenDied),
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
                        && stopped.cause
                        == Cause::Said(Message::new(
                            "the lists service died after it loaded",
                        ))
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
            Err(crate::command::CommandFailure::Unable(
                "Sniffer's lists service stopped: the lists service died after it loaded"
                    .to_owned()
            ))
        );
        assert!(matches!(
            wait(&sniffer, &host, None, |_| false),
            Ok(ListWaited::Stopped(Some(stopped)))
                if stopped.cause
                == Cause::Said(Message::new("the lists service died after it loaded"))
        ));
        let loaded = LoadedThenDied;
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
            let outcome = run_creating(
                &arguments,
                || Parts {
                    network: Arc::new(Died),
                    lists: Arc::new(Died),
                    ..TestCapture::with(vec![wi_fi()], Opening::Delivers(Vec::new())).parts()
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
        assert!(Died.exchange().is_err());
        assert_eq!(Died.sha256(b"abc"), None);
    }

    #[test]
    fn types_stops_with_the_reason_its_capture_service_stopped() {
        let outcome = run_creating(
            &["types", "--for", "3"],
            || {
                TestCapture {
                    panics_on_list: Some(2),
                    ..TestCapture::with(
                        vec![wi_fi()],
                        Opening::ListsAfter(Duration::from_millis(100), vec![wi_fi()]),
                    )
                }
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
                "https://www.cloudflare.com/ips-v4",
            ],
            || Parts {
                folders: Err(sniffer_engine::folders::FolderError::Windows(
                    "this test keeps no history".to_owned(),
                )),
                network: Arc::new(Unplugged),
                lookups: Box::new(crate::test_support::UnpluggedLookups),
                capture: Box::new(TestCapture::with(Vec::new(), Opening::Delivers(Vec::new()))),
                lists: Arc::new(Unplugged),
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
    fn hashes_nothing_on_a_test_pc() {
        assert!(Unplugged.exchange().is_err());
        assert_eq!(Unplugged.sha256(b"abc"), None);
        assert_eq!(Served.sha256(b"abc"), None);
    }

    #[test]
    fn marks_a_stale_or_refreshing_list_and_names_its_age_in_whole_units() {
        let status = ListStatus {
            key: "aws",
            owner: "AWS",
            records: Some(10_743),
            age: Age::Updated(now() - Duration::from_secs(3 * SECONDS_PER_DAY.unsigned_abs() + 5)),
            is_stale: true,
            is_fetching: true,
            error: None,
            credit: None,
        };
        let row = ListRow::of(&status, now());
        assert_eq!(row.key, "aws");
        assert_eq!(row.owner, "AWS");
        assert_eq!(row.age, "Updated 3 days ago, stale, refreshing");
        assert_eq!(row.records, "10743");
        assert_eq!(row.error, "");
        assert_eq!(
            ListRow::of(
                &ListStatus {
                    age: Age::Unknown,
                    is_stale: false,
                    is_fetching: false,
                    ..status
                },
                now()
            )
            .cells()[2],
            "Downloaded, age unknown"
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

    fn a_rule_key() -> impl Strategy<Value = RuleKey> {
        prop_oneof![
            any::<u32>()
                .prop_map(|bits| RuleKey::of(&Target::Address(Ipv4Addr::from_bits(bits).into()))),
            (any::<u32>(), 0_u8..=32).prop_map(|(bits, prefix_length)| RuleKey::of(
                &Target::Block(
                    AddressBlock::new(Ipv4Addr::from_bits(bits), prefix_length).expect("a block")
                )
            )),
            any::<u32>().prop_map(|number| RuleKey::of(&Target::Network(AsNumber(number)))),
            "[a-z][a-z ]{0,10}[a-z]".prop_map(|name| RuleKey::of(&Target::Organization(name))),
            prop::sample::select(IpType::ALL.to_vec())
                .prop_map(|ip_type| RuleKey::of(&Target::Type(ip_type))),
        ]
    }

    proptest! {
        #![proptest_config(fixed(256))]

        #[test]
        fn reads_back_every_confirmation_it_writes(
            keys in prop::collection::vec(a_rule_key(), 1..4),
        ) {
            let entries: Vec<String> = keys.iter().map(RuleKey::entry).collect();
            for (key, entry) in keys.iter().zip(&entries) {
                prop_assert_eq!(RuleKey::from_entry(entry), Some(key.clone()), "{}", entry);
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
                prop_assert!(RuleKind::named(kind).is_some(), "{}", given);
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
            let _ = RuleKey::from_entry(&given);
        }
    }
}
