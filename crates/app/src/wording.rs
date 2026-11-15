use std::time::{Duration, SystemTime};

use sniffer_engine::adapter::{ListFailure, NetmaskProblem};
use sniffer_engine::capture::{CaptureFailure, Unopened};
use sniffer_engine::devices::NeighbourProblem;
use sniffer_engine::folders::FolderError;
use sniffer_engine::http::{AddressError, FetchError};
use sniffer_engine::line::LineState;
use sniffer_engine::lists::{
    Failure, LedgerProblem, ListsProblem, ParseError, SavedFailure, UnreadLedger,
};
use sniffer_engine::location::{AsNumber, GeoIpError, Place};
use sniffer_engine::lookups::{HostnameFailure, Lookup, LookupFailure, LookupProblem, Pending};
use sniffer_engine::peers::Traffic;
use sniffer_engine::recorder::{RecordingError, RecordingFailure};
use sniffer_engine::recording::{LONGEST_LINE, ReadError};
use sniffer_engine::service::{Cause, StartFailure, Step, Stopped};
use sniffer_engine::session::{Contradiction, HEADING, Refusal};
use sniffer_engine::sniffer::{CAPTURE_PATIENCE, Need, StopError, Why};
use sniffer_engine::storage::{
    AddressListFailure, EditError, EntryProblem, ExportFailure, FORMAT, ImportFailure,
    LONGEST_LABEL, LONGEST_LIST_NAME, LONGEST_NOTE, Problem, ProblemFailure, Section, VERSION,
};
use sniffer_engine::text::{self, Counted};

pub(crate) const UNKNOWN: &str = text::UNKNOWN;
pub(crate) const NO_ADAPTER: &str = "No console adapter and no internet connection.";

pub(crate) fn counted(count: impl Counted, singular: &str, plural: &str) -> String {
    text::counted(count, singular, plural)
}

pub(crate) fn counted_grouped(count: impl Counted, singular: &str, plural: &str) -> String {
    text::counted_grouped(count, singular, plural)
}

pub(crate) fn traffic(traffic: Traffic) -> String {
    traffic.to_string()
}

pub(crate) fn line(state: &LineState) -> String {
    if state.sent == 0 {
        return format!("Your line: no echoes sent yet, to {}", state.target);
    }
    let Some(delay) = state.delay else {
        return format!(
            "Your line: no answer yet, {} of {} lost, to {}",
            state.lost, state.sent, state.target
        );
    };
    let jitter = state
        .jitter
        .map_or_else(|| "no jitter yet".to_owned(), millis);
    let lost = if state.lost == 0 {
        "no echoes lost".to_owned()
    } else {
        format!("{} of {} lost", state.lost, state.sent)
    };
    format!(
        "Your line: {} ms delay, {jitter}, {lost}, to {}",
        delay.last.as_millis(),
        state.target
    )
}

fn millis(duration: Duration) -> String {
    let tenths = duration.as_nanos().saturating_add(50_000) / 100_000;
    format!("{}.{} ms jitter", tenths / 10, tenths % 10)
}

pub(crate) fn neighbour_problem(problem: &NeighbourProblem) -> String {
    match problem {
        NeighbourProblem::Table(message) => {
            format!(
                "Sniffer couldn't read Windows' neighbour table: {}",
                message.text()
            )
        }
        NeighbourProblem::Hotspot(message) => format!(
            "Sniffer couldn't read the Mobile Hotspot clients: {}",
            message.text()
        ),
    }
}

pub(crate) fn ago(now: SystemTime, then: SystemTime) -> String {
    text::ago(now, then)
}

pub(crate) fn duration(duration: Duration) -> String {
    text::duration(duration)
}

pub(crate) fn utc(time: SystemTime) -> String {
    text::utc(time)
}

pub(crate) fn as_number(number: AsNumber) -> String {
    number.to_string()
}

pub(crate) fn place_text(place: Option<Place>) -> String {
    place.map_or_else(|| UNKNOWN.to_owned(), |place| place.to_string())
}

pub(crate) fn capture_failure(failure: &CaptureFailure) -> String {
    match failure {
        CaptureFailure::Npcap(message) | CaptureFailure::Panicked(message) => {
            message.text().to_owned()
        }
        CaptureFailure::PanickedUnsaid => "it didn't say why".to_owned(),
        CaptureFailure::UnreadableLink(link_type) => {
            format!("Sniffer can't read this adapter's packets, whose link type is {link_type}")
        }
        CaptureFailure::Unopened(Unopened::NotLoaded) => {
            "Sniffer hasn't loaded Npcap yet".to_owned()
        }
        CaptureFailure::Unopened(Unopened::Thread(message)) => {
            format!("Sniffer couldn't start the capture: {}", message.text())
        }
        CaptureFailure::Vanished => "The capture stopped without saying why".to_owned(),
        CaptureFailure::EndedOnItsOwn => "The capture ended on its own".to_owned(),
    }
}

pub(crate) fn listing_failure(failure: &ListFailure) -> String {
    match failure {
        ListFailure::NotLoaded => "Sniffer hasn't loaded Npcap yet".to_owned(),
        ListFailure::Npcap(message) => message.text().to_owned(),
        ListFailure::ConsoleNetmask {
            adapter,
            host,
            problem,
        } => {
            let problem = match problem {
                NetmaskProblem::Missing => "has no netmask".to_owned(),
                NetmaskProblem::Unreadable(netmask) => format!("has the netmask {netmask}"),
            };
            format!(
                "the console adapter {adapter} has the address {host}, which {problem}, \
                 so Sniffer can't tell the console's traffic from this PC's."
            )
        }
    }
}

pub(crate) fn start_failure(failure: &StartFailure) -> String {
    match failure {
        StartFailure::Thread(message) => message.text().to_owned(),
        StartFailure::StoppedBefore(step) => format!("it stopped before {}", step_text(*step)),
        StartFailure::FeedRefused => "the capture feed refused it".to_owned(),
    }
}

fn step_text(step: Step) -> String {
    match step {
        Step::SessionFeed => "the session feed joined it".to_owned(),
        Step::HistoryFeed => "the history feed joined it".to_owned(),
        Step::SavedAdapterChoice => "the saved adapter choice was sent".to_owned(),
        Step::SavedDeviceChoice => "the saved device choice was sent".to_owned(),
        Step::LookupPeers => "the lookup peers joined it".to_owned(),
        Step::ListFeed => "the list feed joined it".to_owned(),
        Step::LineFeed => "the line feed joined it".to_owned(),
    }
}

pub(crate) fn recording_error(error: &RecordingError) -> String {
    match error {
        RecordingError::Create { path, reason } => {
            format!("Sniffer couldn't create {path}: {}", reason.text())
        }
        RecordingError::Start(error) => {
            format!(
                "Sniffer couldn't start its {} thread: {}",
                error.thread,
                start_failure(&error.failure)
            )
        }
        RecordingError::Stopped(stopped) => stopped_text(stopped),
        RecordingError::StillRunning(thread) => still_running(thread),
        RecordingError::Failed(failure) => recording_failure(failure),
    }
}

pub(crate) fn cause(cause: &Cause) -> String {
    match cause {
        Cause::Said(message) => message.text().to_owned(),
        Cause::Unsaid => "it didn't say why".to_owned(),
    }
}

pub(crate) fn stopped_text(stopped: &Stopped) -> String {
    format!(
        "Sniffer's {} service stopped: {}",
        stopped.thread,
        cause(&stopped.cause)
    )
}

pub(crate) fn stop_error(error: &StopError) -> String {
    match error {
        StopError::Save(problem) => storage_problem(problem),
        StopError::Service(stopped) => stopped_text(stopped),
        StopError::StillRunning(thread) => still_running(thread),
    }
}

pub(crate) fn why(why: &Why) -> String {
    match why {
        Why::Service(stopped) => stopped_text(stopped),
        Why::Notebook(problem) => storage_problem(problem),
    }
}

pub(crate) fn late(need: &Need) -> String {
    match need {
        Need::Started(_) | Need::Settled(_) | Need::Failed => format!(
            "Sniffer's capture service didn't finish starting within {} seconds.",
            CAPTURE_PATIENCE.as_secs()
        ),
        Need::Notebook => "Sniffer's storage service didn't answer in time.".to_owned(),
        Need::Lists | Need::Refreshed | Need::Tried { .. } => {
            "Sniffer's lists service didn't answer in time.".to_owned()
        }
        Need::Addresses(_) => "Sniffer's lookups service didn't answer in time.".to_owned(),
    }
}

fn still_running(thread: &str) -> String {
    format!("Sniffer's {thread} service didn't stop in time")
}

pub(crate) fn recording_failure(failure: &RecordingFailure) -> String {
    match failure {
        RecordingFailure::Write(message) => {
            format!("Sniffer couldn't write the recording: {}", message.text())
        }
        RecordingFailure::Read(message) => {
            format!("Sniffer couldn't read a note: {}", message.text())
        }
    }
}

pub(crate) fn shown(text: &str) -> String {
    text::shown(text)
}

pub(crate) fn address_error(error: AddressError) -> String {
    match error {
        AddressError::NotHttps => "isn't an HTTPS address with a domain name".to_owned(),
        AddressError::CarriesAPublicAddress => "carries a public address".to_owned(),
    }
}

pub(crate) fn lookup_failure(failure: &LookupFailure) -> String {
    match failure {
        LookupFailure::NoRegistry => "No registry lists this address".to_owned(),
        LookupFailure::BootstrapRefused(refusal) => format!(
            "The registry's base in IANA's bootstrap file {}",
            address_error(*refusal)
        ),
        LookupFailure::BootstrapUnreadable => {
            "Sniffer couldn't read IANA's RDAP bootstrap file".to_owned()
        }
        LookupFailure::AnswerUnreadable => "The registry's answer couldn't be read".to_owned(),
        LookupFailure::HttpUnavailable(reason) => format!(
            "Sniffer couldn't open Windows' HTTP stack: {}",
            reason.text()
        ),
        LookupFailure::Hostname(reason) => hostname_failure(*reason),
        LookupFailure::Unreachable(reason) => {
            format!("Couldn't reach the registry: {}", reason.text())
        }
        LookupFailure::RedirectRefused | LookupFailure::LeftHttps => {
            "The registry sent Sniffer away from HTTPS".to_owned()
        }
        LookupFailure::Status(code) => format!("The registry answered {code}"),
        LookupFailure::TooLarge(ceiling) => format!(
            "The registry's answer passed its ceiling of {} bytes",
            ceiling.0
        ),
        LookupFailure::Interrupted(reason) => {
            format!("The registry's answer didn't finish: {}", reason.text())
        }
        LookupFailure::Short { promised, sent } => format!(
            "The registry's answer didn't finish: the server promised {promised} bytes and sent {sent}"
        ),
        LookupFailure::TimedOut => "The registry didn't answer in time".to_owned(),
        LookupFailure::Stopped => "Sniffer stopped the request".to_owned(),
        LookupFailure::Lost => "The lookup thread stopped before it answered".to_owned(),
        LookupFailure::Unsaved(reason) => {
            format!("Sniffer couldn't save the answer: {}", reason.text())
        }
    }
}

pub(crate) fn hostname_failure(failure: HostnameFailure) -> String {
    match failure {
        HostnameFailure::DifferentQuestion => {
            "Windows answered a different DNS question".to_owned()
        }
        HostnameFailure::NoResult => "Windows gave no DNS result".to_owned(),
        HostnameFailure::Refused(status) => {
            format!("Windows refused the DNS query, status {status}")
        }
        HostnameFailure::Record(code) => format!("DNS status {code}"),
        HostnameFailure::TimedOut(timeout) => format!(
            "Windows didn't answer the DNS query within {} seconds",
            timeout.as_secs()
        ),
    }
}

pub(crate) fn lookup_problem(problem: &LookupProblem) -> String {
    match problem {
        LookupProblem::KeptFolder(error) => {
            format!(
                "Sniffer couldn't keep lookup answers: {}",
                folder_error(error)
            )
        }
        LookupProblem::KeptListing(reason) => format!(
            "Sniffer couldn't list its kept lookup answers: {}",
            reason.text()
        ),
        LookupProblem::KeptReading(reason) => {
            format!(
                "Sniffer couldn't read a kept lookup answer: {}",
                reason.text()
            )
        }
        LookupProblem::KeptText(reason) => format!(
            "Sniffer couldn't read a kept lookup answer, since it isn't text: {}",
            reason.text()
        ),
        LookupProblem::KeptRemoving(reason) => format!(
            "Sniffer couldn't remove an expired lookup answer: {}",
            reason.text()
        ),
        LookupProblem::KeptSaving(reason) => {
            format!("Sniffer couldn't keep a lookup answer: {}", reason.text())
        }
    }
}

fn folder_error(error: &FolderError) -> String {
    match error {
        FolderError::Unnamed => "Sniffer's cache files have no names".to_owned(),
        FolderError::Windows(reason) => shown(reason.text()),
    }
}

fn geoip_error(error: &GeoIpError) -> String {
    match error {
        GeoIpError::Unreadable(reason) => {
            format!("the file isn't a GeoIP database: {}", reason.text())
        }
        GeoIpError::Loops => "the file isn't a GeoIP database: its search tree loops".to_owned(),
        GeoIpError::BuiltInUnreadable => "Sniffer can't read its own copy of a GeoIP database, so it can't tell a download's kind".to_owned(),
        GeoIpError::WrongDatabase { found, expected } => {
            format!("the database is {}, not {}", found.text(), expected.text())
        }
    }
}

pub(crate) fn parse_error(error: &ParseError) -> String {
    match error {
        ParseError::NotText(reason) => format!("the list isn't UTF-8 text: {}", reason.text()),
        ParseError::NotJson { offset } => format!("not JSON at byte {offset}"),
        ParseError::TooDeep { offset, deepest } => {
            format!("nested deeper than {deepest} levels at byte {offset}")
        }
        ParseError::GeoIp(error) => geoip_error(error),
        ParseError::NoColumns { list, columns } => format!("{list} has no {columns} columns"),
        ParseError::NoColumn { list, column } => format!("{list} has no {column} column"),
        ParseError::NoAssignment { line } => format!("line {line} holds no assignment"),
        ParseError::NoAsNumber { line } => format!("line {line} holds no AS number"),
        ParseError::NoAsShare { line } => format!("line {line} holds no AS number and share"),
        ParseError::NoAddressBlock { line } => format!("line {line} holds no address block"),
        ParseError::NotAnAddress(address) => format!("{address} is no IP address or block"),
        ParseError::BlockTooWide { block, widest } => {
            format!("{block} is wider than a /{widest} block")
        }
        ParseError::NoChecksum => "the checksum file holds no SHA-256".to_owned(),
        ParseError::NoPageLink => "the page link needs a start and an end".to_owned(),
        ParseError::NoPageFile { starts, ends } => {
            format!("the page names no {starts}…{ends} file")
        }
        ParseError::TwoPageFiles { first, second } => {
            format!("the page names two files, {first} and {second}")
        }
        ParseError::NoRegistryRows => "the registry has no rows, no Address Block and Globally Reachable columns, or a row without them".to_owned(),
    }
}

pub(crate) fn list_failure(failure: &Failure) -> String {
    let words = match failure {
        Failure::Address(address) => format!("{address} is no HTTPS address"),
        Failure::Fetch(FetchError::Stack(reason)) => {
            format!(
                "Sniffer couldn't open Windows' HTTP stack: {}",
                reason.text()
            )
        }
        Failure::Fetch(FetchError::Unreachable(reason)) => {
            format!("the server can't be reached: {}", reason.text())
        }
        Failure::Fetch(FetchError::Status { code, .. }) => {
            format!("the server answered {code}")
        }
        Failure::Fetch(FetchError::TooLarge(ceiling)) => {
            format!("the download passed its ceiling of {} bytes", ceiling.0)
        }
        Failure::Fetch(FetchError::RefusedRedirect | FetchError::LeftHttps(_)) => {
            "the server sent Sniffer away from HTTPS".to_owned()
        }
        Failure::Fetch(FetchError::Interrupted(reason) | FetchError::Unsaved(reason)) => {
            format!("the download didn't finish: {}", reason.text())
        }
        Failure::Fetch(FetchError::Short { promised, sent }) => format!(
            "the download didn't finish: the server promised {promised} bytes and sent {sent}"
        ),
        Failure::Unsaved(reason) => format!("the download didn't finish: {}", reason.text()),
        Failure::NoFileName(key) => format!("the download didn't finish: {key} has no file name"),
        Failure::NotAFileName(key) => format!("the download didn't finish: {key} is no file name"),
        Failure::Unparsed(error) => format!("the download isn't the list: {}", parse_error(error)),
        Failure::Empty => "the download holds no records".to_owned(),
        Failure::TooFew { records, held } => {
            format!("the download holds {records} records, fewer than half of the {held} in use")
        }
        Failure::Older { .. } => "the download is older than the copy in use".to_owned(),
        Failure::Checksum => "the download doesn't match its published SHA-256".to_owned(),
        Failure::Unhashed => "Sniffer couldn't hash the download to check it".to_owned(),
        Failure::UnknownList(key) => format!("no list is named {key}"),
        Failure::Unstarted(reason) => {
            format!("Sniffer couldn't start the download: {}", reason.text())
        }
        Failure::ThreadStopped => "Sniffer's trial thread stopped before it answered".to_owned(),
        Failure::Saved { list, reason } => {
            let reason = match reason {
                SavedFailure::File(reason) => reason.text().to_owned(),
                SavedFailure::Unparsed(error) => parse_error(error),
                SavedFailure::Empty => "it holds no records".to_owned(),
            };
            format!("Sniffer couldn't read the saved {list} list: {reason}")
        }
        Failure::Stored(words) => words.text().to_owned(),
        Failure::NotPublished(month) => format!("the file for {month} isn't published yet"),
        Failure::NoTrial(key) => format!(
            "{key} takes no other address, since it is built in or checked against its own files"
        ),
        Failure::Unpacked(reason) => format!("the download doesn't unpack: {}", reason.text()),
        Failure::Fetch(FetchError::TimedOut) => "the server didn't answer in time".to_owned(),
        Failure::Fetch(FetchError::Lost) => {
            "the download thread stopped before it answered".to_owned()
        }
        Failure::Fetch(FetchError::Stopped) | Failure::Stopped => {
            "a capture started, so the download waits".to_owned()
        }
    };
    shown(&words)
}

pub(crate) fn lists_problem(problem: &ListsProblem) -> String {
    match problem {
        ListsProblem::Unwatched => "Sniffer couldn't watch whether the PC is online, so a list that failed waits for its next check instead of retrying when the network comes back".to_owned(),
        ListsProblem::Folder(error) => format!(
            "Sniffer couldn't find its cache folder: {}",
            folder_error(error)
        ),
        ListsProblem::Ledger(problem) => ledger_problem(problem),
        ListsProblem::Unreadable(failure) => list_failure(failure),
        ListsProblem::Many(problems) => problems
            .iter()
            .map(lists_problem)
            .collect::<Vec<_>>()
            .join("; "),
    }
}

fn unread_ledger(reason: &UnreadLedger) -> String {
    match reason {
        UnreadLedger::File(reason) => shown(reason.text()),
        UnreadLedger::UnknownVersion(version) => {
            format!("version {version} is one this Sniffer doesn't know")
        }
        UnreadLedger::NoVersion => "the first line is no version this Sniffer knows".to_owned(),
    }
}

fn ledger_problem(problem: &LedgerProblem) -> String {
    match problem {
        LedgerProblem::Read(reason) => {
            format!(
                "Sniffer couldn't read its list ledger: {}",
                unread_ledger(reason)
            )
        }
        LedgerProblem::Save(reason) => {
            format!(
                "Sniffer couldn't save its list ledger: {}",
                shown(reason.text())
            )
        }
        LedgerProblem::Unreadable(reason) => format!(
            "Sniffer couldn't save its list ledger: the ledger couldn't be read: {}",
            unread_ledger(reason)
        ),
        LedgerProblem::Held => {
            "Another Sniffer keeps the lists current, so this Sniffer didn't download any list."
                .to_owned()
        }
    }
}

pub(crate) fn lookup<T>(
    lookup: &Lookup<T>,
    found: impl FnOnce(&T) -> String,
    nothing: &str,
) -> String {
    match lookup {
        Lookup::Found(found_value) => found(found_value),
        Lookup::Nothing => nothing.to_owned(),
        Lookup::Pending(Pending::Retrying { reason, .. }) => {
            format!("Couldn't look up: {}, trying again", lookup_failure(reason))
        }
        Lookup::Pending(Pending::Queued { .. } | Pending::InFlight { .. }) => {
            "Looking up".to_owned()
        }
        Lookup::Offline => "Not looked up, offline".to_owned(),
        Lookup::Failed(reason) => format!("Couldn't look up: {}", lookup_failure(reason)),
    }
}

pub(crate) fn refusal(refusal: &Refusal) -> String {
    match refusal {
        Refusal::NoSection => format!("The report has no \"{HEADING}\" section"),
        Refusal::NoRecording => "The report doesn't name its recording".to_owned(),
        Refusal::Unreadable(line) => format!(
            "Sniffer can't read this line of the report: {}",
            shown(line.text())
        ),
        Refusal::Unknown(name) => format!(
            "The report names a number Sniffer doesn't know: {}",
            shown(name.text())
        ),
        Refusal::Repeated(name) => format!("The report gives {} twice", shown(name.text())),
        Refusal::Missing(number) => format!("The report has no line for {number}"),
        Refusal::NotMeasured { number, why } => {
            format!("{number} was not measured: {}", shown(why.text()))
        }
        Refusal::NoSamples(number) => format!("{number} was measured from no samples"),
        Refusal::Contradicts(contradiction) => self::contradiction(contradiction),
    }
}

pub(crate) fn contradiction(contradiction: &Contradiction) -> String {
    match contradiction {
        Contradiction::Zero(number) => format!("{number} is zero, which no measurement gives"),
        Contradiction::QuietNotBeforeLeft => {
            "Quiet after must be shorter than Left after, or no peer is quiet before it leaves"
                .to_owned()
        }
        Contradiction::TogetherCountUnderTwo => {
            "Together count must be at least 2, since going quiet together takes two".to_owned()
        }
        Contradiction::HalfTheVoice => "Only one of the two voice sizes was measured".to_owned(),
        Contradiction::VoiceReversed => "Voice smallest is larger than Voice largest".to_owned(),
        Contradiction::RelayingNotAboveOne => {
            "Relaying above must be more than 1 time the median".to_owned()
        }
        Contradiction::SwitchAfterLeft => "Stream lasts plus Together within plus Stream gap must be shorter than Left after, or a relay switch is seen only after its players count as left".to_owned(),
    }
}

pub(crate) fn storage_problem(problem: &Problem) -> String {
    match problem {
        Problem::NoFolders(FolderError::Unnamed) => {
            "Sniffer couldn't use its storage: Sniffer's cache files have no names".to_owned()
        }
        Problem::NoFolders(FolderError::Windows(reason)) => format!(
            "Sniffer couldn't find your AppData folders: {}",
            shown(reason.text())
        ),
        Problem::Held => {
            "Another Sniffer is using your storage. Close it and try again.".to_owned()
        }
        Problem::Newer { found, known } => format!(
            "A newer Sniffer saved this storage, in layout {found}; this one knows up to layout {known}, so it leaves the file as it is."
        ),
        Problem::Edit(error) => edit_error(error),
        Problem::Corrupt { file, kept_as } => format!(
            "Sniffer couldn't read {file}, so it kept it as {kept_as} and started a new one."
        ),
        Problem::Failed(failure) => format!(
            "Sniffer couldn't use its storage: {}",
            problem_failure(failure)
        ),
        Problem::Stopped => "Sniffer's storage service stopped.".to_owned(),
    }
}

fn problem_failure(failure: &ProblemFailure) -> String {
    match failure {
        ProblemFailure::Database(reason) | ProblemFailure::Refused(reason) => shown(reason.text()),
        ProblemFailure::Unreadable => "a storage file is unreadable".to_owned(),
        ProblemFailure::File(error) => shown(error.reason().text()),
        ProblemFailure::Foreign(name) => format!("{name} holds another program's data"),
    }
}

pub(crate) fn edit_error(error: &EditError) -> String {
    match error {
        EditError::EmptyListName => "A list needs a name.".to_owned(),
        EditError::NotOnList => "That peer isn't on that list.".to_owned(),
        EditError::DuplicateRule => "That hide rule already exists.".to_owned(),
        EditError::NoSuchRule => "There is no such hide rule.".to_owned(),
        EditError::TooLong { kind, longest } => {
            format!("A {kind} holds at most {longest} bytes.")
        }
        EditError::RuleNotReturned => {
            "Sniffer couldn't use its storage: the stored rule came back empty".to_owned()
        }
        EditError::Failed(reason) => {
            format!("Sniffer couldn't use its storage: {}", shown(reason.text()))
        }
    }
}

pub(crate) fn export_failure(path: &str, failure: &ExportFailure) -> String {
    match failure {
        ExportFailure::Notebook(problem) => storage_problem(problem),
        ExportFailure::Refused(refusal) => format!(
            "Sniffer couldn't export {path}: {}",
            import_failure(refusal)
        ),
    }
}

pub(crate) fn import_failure(failure: &ImportFailure) -> String {
    match failure {
        ImportFailure::TooBig { longest } => format!("it is larger than {longest} bytes"),
        ImportFailure::Unreadable(error) => {
            format!("it couldn't be read: {}", shown(error.reason().text()))
        }
        ImportFailure::NotJson => "it isn't JSON".to_owned(),
        ImportFailure::Missing(section) => format!("it has no {}", section.name()),
        ImportFailure::NotObject(section) => {
            format!("its {} aren't an object keyed by address", section.name())
        }
        ImportFailure::WrongFormat { found: Some(found) } => {
            format!("it names the format {}, not {FORMAT}", shown(found.text()))
        }
        ImportFailure::WrongFormat { found: None } => "it has no format name".to_owned(),
        ImportFailure::WrongVersion => format!("its version isn't the number {VERSION}"),
        ImportFailure::Newer { found, known } => {
            format!("its version {} is newer than {known}", shown(found.text()))
        }
        ImportFailure::Entry { address, problem } => format!(
            "entry {} {}",
            shown(address.text()),
            entry_problem(*problem)
        ),
    }
}

fn entry_problem(problem: EntryProblem) -> String {
    match problem {
        EntryProblem::NotAnAddress => "isn't an IPv4 or IPv6 address".to_owned(),
        EntryProblem::NotText(Section::Labels) => "has a label that isn't text".to_owned(),
        EntryProblem::NotText(Section::Notes) => "has a note that isn't text".to_owned(),
        EntryProblem::NotText(Section::Lists) => "has a list name that isn't text".to_owned(),
        EntryProblem::NotLists => "doesn't hold a list of list names".to_owned(),
        EntryProblem::Empty(Section::Labels) => "has an empty label".to_owned(),
        EntryProblem::Empty(Section::Notes) => "has an empty note".to_owned(),
        EntryProblem::Empty(Section::Lists) => "has an empty list name".to_owned(),
        EntryProblem::LabelTooLong => format!("has a label longer than {LONGEST_LABEL} bytes"),
        EntryProblem::NoteTooLong => format!("has a note longer than {LONGEST_NOTE} bytes"),
        EntryProblem::ListNameTooLong => {
            format!("has a list name longer than {LONGEST_LIST_NAME} bytes")
        }
    }
}

pub(crate) fn address_list_failure(failure: &AddressListFailure) -> String {
    match failure {
        AddressListFailure::TooBig { longest } => format!("it is larger than {longest} bytes"),
        AddressListFailure::Unreadable(error) => {
            format!("it couldn't be read: {}", shown(error.reason().text()))
        }
        AddressListFailure::NotText => "it isn't UTF-8 text".to_owned(),
        AddressListFailure::Line { number } => {
            format!("line {number} isn't an IPv4 or IPv6 address")
        }
        AddressListFailure::TooMany { most } => format!("it holds more than {most} addresses"),
    }
}

pub(crate) fn read_error(error: &ReadError) -> String {
    match error {
        ReadError::NotARecording => "This file isn't a Sniffer recording.".to_owned(),
        ReadError::Newer { found, known } => format!(
            "This recording is in version {found}, and this Sniffer reads up to version {known}."
        ),
        ReadError::Unreadable { line } => format!("Line {line} isn't a line Sniffer writes."),
        ReadError::TooLong { line } => format!(
            "Line {line} is longer than {LONGEST_LINE} bytes, the longest line Sniffer reads."
        ),
        ReadError::Cut { line } => {
            format!("The recording is cut short in line {line}, which was left out.")
        }
        ReadError::Run {
            named,
            open: Some(open),
        } => format!("The recording names run {named} while run {open} is open."),
        ReadError::Run { named, open: None } => {
            format!("The recording names run {named} while no run is open.")
        }
        ReadError::Failed(reason) => {
            format!("The recording can't be read: {}", shown(reason.text()))
        }
    }
}

pub(crate) fn credits() -> String {
    sniffer_engine::lists::credits()
        .into_iter()
        .map(|(owner, credit)| format!("{owner}:\n{}", credit.trim_end()))
        .collect::<Vec<_>>()
        .join("\n\n")
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use sniffer_engine::adapter::{ListFailure, NetmaskProblem};
    use sniffer_engine::capture::{CaptureFailure, Unopened};
    use sniffer_engine::capturing::RunNumber;
    use sniffer_engine::folders::FolderError;
    use sniffer_engine::http::HttpsAddress;
    use sniffer_engine::http::{AddressError, Ceiling, FetchError};
    use sniffer_engine::line::{Delay, LineState};
    use sniffer_engine::lists::{
        Failure, LedgerProblem, ListsProblem, ParseError, SavedFailure, UnreadLedger,
    };
    use sniffer_engine::location::{AsNumber, GeoIpError, Place};
    use sniffer_engine::lookups::{
        Host, HostnameFailure, Lookup, LookupFailure, LookupProblem, Pending,
    };
    use sniffer_engine::message::Message;
    use sniffer_engine::recorder::{RecordingError, RecordingFailure};
    use sniffer_engine::recording::ReadError;
    use sniffer_engine::service::{Cause, StartError, StartFailure, Step};
    use sniffer_engine::session::{Contradiction, Measurement, Refusal};
    use sniffer_engine::sniffer::{Need, StopError, Why};
    use sniffer_engine::storage::{
        AddressListFailure, EditError, EntryProblem, ExportFailure, FileFailure, ImportFailure,
        LONGEST_FILE, LONGEST_LABEL, LONGEST_LIST_NAME, LONGEST_NOTE, MOST_ADDRESSES, Problem,
        ProblemFailure, Section, TextKind,
    };

    use super::{
        address_error, address_list_failure, as_number, capture_failure, cause, export_failure,
        hostname_failure, import_failure, late, line, list_failure, listing_failure, lists_problem,
        lookup, lookup_failure, lookup_problem, parse_error, place_text, read_error,
        recording_error, recording_failure, refusal, start_failure, stop_error, storage_problem,
        why,
    };

    #[test]
    fn words_the_line_with_the_last_delay_jitter_and_both_loss_counts() {
        let mut state = LineState::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        state.sent = 600;
        state.lost = 3;
        state.delay = Some(Delay {
            last: Duration::from_millis(14),
            smallest: Duration::from_millis(12),
            largest: Duration::from_millis(20),
        });
        state.jitter = Some(Duration::from_micros(1_200));
        assert_eq!(
            line(&state),
            "Your line: 14 ms delay, 1.2 ms jitter, 3 of 600 lost, to 1.1.1.1"
        );
    }

    #[test]
    fn words_an_unanswered_line_without_a_delay_or_a_jitter() {
        let mut state = LineState::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(line(&state), "Your line: no echoes sent yet, to 1.1.1.1");
        state.sent = 1;
        state.lost = 1;
        assert_eq!(
            line(&state),
            "Your line: no answer yet, 1 of 1 lost, to 1.1.1.1"
        );
    }

    #[test]
    fn words_no_loss_without_a_count_that_changes_every_second() {
        let mut state = LineState::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        state.sent = 2;
        state.delay = Some(Delay {
            last: Duration::from_millis(14),
            smallest: Duration::from_millis(14),
            largest: Duration::from_millis(14),
        });
        state.jitter = Some(Duration::ZERO);
        assert_eq!(
            line(&state),
            "Your line: 14 ms delay, 0.0 ms jitter, no echoes lost, to 1.1.1.1"
        );
    }

    #[test]
    fn words_why_a_recording_failed() {
        assert_eq!(
            recording_failure(&RecordingFailure::Write(Message::new("the disk is full"))),
            "Sniffer couldn't write the recording: the disk is full"
        );
        assert_eq!(
            recording_failure(&RecordingFailure::Read(Message::new("the console is gone"))),
            "Sniffer couldn't read a note: the console is gone"
        );
    }

    #[test]
    fn words_why_a_recording_could_not_start_or_be_kept() {
        assert_eq!(
            recording_error(&RecordingError::Create {
                path: "full.recording".to_owned(),
                reason: Message::new("the disk is full"),
            }),
            "Sniffer couldn't create full.recording: the disk is full"
        );
        assert_eq!(
            recording_error(&RecordingError::Start(StartError {
                thread: "recorder".to_owned(),
                failure: StartFailure::FeedRefused,
            })),
            "Sniffer couldn't start its recorder thread: the capture feed refused it"
        );
        assert_eq!(
            recording_error(&RecordingError::StillRunning("recorder".to_owned())),
            "Sniffer's recorder service didn't stop in time"
        );
        assert_eq!(
            recording_error(&RecordingError::Failed(RecordingFailure::Read(
                Message::new("the console is gone")
            ))),
            "Sniffer couldn't read a note: the console is gone"
        );
    }

    #[test]
    fn words_why_a_service_could_not_start() {
        assert_eq!(
            start_failure(&StartFailure::Thread(Message::new(
                "Resource temporarily unavailable (os error 35)"
            ))),
            "Resource temporarily unavailable (os error 35)"
        );
        for (step, sentence) in [
            (Step::SessionFeed, "the session feed joined it"),
            (Step::HistoryFeed, "the history feed joined it"),
            (
                Step::SavedAdapterChoice,
                "the saved adapter choice was sent",
            ),
            (Step::SavedDeviceChoice, "the saved device choice was sent"),
            (Step::LookupPeers, "the lookup peers joined it"),
            (Step::ListFeed, "the list feed joined it"),
            (Step::LineFeed, "the line feed joined it"),
        ] {
            assert_eq!(
                start_failure(&StartFailure::StoppedBefore(step)),
                format!("it stopped before {sentence}")
            );
        }
        assert_eq!(
            start_failure(&StartFailure::FeedRefused),
            "the capture feed refused it"
        );
    }

    #[test]
    fn words_why_a_capture_failed() {
        let sentences = [
            CaptureFailure::Npcap(Message::new("libpcap error: read error")),
            CaptureFailure::UnreadableLink(113),
            CaptureFailure::Unopened(Unopened::NotLoaded),
            CaptureFailure::Unopened(Unopened::Thread(Message::new("no thread"))),
            CaptureFailure::Panicked(Message::new("the capture thread gave up")),
            CaptureFailure::PanickedUnsaid,
            CaptureFailure::Vanished,
            CaptureFailure::EndedOnItsOwn,
        ]
        .map(|failure| capture_failure(&failure));
        assert_eq!(
            sentences,
            [
                "libpcap error: read error",
                "Sniffer can't read this adapter's packets, whose link type is 113",
                "Sniffer hasn't loaded Npcap yet",
                "Sniffer couldn't start the capture: no thread",
                "the capture thread gave up",
                "it didn't say why",
                "The capture stopped without saying why",
                "The capture ended on its own",
            ]
        );
    }

    #[test]
    fn words_why_the_adapter_list_failed() {
        assert_eq!(
            listing_failure(&ListFailure::NotLoaded),
            "Sniffer hasn't loaded Npcap yet"
        );
        assert_eq!(
            listing_failure(&ListFailure::Npcap(Message::new(
                "PacketGetAdapterNames failed"
            ))),
            "PacketGetAdapterNames failed"
        );
        let console = |problem| ListFailure::ConsoleNetmask {
            adapter: "\\Device\\NPF_{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F}".to_owned(),
            host: Ipv4Addr::new(192, 168, 137, 1),
            problem,
        };
        assert_eq!(
            listing_failure(&console(NetmaskProblem::Missing)),
            "the console adapter \\Device\\NPF_{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F} has the address 192.168.137.1, which has no netmask, so Sniffer can't tell the console's traffic from this PC's."
        );
        assert_eq!(
            listing_failure(&console(NetmaskProblem::Unreadable(IpAddr::V4(
                Ipv4Addr::new(255, 0, 255, 0)
            )))),
            "the console adapter \\Device\\NPF_{D2C4A6E8-1B3D-4F5A-9C7E-0A2B4C6D8E1F} has the address 192.168.137.1, which has the netmask 255.0.255.0, so Sniffer can't tell the console's traffic from this PC's."
        );
    }

    #[test]
    fn words_why_a_lookup_failed() {
        let failures = [
            (LookupFailure::NoRegistry, "No registry lists this address"),
            (
                LookupFailure::BootstrapRefused(AddressError::NotHttps),
                "The registry's base in IANA's bootstrap file isn't an HTTPS address with a domain name",
            ),
            (
                LookupFailure::BootstrapRefused(AddressError::CarriesAPublicAddress),
                "The registry's base in IANA's bootstrap file carries a public address",
            ),
            (
                LookupFailure::BootstrapUnreadable,
                "Sniffer couldn't read IANA's RDAP bootstrap file",
            ),
            (
                LookupFailure::AnswerUnreadable,
                "The registry's answer couldn't be read",
            ),
            (
                LookupFailure::HttpUnavailable(Message::new("WinHTTP is missing")),
                "Sniffer couldn't open Windows' HTTP stack: WinHTTP is missing",
            ),
            (
                LookupFailure::Hostname(HostnameFailure::NoResult),
                "Windows gave no DNS result",
            ),
            (
                LookupFailure::Unreachable(Message::new("timed out")),
                "Couldn't reach the registry: timed out",
            ),
            (
                LookupFailure::RedirectRefused,
                "The registry sent Sniffer away from HTTPS",
            ),
            (
                LookupFailure::LeftHttps,
                "The registry sent Sniffer away from HTTPS",
            ),
            (LookupFailure::Status(429), "The registry answered 429"),
            (
                LookupFailure::TooLarge(Ceiling(73_904)),
                "The registry's answer passed its ceiling of 73904 bytes",
            ),
            (
                LookupFailure::Short {
                    promised: 10,
                    sent: 3,
                },
                "The registry's answer didn't finish: the server promised 10 bytes and sent 3",
            ),
            (
                LookupFailure::TimedOut,
                "The registry didn't answer in time",
            ),
            (LookupFailure::Stopped, "Sniffer stopped the request"),
            (
                LookupFailure::Lost,
                "The lookup thread stopped before it answered",
            ),
            (
                LookupFailure::Unsaved(Message::new("the disk is full")),
                "Sniffer couldn't save the answer: the disk is full",
            ),
        ];
        for (failure, sentence) in failures {
            assert_eq!(lookup_failure(&failure), sentence);
        }
    }

    #[test]
    fn words_why_stopping_fell_short() {
        assert_eq!(
            stop_error(&StopError::Save(Problem::Failed(ProblemFailure::Refused(
                Message::new("disk I/O error")
            )))),
            "Sniffer couldn't use its storage: disk I/O error"
        );
        assert_eq!(
            stop_error(&StopError::StillRunning("capturing".to_owned())),
            "Sniffer's capturing service didn't stop in time"
        );
    }

    #[test]
    fn words_what_a_command_was_still_waiting_for() {
        let capture = "Sniffer's capture service didn't finish starting within 30 seconds.";
        let lists = "Sniffer's lists service didn't answer in time.";
        let needs = [
            (Need::Started(None), capture),
            (Need::Settled(None), capture),
            (Need::Failed, capture),
            (
                Need::Notebook,
                "Sniffer's storage service didn't answer in time.",
            ),
            (Need::Lists, lists),
            (Need::Refreshed, lists),
            (
                Need::Tried {
                    key: "cloudflare".to_owned(),
                    from: HttpsAddress::parse("https://example.com/").expect("an HTTPS address"),
                },
                lists,
            ),
            (
                Need::Addresses(Vec::new()),
                "Sniffer's lookups service didn't answer in time.",
            ),
        ];
        for (need, sentence) in needs {
            assert_eq!(late(&need), sentence, "{need:?}");
        }
    }

    #[test]
    fn words_a_notebook_it_cannot_read_as_the_storage_problem() {
        assert_eq!(
            why(&Why::Notebook(Problem::Failed(ProblemFailure::Refused(
                Message::new("disk I/O error")
            )))),
            "Sniffer couldn't use its storage: disk I/O error"
        );
    }

    #[test]
    fn words_why_a_service_stopped() {
        assert_eq!(
            cause(&Cause::Said(Message::new("the disk vanished"))),
            "the disk vanished"
        );
        assert_eq!(cause(&Cause::Unsaid), "it didn't say why");
    }

    #[test]
    fn words_why_the_lists_cannot_be_kept() {
        let problems = [
            (
                ListsProblem::Unwatched,
                "Sniffer couldn't watch whether the PC is online, so a list that failed waits for its next check instead of retrying when the network comes back",
            ),
            (
                ListsProblem::Folder(FolderError::Unnamed),
                "Sniffer couldn't find its cache folder: Sniffer's cache files have no names",
            ),
            (
                ListsProblem::Folder(FolderError::Windows(Message::new("Element not found."))),
                "Sniffer couldn't find its cache folder: Element not found.",
            ),
            (
                ListsProblem::Ledger(LedgerProblem::Read(UnreadLedger::File(Message::new(
                    "Permission denied",
                )))),
                "Sniffer couldn't read its list ledger: Permission denied",
            ),
            (
                ListsProblem::Ledger(LedgerProblem::Save(Message::new("the disk is full"))),
                "Sniffer couldn't save its list ledger: the disk is full",
            ),
            (
                ListsProblem::Ledger(LedgerProblem::Unreadable(UnreadLedger::NoVersion)),
                "Sniffer couldn't save its list ledger: the ledger couldn't be read: the first line is no version this Sniffer knows",
            ),
            (
                ListsProblem::Ledger(LedgerProblem::Read(UnreadLedger::UnknownVersion(3))),
                "Sniffer couldn't read its list ledger: version 3 is one this Sniffer doesn't know",
            ),
            (
                ListsProblem::Ledger(LedgerProblem::Held),
                "Another Sniffer keeps the lists current, so this Sniffer didn't download any list.",
            ),
            (
                ListsProblem::Unreadable(Failure::Empty),
                "the download holds no records",
            ),
            (
                ListsProblem::Many(vec![
                    ListsProblem::Unwatched,
                    ListsProblem::Folder(FolderError::Unnamed),
                ]),
                "Sniffer couldn't watch whether the PC is online, so a list that failed waits for its next check instead of retrying when the network comes back; Sniffer couldn't find its cache folder: Sniffer's cache files have no names",
            ),
        ];
        for (problem, sentence) in problems {
            assert_eq!(lists_problem(&problem), sentence);
        }
        assert_eq!(
            lists_problem(&ListsProblem::Folder(FolderError::Windows(Message::new(
                "a folder said \u{1b}[31mred"
            )))),
            "Sniffer couldn't find its cache folder: a folder said \\u{1b}[31mred"
        );
    }

    #[test]
    fn words_why_a_list_download_failed() {
        let failures = [
            (
                Failure::Address("ftp://x".to_owned()),
                "ftp://x is no HTTPS address",
            ),
            (
                Failure::Fetch(FetchError::Stack(Message::new("WinHTTP didn't open"))),
                "Sniffer couldn't open Windows' HTTP stack: WinHTTP didn't open",
            ),
            (
                Failure::Fetch(FetchError::Unreachable(Message::new("0x80072EE7"))),
                "the server can't be reached: 0x80072EE7",
            ),
            (
                Failure::Fetch(FetchError::Status {
                    code: 503,
                    wait: None,
                }),
                "the server answered 503",
            ),
            (
                Failure::Fetch(FetchError::TooLarge(Ceiling(920))),
                "the download passed its ceiling of 920 bytes",
            ),
            (
                Failure::Fetch(FetchError::RefusedRedirect),
                "the server sent Sniffer away from HTTPS",
            ),
            (
                Failure::Fetch(FetchError::LeftHttps(Message::new("http://x"))),
                "the server sent Sniffer away from HTTPS",
            ),
            (
                Failure::Fetch(FetchError::Interrupted(Message::new("cut"))),
                "the download didn't finish: cut",
            ),
            (
                Failure::Fetch(FetchError::Short {
                    promised: 10,
                    sent: 3,
                }),
                "the download didn't finish: the server promised 10 bytes and sent 3",
            ),
            (
                Failure::Fetch(FetchError::Unsaved(Message::new("full"))),
                "the download didn't finish: full",
            ),
            (
                Failure::Unsaved(Message::new("disk")),
                "the download didn't finish: disk",
            ),
            (
                Failure::Unparsed(ParseError::NoAddressBlock { line: 2 }),
                "the download isn't the list: line 2 holds no address block",
            ),
        ];
        for (failure, sentence) in failures {
            assert_eq!(list_failure(&failure), sentence);
        }
    }

    #[test]
    fn words_why_a_list_could_not_be_kept() {
        let failures = [
            (Failure::Empty, "the download holds no records"),
            (
                Failure::TooFew {
                    records: 1,
                    held: 4,
                },
                "the download holds 1 records, fewer than half of the 4 in use",
            ),
            (
                Failure::Older {
                    built: None,
                    held: None,
                },
                "the download is older than the copy in use",
            ),
            (
                Failure::Checksum,
                "the download doesn't match its published SHA-256",
            ),
            (
                Failure::Unhashed,
                "Sniffer couldn't hash the download to check it",
            ),
            (
                Failure::UnknownList("missing".to_owned()),
                "no list is named missing",
            ),
            (
                Failure::Unstarted(Message::new("Resource temporarily unavailable")),
                "Sniffer couldn't start the download: Resource temporarily unavailable",
            ),
            (
                Failure::NoFileName("cloudflare".to_owned()),
                "the download didn't finish: cloudflare has no file name",
            ),
            (
                Failure::NotAFileName("cloud/flare".to_owned()),
                "the download didn't finish: cloud/flare is no file name",
            ),
            (
                Failure::ThreadStopped,
                "Sniffer's trial thread stopped before it answered",
            ),
            (
                Failure::Saved {
                    list: "cloudflare".to_owned(),
                    reason: SavedFailure::Empty,
                },
                "Sniffer couldn't read the saved cloudflare list: it holds no records",
            ),
            (
                Failure::Saved {
                    list: "cloudflare".to_owned(),
                    reason: SavedFailure::File(Message::new("Permission denied")),
                },
                "Sniffer couldn't read the saved cloudflare list: Permission denied",
            ),
            (
                Failure::Saved {
                    list: "dbip-city-lite".to_owned(),
                    reason: SavedFailure::Unparsed(ParseError::GeoIp(GeoIpError::Loops)),
                },
                "Sniffer couldn't read the saved dbip-city-lite list: the file isn't a GeoIP database: its search tree loops",
            ),
            (
                Failure::Stored(Message::new("the server answered 503")),
                "the server answered 503",
            ),
            (
                Failure::NotPublished("2026-11".to_owned()),
                "the file for 2026-11 isn't published yet",
            ),
            (
                Failure::NoTrial("origin-asn".to_owned()),
                "origin-asn takes no other address, since it is built in or checked against its own files",
            ),
            (
                Failure::Unpacked(Message::new("corrupt")),
                "the download doesn't unpack: corrupt",
            ),
            (Failure::Stopped, "a capture started, so the download waits"),
            (
                Failure::Fetch(FetchError::TimedOut),
                "the server didn't answer in time",
            ),
            (
                Failure::Fetch(FetchError::Lost),
                "the download thread stopped before it answered",
            ),
            (
                Failure::Fetch(FetchError::Stopped),
                "a capture started, so the download waits",
            ),
        ];
        for (failure, sentence) in failures {
            assert_eq!(list_failure(&failure), sentence);
        }
    }

    #[test]
    fn words_why_a_list_is_not_the_list() {
        let errors = [
            (
                ParseError::NotText(Message::new("bad byte")),
                "the list isn't UTF-8 text: bad byte",
            ),
            (ParseError::NotJson { offset: 0 }, "not JSON at byte 0"),
            (
                ParseError::TooDeep {
                    offset: 72,
                    deepest: 64,
                },
                "nested deeper than 64 levels at byte 72",
            ),
            (
                ParseError::GeoIp(GeoIpError::Unreadable(Message::new("not a database"))),
                "the file isn't a GeoIP database: not a database",
            ),
            (
                ParseError::GeoIp(GeoIpError::Loops),
                "the file isn't a GeoIP database: its search tree loops",
            ),
            (
                ParseError::GeoIp(GeoIpError::BuiltInUnreadable),
                "Sniffer can't read its own copy of a GeoIP database, so it can't tell a download's kind",
            ),
            (
                ParseError::GeoIp(GeoIpError::WrongDatabase {
                    found: Message::new("DBIP-City-Lite"),
                    expected: Message::new("GeoIP2-Country"),
                }),
                "the database is DBIP-City-Lite, not GeoIP2-Country",
            ),
            (
                ParseError::NoColumns {
                    list: "aws".to_owned(),
                    columns: "IP, region".to_owned(),
                },
                "aws has no IP, region columns",
            ),
            (
                ParseError::NoColumn {
                    list: "aws".to_owned(),
                    column: "region".to_owned(),
                },
                "aws has no region column",
            ),
            (
                ParseError::NoAssignment { line: 3 },
                "line 3 holds no assignment",
            ),
            (
                ParseError::NoAsNumber { line: 4 },
                "line 4 holds no AS number",
            ),
            (
                ParseError::NoAsShare { line: 5 },
                "line 5 holds no AS number and share",
            ),
            (
                ParseError::NoAddressBlock { line: 6 },
                "line 6 holds no address block",
            ),
            (
                ParseError::NotAnAddress("1.2.3".to_owned()),
                "1.2.3 is no IP address or block",
            ),
            (
                ParseError::BlockTooWide {
                    block: "::/0".to_owned(),
                    widest: 12,
                },
                "::/0 is wider than a /12 block",
            ),
            (ParseError::NoChecksum, "the checksum file holds no SHA-256"),
            (
                ParseError::NoPageLink,
                "the page link needs a start and an end",
            ),
            (
                ParseError::NoPageFile {
                    starts: "a".to_owned(),
                    ends: ".zip".to_owned(),
                },
                "the page names no a….zip file",
            ),
            (
                ParseError::TwoPageFiles {
                    first: "a.zip".to_owned(),
                    second: "b.zip".to_owned(),
                },
                "the page names two files, a.zip and b.zip",
            ),
            (
                ParseError::NoRegistryRows,
                "the registry has no rows, no Address Block and Globally Reachable columns, or a row without them",
            ),
        ];
        for (error, sentence) in errors {
            assert_eq!(parse_error(&error), sentence);
        }
    }

    #[test]
    fn words_why_lookup_answers_cannot_be_kept() {
        let problems = [
            (
                LookupProblem::KeptFolder(FolderError::Windows(Message::new(
                    "Windows named no folder",
                ))),
                "Sniffer couldn't keep lookup answers: Windows named no folder",
            ),
            (
                LookupProblem::KeptFolder(FolderError::Unnamed),
                "Sniffer couldn't keep lookup answers: Sniffer's cache files have no names",
            ),
            (
                LookupProblem::KeptListing(Message::new("Permission denied")),
                "Sniffer couldn't list its kept lookup answers: Permission denied",
            ),
            (
                LookupProblem::KeptReading(Message::new("the file is gone")),
                "Sniffer couldn't read a kept lookup answer: the file is gone",
            ),
            (
                LookupProblem::KeptText(Message::new("invalid utf-8")),
                "Sniffer couldn't read a kept lookup answer, since it isn't text: invalid utf-8",
            ),
            (
                LookupProblem::KeptRemoving(Message::new("read-only folder")),
                "Sniffer couldn't remove an expired lookup answer: read-only folder",
            ),
            (
                LookupProblem::KeptSaving(Message::new("the disk is full")),
                "Sniffer couldn't keep a lookup answer: the disk is full",
            ),
        ];
        for (problem, sentence) in problems {
            assert_eq!(lookup_problem(&problem), sentence);
        }
    }

    #[test]
    fn words_why_a_report_cannot_be_used() {
        let refusals = [
            (
                Refusal::NoSection,
                "The report has no \"## Session numbers\" section",
            ),
            (
                Refusal::NoRecording,
                "The report doesn't name its recording",
            ),
            (
                Refusal::Unreadable(Message::new("- Quiet after: 4 s\u{1b}[2J")),
                "Sniffer can't read this line of the report: - Quiet after: 4 s\\u{1b}[2J",
            ),
            (
                Refusal::Unknown(Message::new("Leaving after")),
                "The report names a number Sniffer doesn't know: Leaving after",
            ),
            (
                Refusal::Repeated(Message::new("Left after")),
                "The report gives Left after twice",
            ),
            (
                Refusal::Missing(Measurement::LeftAfter),
                "The report has no line for Left after",
            ),
            (
                Refusal::NotMeasured {
                    number: Measurement::StreamGap,
                    why: Message::new("no relay in the recording"),
                },
                "Stream gap was not measured: no relay in the recording",
            ),
            (
                Refusal::NoSamples(Measurement::QuietAfter),
                "Quiet after was measured from no samples",
            ),
            (
                Refusal::Contradicts(Contradiction::Zero(Measurement::QuietAfter)),
                "Quiet after is zero, which no measurement gives",
            ),
            (
                Refusal::Contradicts(Contradiction::QuietNotBeforeLeft),
                "Quiet after must be shorter than Left after, or no peer is quiet before it leaves",
            ),
            (
                Refusal::Contradicts(Contradiction::TogetherCountUnderTwo),
                "Together count must be at least 2, since going quiet together takes two",
            ),
            (
                Refusal::Contradicts(Contradiction::HalfTheVoice),
                "Only one of the two voice sizes was measured",
            ),
            (
                Refusal::Contradicts(Contradiction::VoiceReversed),
                "Voice smallest is larger than Voice largest",
            ),
            (
                Refusal::Contradicts(Contradiction::RelayingNotAboveOne),
                "Relaying above must be more than 1 time the median",
            ),
            (
                Refusal::Contradicts(Contradiction::SwitchAfterLeft),
                "Stream lasts plus Together within plus Stream gap must be shorter than Left after, or a relay switch is seen only after its players count as left",
            ),
        ];
        for (reason, sentence) in refusals {
            assert_eq!(refusal(&reason), sentence);
        }
    }

    #[test]
    fn words_why_storage_cannot_be_used() {
        let file = FileFailure::from(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        let problems = [
            (
                Problem::NoFolders(FolderError::Windows(Message::new("Element not found."))),
                "Sniffer couldn't find your AppData folders: Element not found.",
            ),
            (
                Problem::NoFolders(FolderError::Unnamed),
                "Sniffer couldn't use its storage: Sniffer's cache files have no names",
            ),
            (
                Problem::Held,
                "Another Sniffer is using your storage. Close it and try again.",
            ),
            (
                Problem::Newer { found: 2, known: 1 },
                "A newer Sniffer saved this storage, in layout 2; this one knows up to layout 1, so it leaves the file as it is.",
            ),
            (
                Problem::Edit(EditError::EmptyListName),
                "A list needs a name.",
            ),
            (
                Problem::Edit(EditError::NotOnList),
                "That peer isn't on that list.",
            ),
            (
                Problem::Edit(EditError::DuplicateRule),
                "That hide rule already exists.",
            ),
            (
                Problem::Edit(EditError::NoSuchRule),
                "There is no such hide rule.",
            ),
            (
                Problem::Edit(EditError::TooLong {
                    kind: TextKind::Label,
                    longest: LONGEST_LABEL,
                }),
                "A label holds at most 256 bytes.",
            ),
            (
                Problem::Edit(EditError::TooLong {
                    kind: TextKind::Note,
                    longest: LONGEST_NOTE,
                }),
                "A note holds at most 16384 bytes.",
            ),
            (
                Problem::Edit(EditError::TooLong {
                    kind: TextKind::ListName,
                    longest: LONGEST_LIST_NAME,
                }),
                "A list name holds at most 256 bytes.",
            ),
            (
                Problem::Edit(EditError::Failed(Message::new("disk I/O error"))),
                "Sniffer couldn't use its storage: disk I/O error",
            ),
            (
                Problem::Edit(EditError::RuleNotReturned),
                "Sniffer couldn't use its storage: the stored rule came back empty",
            ),
            (
                Problem::Corrupt {
                    file: "Sniffer.sqlite".to_owned(),
                    kept_as: "Sniffer.sqlite.corrupt".to_owned(),
                },
                "Sniffer couldn't read Sniffer.sqlite, so it kept it as Sniffer.sqlite.corrupt and started a new one.",
            ),
            (
                Problem::Failed(ProblemFailure::Database(Message::new("database is locked"))),
                "Sniffer couldn't use its storage: database is locked",
            ),
            (
                Problem::Failed(ProblemFailure::Unreadable),
                "Sniffer couldn't use its storage: a storage file is unreadable",
            ),
            (
                Problem::Failed(ProblemFailure::Refused(Message::new("disk I/O error"))),
                "Sniffer couldn't use its storage: disk I/O error",
            ),
            (
                Problem::Failed(ProblemFailure::Refused(Message::new("bad\u{1b}[2J"))),
                "Sniffer couldn't use its storage: bad\\u{1b}[2J",
            ),
            (
                Problem::Failed(ProblemFailure::File(file)),
                "Sniffer couldn't use its storage: permission denied",
            ),
            (
                Problem::Failed(ProblemFailure::Foreign("Sniffer.sqlite".to_owned())),
                "Sniffer couldn't use its storage: Sniffer.sqlite holds another program's data",
            ),
            (Problem::Stopped, "Sniffer's storage service stopped."),
        ];
        for (problem, sentence) in problems {
            assert_eq!(storage_problem(&problem), sentence);
        }
    }

    #[test]
    fn words_why_a_notebook_cannot_be_exported() {
        let failures = [
            (
                ExportFailure::Notebook(Problem::Held),
                "Another Sniffer is using your storage. Close it and try again.",
            ),
            (
                ExportFailure::Refused(ImportFailure::TooBig {
                    longest: 67_108_864,
                }),
                "Sniffer couldn't export notebook.json: it is larger than 67108864 bytes",
            ),
            (
                ExportFailure::Refused(ImportFailure::Entry {
                    address: Message::new("203.0.113.7"),
                    problem: EntryProblem::NoteTooLong,
                }),
                "Sniffer couldn't export notebook.json: entry 203.0.113.7 has a note longer than 16384 bytes",
            ),
        ];
        for (failure, sentence) in failures {
            assert_eq!(export_failure("notebook.json", &failure), sentence);
        }
    }

    #[test]
    fn words_why_a_notebook_file_is_refused() {
        let read_error = FileFailure::from(std::io::Error::from(std::io::ErrorKind::Other));
        let failures = [
            (
                ImportFailure::TooBig {
                    longest: LONGEST_FILE,
                },
                format!("it is larger than {LONGEST_FILE} bytes"),
            ),
            (
                ImportFailure::Unreadable(read_error),
                "it couldn't be read: other error".to_owned(),
            ),
            (ImportFailure::NotJson, "it isn't JSON".to_owned()),
            (
                ImportFailure::Missing(Section::Labels),
                "it has no labels".to_owned(),
            ),
            (
                ImportFailure::NotObject(Section::Notes),
                "its notes aren't an object keyed by address".to_owned(),
            ),
            (
                ImportFailure::WrongFormat {
                    found: Some(Message::new("other")),
                },
                "it names the format other, not sniffer-notebook".to_owned(),
            ),
            (
                ImportFailure::WrongFormat {
                    found: Some(Message::new("bell\u{7}")),
                },
                "it names the format bell\\u{7}, not sniffer-notebook".to_owned(),
            ),
            (
                ImportFailure::WrongFormat { found: None },
                "it has no format name".to_owned(),
            ),
            (
                ImportFailure::WrongVersion,
                "its version isn't the number 1".to_owned(),
            ),
            (
                ImportFailure::Newer {
                    found: Message::new("2"),
                    known: 1,
                },
                "its version 2 is newer than 1".to_owned(),
            ),
        ];
        for (failure, sentence) in failures {
            assert_eq!(import_failure(&failure), sentence);
        }
        let problems = [
            (EntryProblem::NotAnAddress, "isn't an IPv4 or IPv6 address"),
            (
                EntryProblem::NotText(Section::Labels),
                "has a label that isn't text",
            ),
            (
                EntryProblem::NotText(Section::Notes),
                "has a note that isn't text",
            ),
            (
                EntryProblem::NotText(Section::Lists),
                "has a list name that isn't text",
            ),
            (EntryProblem::NotLists, "doesn't hold a list of list names"),
            (EntryProblem::Empty(Section::Labels), "has an empty label"),
            (EntryProblem::Empty(Section::Notes), "has an empty note"),
            (
                EntryProblem::Empty(Section::Lists),
                "has an empty list name",
            ),
            (
                EntryProblem::LabelTooLong,
                "has a label longer than 256 bytes",
            ),
            (
                EntryProblem::NoteTooLong,
                "has a note longer than 16384 bytes",
            ),
            (
                EntryProblem::ListNameTooLong,
                "has a list name longer than 256 bytes",
            ),
        ];
        for (problem, sentence) in problems {
            assert_eq!(
                import_failure(&ImportFailure::Entry {
                    address: Message::new("203.0.113.7"),
                    problem
                }),
                format!("entry 203.0.113.7 {sentence}")
            );
        }
    }

    #[test]
    fn words_why_an_address_list_is_refused() {
        let read_error = FileFailure::from(std::io::Error::from(std::io::ErrorKind::Other));
        let failures = [
            (
                AddressListFailure::TooBig {
                    longest: LONGEST_FILE,
                },
                format!("it is larger than {LONGEST_FILE} bytes"),
            ),
            (
                AddressListFailure::Unreadable(read_error),
                "it couldn't be read: other error".to_owned(),
            ),
            (
                AddressListFailure::NotText,
                "it isn't UTF-8 text".to_owned(),
            ),
            (
                AddressListFailure::Line { number: 2 },
                "line 2 isn't an IPv4 or IPv6 address".to_owned(),
            ),
            (
                AddressListFailure::TooMany {
                    most: MOST_ADDRESSES,
                },
                format!("it holds more than {MOST_ADDRESSES} addresses"),
            ),
        ];
        for (failure, sentence) in failures {
            assert_eq!(address_list_failure(&failure), sentence);
        }
    }

    #[test]
    fn words_why_a_recording_cannot_be_read() {
        let errors = [
            (
                ReadError::NotARecording,
                "This file isn't a Sniffer recording.",
            ),
            (
                ReadError::Newer { found: 4, known: 3 },
                "This recording is in version 4, and this Sniffer reads up to version 3.",
            ),
            (
                ReadError::Unreadable { line: 5 },
                "Line 5 isn't a line Sniffer writes.",
            ),
            (
                ReadError::TooLong { line: 2 },
                "Line 2 is longer than 16384 bytes, the longest line Sniffer reads.",
            ),
            (
                ReadError::Cut { line: 6 },
                "The recording is cut short in line 6, which was left out.",
            ),
            (
                ReadError::Run {
                    named: RunNumber::of(2),
                    open: Some(RunNumber::of(1)),
                },
                "The recording names run 2 while run 1 is open.",
            ),
            (
                ReadError::Run {
                    named: RunNumber::of(1),
                    open: None,
                },
                "The recording names run 1 while no run is open.",
            ),
            (
                ReadError::Failed(Message::new("the disk is gone")),
                "The recording can't be read: the disk is gone",
            ),
        ];
        for (error, sentence) in errors {
            assert_eq!(read_error(&error), sentence);
        }
    }

    #[test]
    fn words_why_windows_gave_no_dns_answer() {
        let timeout = Duration::from_secs(10);
        let failures = [
            (
                HostnameFailure::DifferentQuestion,
                "Windows answered a different DNS question",
            ),
            (HostnameFailure::NoResult, "Windows gave no DNS result"),
            (
                HostnameFailure::Refused(9506),
                "Windows refused the DNS query, status 9506",
            ),
            (HostnameFailure::Record(9002), "DNS status 9002"),
            (
                HostnameFailure::TimedOut(timeout),
                "Windows didn't answer the DNS query within 10 seconds",
            ),
        ];
        for (failure, sentence) in failures {
            assert_eq!(hostname_failure(failure), sentence);
        }
    }

    #[test]
    fn names_each_lookup_state() {
        let states = [
            (
                Lookup::Found("dns.google".to_owned()),
                "dns.google, verified",
            ),
            (Lookup::Nothing, "None"),
            (
                Lookup::Pending(Pending::Queued { host: Host::Open }),
                "Looking up",
            ),
            (
                Lookup::Pending(Pending::InFlight { host: Host::Open }),
                "Looking up",
            ),
            (
                Lookup::Pending(Pending::Retrying {
                    reason: LookupFailure::Status(503),
                    host: Host::Open,
                }),
                "Couldn't look up: The registry answered 503, trying again",
            ),
            (Lookup::Offline, "Not looked up, offline"),
            (
                Lookup::Failed(LookupFailure::NoRegistry),
                "Couldn't look up: No registry lists this address",
            ),
        ];
        for (state, text) in states {
            assert_eq!(
                lookup(&state, |found| format!("{found}, verified"), "None"),
                text
            );
        }
    }

    #[test]
    fn words_why_an_address_the_registry_named_is_refused() {
        assert_eq!(
            address_error(AddressError::NotHttps),
            "isn't an HTTPS address with a domain name"
        );
        assert_eq!(
            address_error(AddressError::CarriesAPublicAddress),
            "carries a public address"
        );
    }

    #[test]
    fn writes_an_as_number_with_its_prefix() {
        assert_eq!(as_number(AsNumber(64_512)), "AS64512");
        assert_eq!(as_number(AsNumber(0)), "AS0");
        assert_eq!(as_number(AsNumber(4_294_967_295)), "AS4294967295");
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
        );
        assert_eq!(place_text(None), "Unknown");
    }

    #[test]
    fn names_each_credit_owner_once_before_its_text() {
        let text = super::credits();
        assert!(text.contains("DB-IP:\nIP Geolocation by DB-IP"));
        assert_eq!(text.matches("DB-IP:").count(), 1);
        assert!(!text.ends_with('\n'));
    }
}
