use sniffer_engine::session::{Contradiction, HEADING, Kind, Lobby, Refusal, State};
use sniffer_engine::storage::{LONGEST_FILE, ReadProblem};

use super::general::{counted, said, shown, utc};
use crate::session::ReportProblem;

pub(crate) fn peer_kind(kind: Kind) -> &'static str {
    match kind {
        Kind::Unconfirmed => "Unconfirmed",
        Kind::Player => "Player",
        Kind::Relay => "Relay",
        Kind::Service => "Service",
    }
}

pub(crate) fn peer_state(state: State) -> &'static str {
    match state {
        State::Joined => "joined",
        State::Left => "left",
        State::Paused => "paused",
        State::NoDirectLink => "no direct link",
    }
}

pub(crate) fn lobby(lobby: Lobby) -> String {
    format!(
        "Lobby since {}, {}{}",
        utc(lobby.since),
        players(lobby.players),
        with_no_direct_link(lobby.no_direct_link)
    )
}

pub(crate) fn with_no_direct_link(count: usize) -> String {
    match count {
        0 => String::new(),
        addresses => format!(" and {addresses} with no direct link"),
    }
}

pub(crate) fn players(count: usize) -> String {
    counted(count, "player", "players")
}

pub(crate) fn uncounted_lobbies(refused: &Refusal) -> String {
    format!(
        "Not counted because the session numbers can't run: {}",
        refusal(refused)
    )
}

pub(crate) fn unusable_numbers(saved: &str, refused: &Refusal) -> String {
    format!(
        "Sniffer didn't save the numbers to {saved}, because sniffer watch --numbers couldn't run them: {}. Record a session in which players leave the lobby, and then analyse that recording.",
        refusal(refused)
    )
}

pub(crate) fn unreadable_report(report: &str, problem: &ReportProblem) -> String {
    let why = match problem {
        ReportProblem::Unread(ReadProblem::TooBig) => {
            format!("it is larger than {LONGEST_FILE} bytes")
        }
        ReportProblem::Unread(ReadProblem::Unreadable(failure)) => said(failure.reason()),
        ReportProblem::NotText => "it isn't UTF-8 text".to_owned(),
    };
    format!("Sniffer couldn't read the report {report}: {why}")
}

pub(crate) fn refused_report(report: &str, refused: &Refusal) -> String {
    format!(
        "Sniffer won't run the session model on {report}: {}.",
        refusal(refused)
    )
}

fn refusal(refusal: &Refusal) -> String {
    match refusal {
        Refusal::NoSection => format!("The report has no \"{HEADING}\" section"),
        Refusal::NoRecording => "The report doesn't name its recording".to_owned(),
        Refusal::Unreadable(line) => format!(
            "Sniffer can't read this line of the report: {}",
            shown(&said(line))
        ),
        Refusal::Unknown(name) => format!(
            "The report names a number Sniffer doesn't know: {}",
            shown(&said(name))
        ),
        Refusal::Repeated(name) => format!("The report gives {} twice", shown(&said(name))),
        Refusal::Missing(number) => format!("The report has no line for {number}"),
        Refusal::NotMeasured { number, why } => {
            format!("{number} was not measured: {}", shown(&said(why)))
        }
        Refusal::NoSamples(number) => format!("{number} was measured from no samples"),
        Refusal::Contradicts(contradiction) => self::contradiction(*contradiction),
    }
}

fn contradiction(contradiction: Contradiction) -> String {
    match contradiction {
        Contradiction::Zero(number) => format!("{number} is zero, which no measurement gives"),
        Contradiction::HalfTheVoice => "Only one of the two voice sizes was measured".to_owned(),
        Contradiction::VoiceReversed => "Voice smallest is larger than Voice largest".to_owned(),
        Contradiction::RelayingNotAboveOne => {
            "Relaying above must be more than 1 time the median".to_owned()
        }
    }
}

#[cfg(test)]
mod tests {
    use sniffer_engine::message::Message;
    use sniffer_engine::session::{Contradiction, Measurement, Refusal};

    use std::time::{Duration, UNIX_EPOCH};

    use sniffer_engine::session::Lobby;

    use super::{lobby, refusal};

    #[test]
    fn names_the_addresses_with_no_direct_link_after_the_players() {
        let since = UNIX_EPOCH + Duration::from_secs(1_794_999_473);
        let line = |no_direct_link| {
            lobby(Lobby {
                since,
                players: 27,
                no_direct_link,
            })
        };
        assert_eq!(line(0), "Lobby since 2026-11-18 10:57:53 UTC, 27 players");
        assert_eq!(
            line(2),
            "Lobby since 2026-11-18 10:57:53 UTC, 27 players and 2 with no direct link"
        );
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
                Refusal::Unreadable(Message::new("- Stream gap: 4 s\u{1b}[2J")),
                "Sniffer can't read this line of the report: - Stream gap: 4 s\\u{1b}[2J",
            ),
            (
                Refusal::Unknown(Message::new("Leaving after")),
                "The report names a number Sniffer doesn't know: Leaving after",
            ),
            (
                Refusal::Repeated(Message::new("Goodbye size")),
                "The report gives Goodbye size twice",
            ),
            (
                Refusal::Missing(Measurement::GoodbyeSize),
                "The report has no line for Goodbye size",
            ),
            (
                Refusal::NotMeasured {
                    number: Measurement::StreamGap,
                    why: Message::new("no relay in the recording"),
                },
                "Stream gap was not measured: no relay in the recording",
            ),
            (
                Refusal::NoSamples(Measurement::StreamGap),
                "Stream gap was measured from no samples",
            ),
            (
                Refusal::Contradicts(Contradiction::Zero(Measurement::StreamGap)),
                "Stream gap is zero, which no measurement gives",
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
        ];
        for (reason, sentence) in refusals {
            assert_eq!(refusal(&reason), sentence);
        }
    }
}
