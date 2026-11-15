use std::io;

use sniffer_engine::session::{Contradiction, HEADING, Kind, Refusal, State};

use super::general::shown;

pub(crate) fn peer_kind(kind: Kind) -> &'static str {
    match kind {
        Kind::Unconfirmed => "Unconfirmed",
        Kind::Player => "Player",
        Kind::Relay => "Relay",
        Kind::Service => "Service",
    }
}

pub(crate) fn peer_state(state: State) -> String {
    match state {
        State::Active => "active".to_owned(),
        State::Quiet => "quiet".to_owned(),
        State::BehindRelay(relay) => format!("behind relay {relay}"),
        State::Left => "left".to_owned(),
        State::Paused => "paused".to_owned(),
    }
}

pub(crate) fn unreadable_report(report: &str, error: &io::Error) -> String {
    format!("Sniffer couldn't read the report {report}: {error}")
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

fn contradiction(contradiction: &Contradiction) -> String {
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

#[cfg(test)]
mod tests {
    use sniffer_engine::message::Message;
    use sniffer_engine::session::{Contradiction, Measurement, Refusal};

    use super::refusal;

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
}
