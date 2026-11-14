use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use crate::microseconds::{DECIMALS, Microseconds, millionths, whole};

pub(crate) const HEADING: &str = "## Session numbers";
pub(crate) const RECORDING: &str = "Recording";
pub(crate) const NOT_MEASURED: &str = "not measured, ";
pub(crate) const ITEM_PREFIX: &str = "- ";
pub(crate) const VALUE_SEPARATOR: &str = ": ";
pub(crate) const EVIDENCE_SEPARATOR: &str = ", ";
pub(crate) const FROM_PREFIX: &str = "from ";
pub(crate) const SECONDS_SUFFIX: &str = " s";
pub(crate) const TIMES_SUFFIX: &str = " times";
pub(crate) const PACKETS_SUFFIX: &str = " packets";
pub(crate) const PEERS_SUFFIX: &str = " peers";
pub(crate) const BYTES_SUFFIX: &str = " bytes";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Measurement {
    QuietAfter,
    LeftAfter,
    PacketsToShow,
    StreamGap,
    StreamLasts,
    TogetherWithin,
    TogetherCount,
    VoiceSmallest,
    VoiceLargest,
    RelayingAbove,
}

impl Measurement {
    pub(crate) const ALL: [Self; 10] = [
        Self::QuietAfter,
        Self::LeftAfter,
        Self::PacketsToShow,
        Self::StreamGap,
        Self::StreamLasts,
        Self::TogetherWithin,
        Self::TogetherCount,
        Self::VoiceSmallest,
        Self::VoiceLargest,
        Self::RelayingAbove,
    ];

    #[must_use]
    pub(crate) fn is_required(self) -> bool {
        !matches!(
            self,
            Self::VoiceSmallest | Self::VoiceLargest | Self::RelayingAbove
        )
    }
}

impl fmt::Display for Measurement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::QuietAfter => "Quiet after",
            Self::LeftAfter => "Left after",
            Self::PacketsToShow => "Packets to show",
            Self::StreamGap => "Stream gap",
            Self::StreamLasts => "Stream lasts",
            Self::TogetherWithin => "Together within",
            Self::TogetherCount => "Together count",
            Self::VoiceSmallest => "Voice smallest",
            Self::VoiceLargest => "Voice largest",
            Self::RelayingAbove => "Relaying above",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Measured<T> {
    amount: T,
    samples: u64,
    how: String,
}

impl<T: Copy> Measured<T> {
    #[must_use]
    pub fn amount(&self) -> T {
        self.amount
    }

    #[must_use]
    pub fn samples(&self) -> u64 {
        self.samples
    }

    #[must_use]
    pub fn how(&self) -> &str {
        &self.how
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ratio {
    millionths: u64,
}

impl Ratio {
    #[must_use]
    pub fn millionths(self) -> u64 {
        self.millionths
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RecordingFacts {
    pub name: String,
    pub length: Duration,
    pub packets: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Voice {
    pub smallest: Measured<u16>,
    pub largest: Measured<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Numbers {
    recording: RecordingFacts,
    quiet_after: Measured<Duration>,
    left_after: Measured<Duration>,
    packets_to_show: Measured<u32>,
    stream_gap: Measured<Duration>,
    stream_lasts: Measured<Duration>,
    together_within: Measured<Duration>,
    together_count: Measured<u32>,
    voice: Option<Voice>,
    relaying_above: Option<Measured<Ratio>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Contradiction {
    Zero(Measurement),
    QuietNotBeforeLeft,
    TogetherCountUnderTwo,
    HalfTheVoice,
    VoiceReversed,
    RelayingNotAboveOne,
    SwitchAfterLeft,
}

impl fmt::Display for Contradiction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Zero(number) => write!(formatter, "{number} is zero, which no measurement gives"),
            Self::QuietNotBeforeLeft => formatter.write_str(
                "Quiet after must be shorter than Left after, or no peer is quiet before it leaves",
            ),
            Self::TogetherCountUnderTwo => formatter
                .write_str("Together count must be at least 2, since going quiet together takes two"),
            Self::HalfTheVoice => {
                formatter.write_str("Only one of the two voice sizes was measured")
            }
            Self::VoiceReversed => {
                formatter.write_str("Voice smallest is larger than Voice largest")
            }
            Self::RelayingNotAboveOne => {
                formatter.write_str("Relaying above must be more than 1 time the median")
            }
            Self::SwitchAfterLeft => formatter.write_str(
                "Stream lasts plus Together within plus Stream gap must be shorter than Left after, or a relay switch is seen only after its players count as left",
            ),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    NoSection,
    NoRecording,
    Unreadable(String),
    Unknown(String),
    Repeated(String),
    Missing(Measurement),
    NotMeasured { number: Measurement, why: String },
    NoSamples(Measurement),
    Contradicts(Contradiction),
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSection => write!(formatter, "The report has no \"{HEADING}\" section"),
            Self::NoRecording => formatter.write_str("The report doesn't name its recording"),
            Self::Unreadable(line) => {
                write!(
                    formatter,
                    "Sniffer can't read this line of the report: {line}"
                )
            }
            Self::Unknown(name) => {
                write!(
                    formatter,
                    "The report names a number Sniffer doesn't know: {name}"
                )
            }
            Self::Repeated(name) => write!(formatter, "The report gives {name} twice"),
            Self::Missing(number) => write!(formatter, "The report has no line for {number}"),
            Self::NotMeasured { number, why } => {
                write!(formatter, "{number} was not measured: {why}")
            }
            Self::NoSamples(number) => write!(formatter, "{number} was measured from no samples"),
            Self::Contradicts(contradiction) => write!(formatter, "{contradiction}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Section {
    Inside,
    After,
}

struct Lines<'report> {
    recording: Option<&'report str>,
    numbers: HashMap<Measurement, &'report str>,
}

impl<'report> Lines<'report> {
    fn of(report: &'report str) -> Result<Self, Refusal> {
        let mut found = report.lines().skip_while(|line| line.trim_end() != HEADING);
        if found.next().is_none() {
            return Err(Refusal::NoSection);
        }
        let mut lines = Self {
            recording: None,
            numbers: HashMap::new(),
        };
        let mut section = Section::Inside;
        for line in found {
            match section {
                Section::Inside if line.starts_with('#') => section = Section::After,
                Section::Inside if !line.trim().is_empty() => lines.add(line)?,
                Section::Inside | Section::After => {}
            }
        }
        Ok(lines)
    }

    fn add(&mut self, line: &'report str) -> Result<(), Refusal> {
        let unreadable = || Refusal::Unreadable(line.to_owned());
        let (name, rest) = line
            .strip_prefix(ITEM_PREFIX)
            .and_then(|item| item.split_once(VALUE_SEPARATOR))
            .ok_or_else(unreadable)?;
        let is_new = if name == RECORDING {
            self.recording.replace(rest).is_none()
        } else {
            let number = Measurement::ALL
                .into_iter()
                .find(|number| number.to_string() == name)
                .ok_or_else(|| Refusal::Unknown(name.to_owned()))?;
            self.numbers.insert(number, rest).is_none()
        };
        if is_new {
            Ok(())
        } else {
            Err(Refusal::Repeated(name.to_owned()))
        }
    }

    fn recording(&self) -> Result<RecordingFacts, Refusal> {
        let line = self.recording.ok_or(Refusal::NoRecording)?;
        let unreadable =
            || Refusal::Unreadable(format!("{ITEM_PREFIX}{RECORDING}{VALUE_SEPARATOR}{line}"));
        let mut parts = line.rsplitn(3, EVIDENCE_SEPARATOR);
        let (Some(packets), Some(length), Some(name)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(unreadable());
        };
        let length = seconds(length);
        let packets = amount(packets, PACKETS_SUFFIX);
        match (name.trim().is_empty(), length, packets) {
            (false, Some(length), Some(packets)) => Ok(RecordingFacts {
                name: name.to_owned(),
                length,
                packets,
            }),
            _ => Err(unreadable()),
        }
    }

    fn measured<T>(
        &self,
        number: Measurement,
        read: impl Fn(&str) -> Option<T>,
    ) -> Result<Option<Measured<T>>, Refusal> {
        let line = *self.numbers.get(&number).ok_or(Refusal::Missing(number))?;
        let unreadable =
            || Refusal::Unreadable(format!("{ITEM_PREFIX}{number}{VALUE_SEPARATOR}{line}"));
        if let Some(why) = line.strip_prefix(NOT_MEASURED) {
            if why.trim().is_empty() {
                return Err(unreadable());
            }
            return if number.is_required() {
                Err(Refusal::NotMeasured {
                    number,
                    why: why.to_owned(),
                })
            } else {
                Ok(None)
            };
        }
        let (shown, evidence) = line.split_once(EVIDENCE_SEPARATOR).ok_or_else(unreadable)?;
        let (samples, _) = evidence
            .strip_prefix(FROM_PREFIX)
            .and_then(|rest| rest.split_once(' '))
            .filter(|(_, counted)| {
                counted
                    .split_once(EVIDENCE_SEPARATOR)
                    .is_some_and(|(what, how)| !what.trim().is_empty() && !how.trim().is_empty())
            })
            .ok_or_else(unreadable)?;
        let samples = whole(samples).ok_or_else(unreadable)?;
        let amount = read(shown).ok_or_else(unreadable)?;
        if samples == 0 {
            return Err(Refusal::NoSamples(number));
        }
        Ok(Some(Measured {
            amount,
            samples,
            how: evidence.to_owned(),
        }))
    }

    fn required<T>(
        &self,
        number: Measurement,
        read: impl Fn(&str) -> Option<T>,
    ) -> Result<Measured<T>, Refusal> {
        self.measured(number, read)?.ok_or(Refusal::Missing(number))
    }
}

fn seconds(text: &str) -> Option<Duration> {
    text.strip_suffix(SECONDS_SUFFIX)
        .and_then(|text| text.parse().ok())
        .map(Microseconds::as_duration)
}

fn amount<T: TryFrom<u64>>(text: &str, unit: &str) -> Option<T> {
    whole(text.strip_suffix(unit)?).and_then(|amount| T::try_from(amount).ok())
}

fn times(text: &str) -> Option<Ratio> {
    text.strip_suffix(TIMES_SUFFIX)
        .and_then(millionths)
        .map(|millionths| Ratio { millionths })
}

impl Numbers {
    pub fn read(report: &str) -> Result<Self, Refusal> {
        let lines = Lines::of(report)?;
        let recording = lines.recording()?;
        let quiet_after = lines.required(Measurement::QuietAfter, seconds)?;
        let left_after = lines.required(Measurement::LeftAfter, seconds)?;
        let packets_to_show = lines.required(Measurement::PacketsToShow, |text| {
            amount(text, PACKETS_SUFFIX)
        })?;
        let stream_gap = lines.required(Measurement::StreamGap, seconds)?;
        let stream_lasts = lines.required(Measurement::StreamLasts, seconds)?;
        let together_within = lines.required(Measurement::TogetherWithin, seconds)?;
        let together_count = lines.required(Measurement::TogetherCount, |text| {
            amount(text, PEERS_SUFFIX)
        })?;
        let smallest = lines.measured(Measurement::VoiceSmallest, |text| {
            amount(text, BYTES_SUFFIX)
        })?;
        let largest =
            lines.measured(Measurement::VoiceLargest, |text| amount(text, BYTES_SUFFIX))?;
        let relaying_above = lines.measured(Measurement::RelayingAbove, times)?;
        let voice = match (smallest, largest) {
            (Some(smallest), Some(largest)) => Some(Voice { smallest, largest }),
            (None, None) => None,
            (Some(_), None) | (None, Some(_)) => {
                return Err(Refusal::Contradicts(Contradiction::HalfTheVoice));
            }
        };
        let numbers = Self {
            recording,
            quiet_after,
            left_after,
            packets_to_show,
            stream_gap,
            stream_lasts,
            together_within,
            together_count,
            voice,
            relaying_above,
        };
        numbers
            .contradiction()
            .map_or(Ok(numbers), |contradiction| {
                Err(Refusal::Contradicts(contradiction))
            })
    }

    fn contradiction(&self) -> Option<Contradiction> {
        let durations = [
            (Measurement::QuietAfter, &self.quiet_after),
            (Measurement::LeftAfter, &self.left_after),
            (Measurement::StreamGap, &self.stream_gap),
            (Measurement::StreamLasts, &self.stream_lasts),
            (Measurement::TogetherWithin, &self.together_within),
        ];
        let zero = durations
            .iter()
            .find(|(_, measured)| measured.amount.is_zero())
            .map(|(number, _)| *number)
            .or_else(|| (self.packets_to_show.amount == 0).then_some(Measurement::PacketsToShow));
        let left_after = self.left_after.amount;
        let switch = self
            .stream_lasts
            .amount
            .saturating_add(self.together_within.amount)
            .saturating_add(self.stream_gap.amount);
        [
            zero.map(Contradiction::Zero),
            (self.quiet_after.amount >= left_after).then_some(Contradiction::QuietNotBeforeLeft),
            (self.together_count.amount < 2).then_some(Contradiction::TogetherCountUnderTwo),
            (switch >= left_after).then_some(Contradiction::SwitchAfterLeft),
            self.voice
                .as_ref()
                .filter(|voice| voice.smallest.amount > voice.largest.amount)
                .map(|_| Contradiction::VoiceReversed),
            self.relaying_above
                .as_ref()
                .filter(|ratio| ratio.amount.millionths <= 10_u64.pow(DECIMALS))
                .map(|_| Contradiction::RelayingNotAboveOne),
        ]
        .into_iter()
        .flatten()
        .next()
    }

    #[must_use]
    #[cfg(test)]
    pub(crate) fn recording(&self) -> &RecordingFacts {
        &self.recording
    }

    #[must_use]
    pub fn quiet_after(&self) -> &Measured<Duration> {
        &self.quiet_after
    }

    #[must_use]
    pub fn left_after(&self) -> &Measured<Duration> {
        &self.left_after
    }

    #[must_use]
    pub fn packets_to_show(&self) -> &Measured<u32> {
        &self.packets_to_show
    }

    #[must_use]
    pub fn stream_gap(&self) -> &Measured<Duration> {
        &self.stream_gap
    }

    #[must_use]
    pub fn stream_lasts(&self) -> &Measured<Duration> {
        &self.stream_lasts
    }

    #[must_use]
    pub fn together_within(&self) -> &Measured<Duration> {
        &self.together_within
    }

    #[must_use]
    pub fn together_count(&self) -> &Measured<u32> {
        &self.together_count
    }

    #[must_use]
    pub fn voice(&self) -> Option<&Voice> {
        self.voice.as_ref()
    }

    #[must_use]
    pub fn relaying_above(&self) -> Option<&Measured<Ratio>> {
        self.relaying_above.as_ref()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{Contradiction, HEADING, Measurement, Numbers, RecordingFacts, Refusal};

    pub(crate) const REPORT: &str = "\
# Analysis of synthetic-lobby.recording

Prose the model skips.

## Session numbers

- Recording: synthetic, lobby.recording, 600.5 s, 41000 packets
- Quiet after: 4.218 s, from 41327 gaps of 23 players, the longest gap between two packets from one player
- Left after: 31.5 s, from 12 silences of 3 players, the longest silence of a player still in the session
- Packets to show: 3 packets, from 48 addresses, one more than the most an address outside the session exchanged
- Stream gap: 0.412 s, from 6 relay streams, the longest gap inside a relay stream
- Stream lasts: 5 s, from 210 service bursts, longer than the longest steady burst of a service
- Together within: 1.85 s, from 19 players, the largest distance between a last packet and the relay stream's start
- Together count: 19 peers, from 1 relay switch, the fewest players seen moving behind one relay
- Voice smallest: 61 bytes, from 30000 packets, the smallest packet with party chat on
- Voice largest: 212 bytes, from 30000 packets, the largest packet with party chat on
- Relaying above: not measured, nothing at the console can prove a peer relay

## Gaps per peer

- Quiet after: 99 s, from 1 line outside the section
";

    pub(crate) fn report_with(number: &str, line: Option<&str>) -> String {
        let prefix = format!("- {number}: ");
        let mut is_inside = false;
        REPORT
            .lines()
            .filter_map(|text| {
                is_inside &= !text.starts_with('#');
                is_inside |= text.trim_end() == HEADING;
                if is_inside && text.starts_with(&prefix) {
                    line.map(|line| format!("{prefix}{line}"))
                } else {
                    Some(text.to_owned())
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn refusal(report: &str) -> String {
        Numbers::read(report)
            .err()
            .map(|refusal| refusal.to_string())
            .unwrap_or_default()
    }

    #[test]
    fn rewrites_only_the_lines_inside_the_section() {
        let report = report_with("Quiet after", Some("1 s, from 1 gap, why"));
        assert!(report.contains("- Quiet after: 1 s, from 1 gap, why"));
        assert!(
            report.contains("- Quiet after: 99 s, from 1 line outside the section"),
            "{report}"
        );
    }

    #[test]
    fn reads_every_number_with_how_it_was_measured() {
        let numbers = Numbers::read(REPORT).expect("the report reads");
        assert_eq!(
            numbers.recording(),
            &RecordingFacts {
                name: "synthetic, lobby.recording".to_owned(),
                length: Duration::from_millis(600_500),
                packets: 41_000,
            }
        );
        assert_eq!(numbers.quiet_after().amount(), Duration::from_millis(4_218));
        assert_eq!(numbers.quiet_after().samples(), 41_327);
        assert_eq!(
            numbers.quiet_after().how(),
            "from 41327 gaps of 23 players, the longest gap between two packets from one player"
        );
        assert_eq!(numbers.left_after().amount(), Duration::from_millis(31_500));
        assert_eq!(numbers.packets_to_show().amount(), 3);
        assert_eq!(numbers.stream_gap().amount(), Duration::from_millis(412));
        assert_eq!(numbers.stream_lasts().amount(), Duration::from_secs(5));
        assert_eq!(
            numbers.together_within().amount(),
            Duration::from_millis(1_850)
        );
        assert_eq!(numbers.together_count().amount(), 19);
        let voice = numbers.voice().expect("voice sizes");
        assert_eq!((voice.smallest.amount(), voice.largest.amount()), (61, 212));
        assert_eq!(numbers.relaying_above(), None);
        let ratio = Numbers::read(&report_with(
            "Relaying above",
            Some("3.5 times, from 2 peers, notes"),
        ))
        .expect("the report reads");
        assert_eq!(
            ratio
                .relaying_above()
                .map(|ratio| ratio.amount().millionths()),
            Some(3_500_000)
        );
    }

    #[test]
    fn refuses_a_report_without_the_section_or_the_recording() {
        assert_eq!(
            Numbers::read("# Analysis\n\nNo numbers.\n"),
            Err(Refusal::NoSection)
        );
        let without = REPORT.replace(
            "- Recording: synthetic, lobby.recording, 600.5 s, 41000 packets\n",
            "",
        );
        assert_eq!(refusal(&without), "The report doesn't name its recording");
        for recording in [
            "lobby, 600.5 s",
            "lobby, 600.5 s, many packets",
            "lobby, 600.5, 4 packets",
            " , 600.5 s, 4 packets",
        ] {
            let report = REPORT.replace(
                "synthetic, lobby.recording, 600.5 s, 41000 packets",
                recording,
            );
            assert_eq!(
                refusal(&report),
                format!("Sniffer can't read this line of the report: - Recording: {recording}")
            );
        }
        for (recording, length, packets) in [
            ("lobby, 0 s, 4 packets", Duration::ZERO, 4),
            (
                "lobby, 600.5 s, 0 packets",
                Duration::from_millis(600_500),
                0,
            ),
        ] {
            let report = REPORT.replace(
                "synthetic, lobby.recording, 600.5 s, 41000 packets",
                recording,
            );
            let numbers = Numbers::read(&report).expect("a zero recording reads");
            assert_eq!(
                (numbers.recording().length, numbers.recording().packets),
                (length, packets)
            );
        }
        assert!(
            refusal(&REPORT.replace("## Session numbers", "## Other"))
                .contains("\"## Session numbers\"")
        );
    }

    #[test]
    fn names_each_missing_number() {
        for number in Measurement::ALL {
            assert_eq!(
                Numbers::read(&report_with(&number.to_string(), None)),
                Err(Refusal::Missing(number)),
                "{number}"
            );
        }
        assert_eq!(
            refusal(&report_with("Left after", None)),
            "The report has no line for Left after"
        );
    }

    #[test]
    fn refuses_a_required_number_nobody_measured_or_measured_from_nothing() {
        let unmeasured = report_with(
            "Stream gap",
            Some("not measured, no relay in the recording"),
        );
        assert_eq!(
            refusal(&unmeasured),
            "Stream gap was not measured: no relay in the recording"
        );
        let sampleless = report_with("Quiet after", Some("4 s, from 0 gaps, nothing"));
        assert_eq!(
            refusal(&sampleless),
            "Quiet after was measured from no samples"
        );
    }

    #[test]
    fn runs_without_the_optional_numbers() {
        let mut report = report_with("Voice smallest", Some("not measured, no party chat"));
        report = report.replace(
            "- Voice largest: 212 bytes, from 30000 packets, the largest packet with party chat on",
            "- Voice largest: not measured, no party chat",
        );
        let numbers = Numbers::read(&report).expect("the report reads");
        assert_eq!(numbers.voice(), None);
        assert_eq!(numbers.relaying_above(), None);
    }

    #[test]
    fn refuses_lines_it_cannot_read() {
        for line in [
            "4.218 ms, from 3 gaps, how",
            "-4.218 s, from 3 gaps, how",
            "4,218 s, from 3 gaps, how",
            "4. s, from 3 gaps, how",
            "4.2181234 s, from 3 gaps, how",
            "+4 s, from 3 gaps, how",
            "4.218 s",
            "4.218 s, after 3 gaps",
            "4.218 s, from many gaps",
            "4.218 s, from 3 ",
            "4.218 s, from +3 gaps",
            "4.218 s, from 3 gaps",
            "4.218 s, from 3 gaps, ",
            "4.218 s, from 3 , how",
            "not measured, ",
        ] {
            assert_eq!(
                refusal(&report_with("Quiet after", Some(line))),
                format!("Sniffer can't read this line of the report: - Quiet after: {line}"),
                "{line}"
            );
        }
        for (number, line) in [
            ("Packets to show", "3 peers, from 4 addresses, how"),
            ("Together count", "19peers, from 1 switch, how"),
            ("Voice smallest", "70000 bytes, from 3 packets, how"),
            ("Relaying above", "3 time, from 2 peers, how"),
            ("Voice largest", "not measured,  "),
        ] {
            assert!(
                refusal(&report_with(number, Some(line))).contains(line),
                "{line}"
            );
        }
        let stray = REPORT.replace(
            "Prose the model skips.\n\n## Session numbers\n",
            "## Session numbers\nstray words\n",
        );
        assert_eq!(
            refusal(&stray),
            "Sniffer can't read this line of the report: stray words"
        );
    }

    #[test]
    fn reads_only_the_first_session_section_when_a_second_heading_appears() {
        let second = format!(
            "{REPORT}\n## Session numbers\n\n- Quiet after: 30 s, from 9 gaps, of one, again\n"
        );
        let numbers = Numbers::read(&second).expect("the first section reads");
        assert_eq!(numbers.quiet_after().amount(), Duration::from_millis(4_218));
    }

    #[test]
    fn refuses_unknown_and_repeated_numbers() {
        let unknown = REPORT.replace("- Left after:", "- Leaving after:");
        assert_eq!(
            refusal(&unknown),
            "The report names a number Sniffer doesn't know: Leaving after"
        );
        let twice = REPORT.replace(
            "- Packets to show:",
            "- Left after: 31.5 s, from 1 silence, again\n- Packets to show:",
        );
        assert_eq!(refusal(&twice), "The report gives Left after twice");
        let recordings = REPORT.replace(
            "- Left after:",
            "- Recording: other, 1 s, 2 packets\n- Left after:",
        );
        assert_eq!(refusal(&recordings), "The report gives Recording twice");
    }

    #[test]
    fn refuses_numbers_that_contradict_the_rules() {
        for (number, line, contradiction) in [
            (
                "Stream gap",
                "0 s, from 6 streams, how",
                Contradiction::Zero(Measurement::StreamGap),
            ),
            (
                "Packets to show",
                "0 packets, from 6 addresses, how",
                Contradiction::Zero(Measurement::PacketsToShow),
            ),
            (
                "Quiet after",
                "31.5 s, from 3 gaps, how",
                Contradiction::QuietNotBeforeLeft,
            ),
            (
                "Together count",
                "1 peers, from 1 switch, how",
                Contradiction::TogetherCountUnderTwo,
            ),
            (
                "Stream lasts",
                "29.65 s, from 2 bursts, how",
                Contradiction::SwitchAfterLeft,
            ),
            (
                "Voice smallest",
                "213 bytes, from 3 packets, how",
                Contradiction::VoiceReversed,
            ),
            (
                "Voice smallest",
                "not measured, no party chat",
                Contradiction::HalfTheVoice,
            ),
            (
                "Voice largest",
                "not measured, no party chat",
                Contradiction::HalfTheVoice,
            ),
            (
                "Relaying above",
                "1 times, from 2 peers, how",
                Contradiction::RelayingNotAboveOne,
            ),
        ] {
            let report = report_with(number, Some(line));
            assert_eq!(
                Numbers::read(&report),
                Err(Refusal::Contradicts(contradiction.clone())),
                "{line}"
            );
            assert_eq!(refusal(&report), contradiction.to_string());
        }
        assert!(
            Numbers::read(&report_with(
                "Stream lasts",
                Some("29.22 s, from 2 bursts, how")
            ))
            .is_ok()
        );
        let one_size = Numbers::read(&report_with(
            "Voice smallest",
            Some("212 bytes, from 3 packets, all one size"),
        ))
        .expect("a voice stream of one packet size reads");
        assert_eq!(
            one_size
                .voice()
                .map(|voice| (voice.smallest.amount(), voice.largest.amount())),
            Some((212, 212))
        );
        let messages: Vec<String> = [
            Contradiction::Zero(Measurement::QuietAfter),
            Contradiction::QuietNotBeforeLeft,
            Contradiction::TogetherCountUnderTwo,
            Contradiction::HalfTheVoice,
            Contradiction::VoiceReversed,
            Contradiction::RelayingNotAboveOne,
            Contradiction::SwitchAfterLeft,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            messages[0],
            "Quiet after is zero, which no measurement gives"
        );
        assert!(messages[6].starts_with("Stream lasts plus Together within plus Stream gap"));
    }

    #[test]
    fn refuses_a_relay_switch_that_would_be_seen_after_its_players_leave() {
        let report = report_with(
            "Together count",
            Some("3 peers, from 1 relay switch, the fewest seen"),
        )
        .replace("- Stream lasts: 5 s, ", "- Stream lasts: 29.4 s, ");
        assert!(report.contains("- Stream lasts: 29.4 s, "));
        assert_eq!(
            Numbers::read(&report),
            Err(Refusal::Contradicts(Contradiction::SwitchAfterLeft))
        );
    }

    #[test]
    fn says_which_numbers_the_model_cannot_skip() {
        for (number, is_required) in [
            (Measurement::QuietAfter, true),
            (Measurement::LeftAfter, true),
            (Measurement::PacketsToShow, true),
            (Measurement::StreamGap, true),
            (Measurement::StreamLasts, true),
            (Measurement::TogetherWithin, true),
            (Measurement::TogetherCount, true),
            (Measurement::VoiceSmallest, false),
            (Measurement::VoiceLargest, false),
            (Measurement::RelayingAbove, false),
        ] {
            assert_eq!(number.is_required(), is_required, "{number}");
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn reads_any_report_without_panicking(report in any::<String>()) {
            let _ = Numbers::read(&report);
        }
    }
}
