#[cfg(test)]
pub(crate) mod tests;

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use crate::VariantArray;
use crate::message::Message;
use crate::microseconds::{MILLIONTHS_PER_WHOLE, Microseconds, millionths, whole};

pub const HEADING: &str = "## Session numbers";
const RECORDING: &str = "Recording";
const NOT_MEASURED: &str = "not measured, ";
const ITEM_PREFIX: &str = "- ";
const VALUE_SEPARATOR: &str = ": ";
const EVIDENCE_SEPARATOR: &str = ", ";
const FROM_PREFIX: &str = "from ";
pub(crate) const SECONDS_SUFFIX: &str = " s";
const TIMES_SUFFIX: &str = " times";
pub(crate) const PACKETS_SUFFIX: &str = " packets";
pub(crate) const BYTES_SUFFIX: &str = " bytes";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, VariantArray)]
pub enum Measurement {
    GoodbyeSize,
    SendsBeforeAnswer,
    StreamGap,
    StreamLasts,
    VoiceSmallest,
    VoiceLargest,
    RelayingAbove,
}

impl Measurement {
    #[must_use]
    fn is_required(self) -> bool {
        matches!(self, Self::GoodbyeSize)
    }
}

impl fmt::Display for Measurement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::GoodbyeSize => "Goodbye size",
            Self::SendsBeforeAnswer => "Sends before an answer",
            Self::StreamGap => "Stream gap",
            Self::StreamLasts => "Stream lasts",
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

impl Voice {
    fn pair(
        smallest: Option<Measured<u16>>,
        largest: Option<Measured<u16>>,
    ) -> Result<Option<Self>, Refusal> {
        match (smallest, largest) {
            (Some(present_smallest), Some(present_largest)) => Ok(Some(Self {
                smallest: present_smallest,
                largest: present_largest,
            })),
            (None, None) => Ok(None),
            (Some(_), None) | (None, Some(_)) => {
                Err(Refusal::Contradicts(Contradiction::HalfTheVoice))
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayStream {
    pub gap: Measured<Duration>,
    pub lasts: Measured<Duration>,
}

impl RelayStream {
    fn pair(gap: Option<Measured<Duration>>, lasts: Option<Measured<Duration>>) -> Option<Self> {
        match (gap, lasts) {
            (Some(present_gap), Some(present_lasts)) => Some(Self {
                gap: present_gap,
                lasts: present_lasts,
            }),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Numbers {
    goodbye_size: Measured<u16>,
    sends_before_answer: Option<Measured<u32>>,
    relay_stream: Option<RelayStream>,
    voice: Option<Voice>,
    relaying_above: Option<Measured<Ratio>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Contradiction {
    Zero(Measurement),
    HalfTheVoice,
    VoiceReversed,
    RelayingNotAboveOne,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    NoSection,
    NoRecording,
    Unreadable(Message),
    Unknown(Message),
    Repeated(Message),
    Missing(Measurement),
    NotMeasured { number: Measurement, why: Message },
    NoSamples(Measurement),
    Contradicts(Contradiction),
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
        let unreadable = || Refusal::Unreadable(Message::new(line));
        let (name, rest) = line
            .strip_prefix(ITEM_PREFIX)
            .and_then(|item| item.split_once(VALUE_SEPARATOR))
            .ok_or_else(unreadable)?;
        let is_new = if name == RECORDING {
            self.recording.replace(rest).is_none()
        } else {
            let number = Measurement::VARIANTS
                .iter()
                .copied()
                .find(|number| number.to_string() == name)
                .ok_or_else(|| Refusal::Unknown(Message::new(name)))?;
            self.numbers.insert(number, rest).is_none()
        };
        if is_new {
            Ok(())
        } else {
            Err(Refusal::Repeated(Message::new(name)))
        }
    }

    fn recording(&self) -> Result<RecordingFacts, Refusal> {
        let line = self.recording.ok_or(Refusal::NoRecording)?;
        let unreadable = || unreadable_item(RECORDING, line);
        let mut parts = line.rsplitn(3, EVIDENCE_SEPARATOR);
        let (Some(packets), Some(length), Some(name)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(unreadable());
        };
        let parsed_length = seconds(length);
        let parsed_packets = amount(packets, PACKETS_SUFFIX);
        match (name.trim().is_empty(), parsed_length, parsed_packets) {
            (false, Some(present_length), Some(present_packets)) => Ok(RecordingFacts {
                name: name.to_owned(),
                length: present_length,
                packets: present_packets,
            }),
            _ => Err(unreadable()),
        }
    }

    fn required<T>(
        &self,
        number: Measurement,
        read: impl Fn(&str) -> Option<T>,
    ) -> Result<Measured<T>, Refusal> {
        let line = *self.numbers.get(&number).ok_or(Refusal::Missing(number))?;
        let unreadable = || unreadable_item(number, line);
        if let Some(why) = line.strip_prefix(NOT_MEASURED) {
            if why.trim().is_empty() {
                return Err(unreadable());
            }
            return Err(Refusal::NotMeasured {
                number,
                why: Message::new(why),
            });
        }
        let (shown, evidence) = line.split_once(EVIDENCE_SEPARATOR).ok_or_else(unreadable)?;
        let samples = evidence_samples(evidence).ok_or_else(unreadable)?;
        let whole_samples = whole(samples).ok_or_else(unreadable)?;
        let amount = read(shown).ok_or_else(unreadable)?;
        if whole_samples == 0 {
            return Err(Refusal::NoSamples(number));
        }
        Ok(Measured {
            amount,
            samples: whole_samples,
            how: evidence.to_owned(),
        })
    }

    fn measured<T>(
        &self,
        number: Measurement,
        read: impl Fn(&str) -> Option<T>,
    ) -> Result<Option<Measured<T>>, Refusal> {
        match self.required(number, read) {
            Err(Refusal::NotMeasured { .. }) if !number.is_required() => Ok(None),
            other => other.map(Some),
        }
    }
}

impl Numbers {
    pub fn read(report: &str) -> Result<Self, Refusal> {
        let lines = Lines::of(report)?;
        lines.recording()?;
        let goodbye_size = lines.required(Measurement::GoodbyeSize, bytes)?;
        let sends_before_answer = lines.measured(Measurement::SendsBeforeAnswer, packets)?;
        let gap = lines.measured(Measurement::StreamGap, seconds)?;
        let lasts = lines.measured(Measurement::StreamLasts, seconds)?;
        let smallest = lines.measured(Measurement::VoiceSmallest, bytes)?;
        let largest = lines.measured(Measurement::VoiceLargest, bytes)?;
        let relaying_above = lines.measured(Measurement::RelayingAbove, times)?;
        let voice = Voice::pair(smallest, largest)?;
        let relay_stream = RelayStream::pair(gap, lasts);
        let numbers = Self {
            goodbye_size,
            sends_before_answer,
            relay_stream,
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
        let zero = self
            .relay_stream
            .iter()
            .flat_map(|stream| {
                [
                    (Measurement::StreamGap, &stream.gap),
                    (Measurement::StreamLasts, &stream.lasts),
                ]
            })
            .find(|(_, measured)| measured.amount.is_zero())
            .map(|(number, _)| number)
            .or_else(|| {
                self.sends_before_answer
                    .as_ref()
                    .filter(|sends| sends.amount == 0)
                    .map(|_| Measurement::SendsBeforeAnswer)
            });
        [
            zero.map(Contradiction::Zero),
            self.voice
                .as_ref()
                .filter(|voice| voice.smallest.amount > voice.largest.amount)
                .map(|_| Contradiction::VoiceReversed),
            self.relaying_above
                .as_ref()
                .filter(|ratio| ratio.amount.millionths <= MILLIONTHS_PER_WHOLE)
                .map(|_| Contradiction::RelayingNotAboveOne),
        ]
        .into_iter()
        .flatten()
        .next()
    }

    #[must_use]
    pub fn goodbye_size(&self) -> &Measured<u16> {
        &self.goodbye_size
    }

    #[must_use]
    pub fn sends_before_answer(&self) -> Option<&Measured<u32>> {
        self.sends_before_answer.as_ref()
    }

    #[must_use]
    pub fn relay_stream(&self) -> Option<&RelayStream> {
        self.relay_stream.as_ref()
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
pub(crate) fn recording_of(report: &str) -> Result<RecordingFacts, Refusal> {
    Lines::of(report)?.recording()
}

pub(crate) fn recording_line(
    name: &str,
    length: impl fmt::Display,
    packets: impl fmt::Display,
) -> String {
    format!(
        "{ITEM_PREFIX}{RECORDING}{VALUE_SEPARATOR}{name}{EVIDENCE_SEPARATOR}{length}{SECONDS_SUFFIX}{EVIDENCE_SEPARATOR}{packets}{PACKETS_SUFFIX}"
    )
}

pub(crate) fn measured_line(
    measurement: Measurement,
    value: impl fmt::Display,
    count: impl fmt::Display,
    evidence: &str,
    how: &str,
) -> String {
    format!(
        "{ITEM_PREFIX}{measurement}{VALUE_SEPARATOR}{value}{EVIDENCE_SEPARATOR}{FROM_PREFIX}{count} {evidence}{EVIDENCE_SEPARATOR}{how}"
    )
}

pub(crate) fn unmeasured_line(measurement: Measurement, why: &str) -> String {
    format!("{ITEM_PREFIX}{measurement}{VALUE_SEPARATOR}{NOT_MEASURED}{why}")
}

fn unreadable_item(label: impl fmt::Display, line: &str) -> Refusal {
    Refusal::Unreadable(Message::new(format!(
        "{ITEM_PREFIX}{label}{VALUE_SEPARATOR}{line}"
    )))
}

fn evidence_samples(evidence: &str) -> Option<&str> {
    let (samples, counted) = evidence.strip_prefix(FROM_PREFIX)?.split_once(' ')?;
    let (what, how) = counted.split_once(EVIDENCE_SEPARATOR)?;
    (!is_blank(what) && !is_blank(how)).then_some(samples)
}

fn is_blank(text: &str) -> bool {
    text.trim().is_empty()
}

fn seconds(text: &str) -> Option<Duration> {
    text.strip_suffix(SECONDS_SUFFIX)
        .and_then(|present_text| present_text.parse().ok())
        .map(Microseconds::as_duration)
}

fn amount<T>(text: &str, unit: &str) -> Option<T>
where
    T: TryFrom<u64>,
{
    let amount = whole(text.strip_suffix(unit)?)?;
    T::try_from(amount).ok()
}

fn bytes<T>(text: &str) -> Option<T>
where
    T: TryFrom<u64>,
{
    amount(text, BYTES_SUFFIX)
}

fn packets<T>(text: &str) -> Option<T>
where
    T: TryFrom<u64>,
{
    amount(text, PACKETS_SUFFIX)
}

fn times(text: &str) -> Option<Ratio> {
    text.strip_suffix(TIMES_SUFFIX)
        .and_then(millionths)
        .map(|millionths| Ratio { millionths })
}
