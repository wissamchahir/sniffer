#[cfg(test)]
pub(crate) mod tests;

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use crate::VariantArray;
use crate::message::Message;
use crate::microseconds::{MILLIONTHS_PER_WHOLE, Microseconds, millionths, whole};

pub const HEADING: &str = "## Session numbers";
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, VariantArray)]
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Contradiction {
    Zero(Measurement),
    QuietNotBeforeLeft,
    TogetherCountUnderTwo,
    HalfTheVoice,
    VoiceReversed,
    RelayingNotAboveOne,
    SwitchAfterLeft,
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
        let unreadable = || {
            Refusal::Unreadable(Message::new(format!(
                "{ITEM_PREFIX}{RECORDING}{VALUE_SEPARATOR}{line}"
            )))
        };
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
        let unreadable = || {
            Refusal::Unreadable(Message::new(format!(
                "{ITEM_PREFIX}{number}{VALUE_SEPARATOR}{line}"
            )))
        };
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
        let (samples, _) = evidence
            .strip_prefix(FROM_PREFIX)
            .and_then(|rest| rest.split_once(' '))
            .filter(|(_, counted)| {
                counted
                    .split_once(EVIDENCE_SEPARATOR)
                    .is_some_and(|(what, how)| !what.trim().is_empty() && !how.trim().is_empty())
            })
            .ok_or_else(unreadable)?;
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
            (Some(present_smallest), Some(present_largest)) => Some(Voice {
                smallest: present_smallest,
                largest: present_largest,
            }),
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
                .filter(|ratio| ratio.amount.millionths <= MILLIONTHS_PER_WHOLE)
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

fn times(text: &str) -> Option<Ratio> {
    text.strip_suffix(TIMES_SUFFIX)
        .and_then(millionths)
        .map(|millionths| Ratio { millionths })
}
