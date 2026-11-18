use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::report::{Evidence, MeasuredValue, Outcome, Prose, Sample, Source, Unmeasured};
use super::timeline::{Activity, Timeline, segments};
use crate::VariantArray as _;
use crate::analysis::{Facts, Owner, Packet, Series};
use crate::datagram::Direction;
use crate::microseconds::Microseconds;
use crate::recording::RunStatistics;
use crate::session::Measurement;
use crate::session::numbers::{
    EVIDENCE_SEPARATOR, FROM_PREFIX, HEADING, ITEM_PREFIX, NOT_MEASURED, PACKETS_SUFFIX, RECORDING,
    SECONDS_SUFFIX, VALUE_SEPARATOR,
};

struct Longest {
    value: Option<u64>,
    count: usize,
    sources: usize,
}

impl Longest {
    fn new() -> Self {
        Self {
            value: None,
            count: 0,
            sources: 0,
        }
    }

    fn add_all(&mut self, values: impl Iterator<Item = u64>) {
        let before = self.count;
        for candidate in values {
            self.count = self.count.saturating_add(1);
            self.value = Some(
                self.value
                    .map_or(candidate, |longest| longest.max(candidate)),
            );
        }
        if self.count > before {
            self.sources = self.sources.saturating_add(1);
        }
    }
}

impl Facts {
    #[must_use]
    pub(super) fn measure(&self) -> Vec<(Measurement, Outcome)> {
        let timeline = Timeline {
            segments: segments(&self.notes),
        };
        let stream_gap = self.stream_gap(&timeline);
        let stream_lasts = self.stream_lasts(&timeline, stream_gap.value);
        let packets_to_show = self.packets_to_show(&timeline);
        let least_each_way = match &packets_to_show {
            Outcome::Measured {
                value: MeasuredValue::Packets(least),
                ..
            } => Some(*least),
            Outcome::Measured { .. } | Outcome::NotMeasured(_) => None,
        };
        let goodbye_size = self.goodbye_size(least_each_way);
        let voice = self.voice(&timeline);
        Measurement::VARIANTS
            .iter()
            .copied()
            .map(|name| {
                let outcome = match name {
                    Measurement::PacketsToShow => packets_to_show,
                    Measurement::GoodbyeSize => goodbye_size,
                    Measurement::StreamGap => measured(
                        &stream_gap,
                        MeasuredValue::Microseconds,
                        Sample::Gaps,
                        Source::RelayStreams,
                    ),
                    Measurement::StreamLasts => stream_lasts,
                    Measurement::VoiceSmallest => voice.0,
                    Measurement::VoiceLargest => voice.1,
                    Measurement::RelayingAbove => Outcome::NotMeasured(Unmeasured::NoRelaySign),
                };
                (name, outcome)
            })
            .collect()
    }

    fn goodbye_size(&self, least_each_way: Option<u64>) -> Outcome {
        let last_sizes: Vec<u16> = self
            .series
            .iter()
            .filter(|series| series.is_player(least_each_way.unwrap_or(1)))
            .filter_map(|series| {
                series
                    .packets
                    .iter()
                    .rfind(|packet| packet.direction == Direction::Sent)
                    .map(|packet| packet.bytes)
            })
            .collect();
        let mut sharing: BTreeMap<u16, usize> = BTreeMap::new();
        for size in &last_sizes {
            let count = sharing.entry(*size).or_insert(0);
            *count = count.saturating_add(1);
        }
        sharing
            .into_iter()
            .find(|(_, count)| count.saturating_mul(2) > last_sizes.len())
            .map_or(Outcome::NotMeasured(Unmeasured::NoGoodbye), |(size, _)| {
                Outcome::Measured {
                    value: MeasuredValue::Bytes(u64::from(size)),
                    count: last_sizes.len(),
                    evidence: Evidence::LastPackets,
                }
            })
    }

    fn relay(&self, timeline: &Timeline, run: usize) -> Option<&Series> {
        self.series
            .iter()
            .filter(|series| series.is_company())
            .map(|series| {
                let count = series
                    .packets
                    .iter()
                    .filter(|packet| timeline.run(packet.time) == Some(run))
                    .count();
                (count, series)
            })
            .filter(|(count, _)| *count > 0)
            .max_by_key(|(count, _)| *count)
            .map(|(_, series)| series)
    }

    fn packets_to_show(&self, timeline: &Timeline) -> Outcome {
        let scarcer: Vec<u64> = self
            .series
            .iter()
            .filter(|series| !series.is_company())
            .filter_map(|series| {
                let at_home = |direction| {
                    let packets = series
                        .packets
                        .iter()
                        .filter(|packet| {
                            packet.direction == direction
                                && timeline.is_activity(packet.time, Activity::Home)
                        })
                        .count();
                    u64::try_from(packets).unwrap_or(u64::MAX)
                };
                let (sent, received) = (at_home(Direction::Sent), at_home(Direction::Received));
                (sent.saturating_add(received) > 0).then_some(sent.min(received))
            })
            .collect();
        scarcer.iter().max().map_or_else(
            || Outcome::NotMeasured(Unmeasured::NoUnlistedAtHome),
            |most| Outcome::Measured {
                value: MeasuredValue::Packets(most.saturating_add(1)),
                count: scarcer.len(),
                evidence: Evidence::UnlistedAtHome,
            },
        )
    }

    fn stream_gap(&self, timeline: &Timeline) -> Longest {
        let mut longest = Longest::new();
        for run in timeline
            .runs()
            .into_iter()
            .filter(|run| run.activity == Some(Activity::Playing))
        {
            if let Some(relay) = self.relay(timeline, run.number) {
                let inside: Vec<&Packet> = relay
                    .packets
                    .iter()
                    .filter(|packet| timeline.run(packet.time) == Some(run.number))
                    .collect();
                longest.add_all(pairs(&inside).map(|(first, second)| second.saturating_sub(first)));
            }
        }
        longest
    }

    fn stream_lasts(&self, timeline: &Timeline, stream_gap: Option<u64>) -> Outcome {
        let Some(known_stream_gap) = stream_gap else {
            return Outcome::NotMeasured(Unmeasured::NoStreamGap);
        };
        let mut longest = Longest::new();
        for series in self.series.iter().filter(|series| series.is_company()) {
            let at_home: Vec<&Packet> = series
                .packets
                .iter()
                .filter(|packet| {
                    timeline.segment(packet.time).is_some_and(|segment| {
                        segment.activity == Some(Activity::Home) && !segment.is_party_on
                    })
                })
                .collect();
            let mut bursts = Vec::new();
            let mut start: Option<u64> = None;
            for (first, second) in at_home.iter().zip(at_home.iter().skip(1)) {
                let is_steady = first.run == second.run
                    && timeline.run(first.time) == timeline.run(second.time)
                    && second.time.saturating_sub(first.time) <= known_stream_gap;
                if is_steady {
                    let began = *start.get_or_insert(first.time);
                    bursts.push(second.time.saturating_sub(began));
                } else {
                    start = None;
                }
            }
            longest.add_all(bursts.into_iter());
        }
        measured(
            &longest,
            MeasuredValue::Microseconds,
            Sample::BurstLengths,
            Source::CompanyAddresses,
        )
    }

    fn voice(&self, timeline: &Timeline) -> (Outcome, Outcome) {
        let is_voice = |packet: &&Packet| {
            timeline.segment(packet.time).is_some_and(|segment| {
                segment.is_party_on && segment.activity == Some(Activity::Home)
            })
        };
        let host = self
            .series
            .iter()
            .filter(|series| series.is_company() && series.owner == Owner::PartyHost)
            .map(|series| (series.packets.iter().filter(is_voice).count(), series))
            .filter(|(count, _)| *count > 0)
            .max_by_key(|(count, _)| *count);
        let Some((count, chat_host)) = host else {
            let why = Outcome::NotMeasured(Unmeasured::NoPartyChat);
            return (why, why);
        };
        let sizes = || {
            chat_host
                .packets
                .iter()
                .filter(is_voice)
                .map(|packet| u64::from(packet.bytes))
        };
        let (smallest, largest) = sizes().fold((u64::MAX, 0), |(smallest, largest), size| {
            (smallest.min(size), largest.max(size))
        });
        let outcome = |size| Outcome::Measured {
            value: MeasuredValue::Bytes(size),
            count,
            evidence: Evidence::PartyChat,
        };
        (outcome(smallest), outcome(largest))
    }

    #[must_use]
    pub fn kernel_statistics(&self) -> Vec<RunStatistics> {
        self.statistics
            .iter()
            .enumerate()
            .filter(|(index, statistics)| {
                self.statistics
                    .get(index.saturating_add(1))
                    .is_none_or(|next| next.run != statistics.run)
            })
            .map(|(_, statistics)| *statistics)
            .collect()
    }

    #[must_use]
    pub fn section(&self, prose: impl Fn(Prose) -> String) -> String {
        let mut text = String::new();
        let recording_name = self
            .name
            .text()
            .map_or_else(|| prose(Prose::UnnamedRecording), str::to_owned);
        writeln!(
            text,
            "{HEADING}\n\n{ITEM_PREFIX}{RECORDING}{VALUE_SEPARATOR}{recording_name}{EVIDENCE_SEPARATOR}{}{SECONDS_SUFFIX}{EVIDENCE_SEPARATOR}{}{PACKETS_SUFFIX}",
            Microseconds::of(self.observed),
            self.packets
        )
        .unwrap_or_default();
        for (measurement, outcome) in self.measure() {
            match outcome {
                Outcome::Measured {
                    value: measured,
                    count,
                    evidence,
                } => writeln!(
                    text,
                    "{ITEM_PREFIX}{measurement}{VALUE_SEPARATOR}{measured}{EVIDENCE_SEPARATOR}{FROM_PREFIX}{count} {}{EVIDENCE_SEPARATOR}{}",
                    prose(Prose::Evidence(evidence)),
                    prose(Prose::How(measurement))
                ),
                Outcome::NotMeasured(why) => {
                    writeln!(
                        text,
                        "{ITEM_PREFIX}{measurement}{VALUE_SEPARATOR}{NOT_MEASURED}{}",
                        prose(Prose::Unmeasured(why))
                    )
                }
            }
            .unwrap_or_default();
        }
        text
    }
}

fn pairs(packets: &[&Packet]) -> impl Iterator<Item = (u64, u64)> {
    packets
        .iter()
        .zip(packets.iter().skip(1))
        .filter(|(first, second)| first.run == second.run)
        .map(|(first, second)| (first.time, second.time))
}

fn measured(
    longest: &Longest,
    unit: impl Fn(u64) -> MeasuredValue,
    sample: Sample,
    source: Source,
) -> Outcome {
    match longest.value {
        Some(longest_value) => Outcome::Measured {
            value: unit(longest_value),
            count: longest.count,
            evidence: Evidence::Of {
                sample,
                sources: longest.sources,
                source,
            },
        },
        None => Outcome::NotMeasured(Unmeasured::Nothing(sample)),
    }
}
