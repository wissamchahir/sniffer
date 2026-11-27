use std::collections::BTreeMap;

use super::report::{Evidence, MeasuredValue, Outcome, Prose, Sample, Source, Unmeasured};
use super::timeline::{Activity, Timeline};
use crate::VariantArray as _;
use crate::analysis::{Facts, Owner, Packet, Series, gaps};
use crate::datagram::Direction;
use crate::microseconds::Microseconds;
use crate::recording::RunStatistics;
use crate::session::Measurement;
use crate::session::numbers::{HEADING, measured_line, recording_line, unmeasured_line};

struct Longest {
    microseconds: Option<u64>,
    count: usize,
    sources: usize,
}

impl Longest {
    fn new() -> Self {
        Self {
            microseconds: None,
            count: 0,
            sources: 0,
        }
    }

    fn add_all(&mut self, values: impl Iterator<Item = u64>) {
        let before = self.count;
        for candidate in values {
            self.count = self.count.saturating_add(1);
            self.microseconds = Some(
                self.microseconds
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
        let timeline = Timeline::from_notes(&self.notes);
        let stream_gap = self.stream_gap(&timeline);
        let stream_lasts = self.stream_lasts(&timeline, stream_gap.microseconds);
        let leavers: Vec<(&Series, &Packet)> = self
            .series
            .iter()
            .filter(|series| series.is_player())
            .filter_map(|series| after_longest_silence(series).map(|last| (series, last)))
            .collect();
        let goodbye_size = goodbye_size(&leavers);
        let sends_before_answer = sends_before_answer(&self.series);
        let voice = self.voice(&timeline);
        Measurement::VARIANTS
            .iter()
            .copied()
            .map(|name| {
                let outcome = match name {
                    Measurement::GoodbyeSize => goodbye_size,
                    Measurement::SendsBeforeAnswer => sends_before_answer,
                    Measurement::StreamGap => {
                        measured(&stream_gap, Sample::Gaps, Source::RelayStreams)
                    }
                    Measurement::StreamLasts => stream_lasts,
                    Measurement::VoiceSmallest => voice.0,
                    Measurement::VoiceLargest => voice.1,
                    Measurement::RelayingAbove => Outcome::NotMeasured(Unmeasured::NoRelaySign),
                };
                (name, outcome)
            })
            .collect()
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

    fn stream_gap(&self, timeline: &Timeline) -> Longest {
        let mut longest = Longest::new();
        for span in timeline
            .runs()
            .into_iter()
            .filter(|span| span.activity == Some(Activity::Playing))
        {
            if let Some(relay) = self.relay(timeline, span.run) {
                let inside = gaps(&relay.packets, |packet| {
                    timeline.run(packet.time) == Some(span.run)
                });
                longest.add_all(
                    inside
                        .into_iter()
                        .map(|(first, second)| second.saturating_sub(first)),
                );
            }
        }
        longest
    }

    fn stream_lasts(&self, timeline: &Timeline, stream_gap: Option<u64>) -> Outcome {
        let Some(known_stream_gap) = stream_gap else {
            return Outcome::NotMeasured(Unmeasured::NoStreamGap);
        };
        let mut longest = Longest::new();
        let mut bursts = Vec::new();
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
            longest.add_all(bursts.drain(..));
        }
        measured(&longest, Sample::BurstLengths, Source::CompanyAddresses)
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
            quantity: MeasuredValue::Bytes(size),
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
        let recording_name = self
            .name
            .text()
            .map_or_else(|| prose(Prose::UnnamedRecording), str::to_owned);
        let mut lines = vec![recording_line(
            &recording_name,
            Microseconds::of(self.observed),
            self.packets,
        )];
        for (measurement, outcome) in self.measure() {
            lines.push(match outcome {
                Outcome::Measured {
                    quantity: measured,
                    count,
                    evidence,
                } => measured_line(
                    measurement,
                    measured,
                    count,
                    &prose(Prose::Evidence(evidence)),
                    &prose(Prose::How(measurement)),
                ),
                Outcome::NotMeasured(why) => {
                    unmeasured_line(measurement, &prose(Prose::Unmeasured(why)))
                }
            });
        }
        let mut text = format!("{HEADING}\n\n");
        for line in lines {
            text.push_str(&line);
            text.push('\n');
        }
        text
    }
}

fn goodbye_size(leavers: &[(&Series, &Packet)]) -> Outcome {
    let mut sharing: BTreeMap<u16, usize> = BTreeMap::new();
    for (_, last) in leavers {
        let count = sharing.entry(last.bytes).or_insert(0);
        *count = count.saturating_add(1);
    }
    sharing
        .into_iter()
        .find(|(_, count)| count.saturating_mul(2) > leavers.len())
        .map_or(Outcome::NotMeasured(Unmeasured::NoGoodbye), |(size, _)| {
            Outcome::Measured {
                quantity: MeasuredValue::Bytes(u64::from(size)),
                count: leavers.len(),
                evidence: Evidence::AfterSilence,
            }
        })
}

fn sends_before_answer(all_series: &[Series]) -> Outcome {
    let before: Vec<u64> = all_series
        .iter()
        .filter(|series| !series.is_company())
        .filter(|series| {
            series
                .packets
                .iter()
                .any(|packet| packet.direction == Direction::Received)
        })
        .map(|series| {
            u64::try_from(
                series
                    .packets
                    .iter()
                    .take_while(|packet| packet.direction == Direction::Sent)
                    .count(),
            )
            .unwrap_or(u64::MAX)
        })
        .filter(|sends| *sends > 0)
        .collect();
    before
        .iter()
        .max()
        .map_or(Outcome::NotMeasured(Unmeasured::NoAnswer), |most| {
            Outcome::Measured {
                quantity: MeasuredValue::Packets(*most),
                count: before.len(),
                evidence: Evidence::Answers,
            }
        })
}

fn after_longest_silence(series: &Series) -> Option<&Packet> {
    let packets = &series.packets;
    let (after, _) = packets
        .iter()
        .zip(packets.iter().skip(1))
        .enumerate()
        .filter(|(_, (first, second))| first.run == second.run)
        .map(|(index, (first, second))| {
            (
                index.saturating_add(1),
                second.time.saturating_sub(first.time),
            )
        })
        .max_by_key(|(_, gap)| *gap)?;
    let mut sent = packets
        .get(after..)?
        .iter()
        .filter(|packet| packet.direction == Direction::Sent);
    match (sent.next(), sent.next()) {
        (Some(only), None) => Some(only),
        _ => None,
    }
}

fn measured(longest: &Longest, sample: Sample, source: Source) -> Outcome {
    match longest.microseconds {
        Some(longest_microseconds) => Outcome::Measured {
            quantity: MeasuredValue::Microseconds(Microseconds::of(longest_microseconds)),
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
