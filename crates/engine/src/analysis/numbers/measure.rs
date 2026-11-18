use std::fmt::Write as _;

use super::report::{Evidence, MeasuredValue, Outcome, Prose, Sample, Source, Unmeasured};
use super::timeline::{Activity, Span, Timeline, is_in_play, segments};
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
        let quiet = self.silences(|first, second| {
            timeline.run(first) == timeline.run(second)
                && timeline.is_activity(first, Activity::Playing)
        });
        let left = self.silences(|first, second| {
            let (from, to) = (timeline.segment(first), timeline.segment(second));
            from.zip(to).is_some_and(|(from_segment, to_segment)| {
                from_segment.region == to_segment.region
                    && is_in_play(from_segment.activity)
                    && is_in_play(to_segment.activity)
            })
        });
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
        let (within, together) = self.together(&timeline, least_each_way);
        let voice = self.voice(&timeline);
        Measurement::VARIANTS
            .iter()
            .copied()
            .map(|name| {
                let outcome = match name {
                    Measurement::QuietAfter => measured(
                        &quiet,
                        MeasuredValue::Microseconds,
                        Sample::Gaps,
                        Source::Players,
                    ),
                    Measurement::LeftAfter => measured(
                        &left,
                        MeasuredValue::Microseconds,
                        Sample::Gaps,
                        Source::Players,
                    ),
                    Measurement::PacketsToShow => packets_to_show,
                    Measurement::StreamGap => measured(
                        &stream_gap,
                        MeasuredValue::Microseconds,
                        Sample::Gaps,
                        Source::RelayStreams,
                    ),
                    Measurement::StreamLasts => stream_lasts,
                    Measurement::TogetherWithin => measured(
                        &within,
                        MeasuredValue::Microseconds,
                        Sample::SilentPeers,
                        Source::Joins,
                    ),
                    Measurement::TogetherCount => together,
                    Measurement::VoiceSmallest => voice.0,
                    Measurement::VoiceLargest => voice.1,
                    Measurement::RelayingAbove => Outcome::NotMeasured(Unmeasured::NoRelaySign),
                };
                (name, outcome)
            })
            .collect()
    }

    fn silences(&self, is_same: impl Fn(u64, u64) -> bool) -> Longest {
        let mut longest = Longest::new();
        for series in self.series.iter().filter(|series| series.is_player(1)) {
            let received: Vec<&Packet> = series
                .packets
                .iter()
                .filter(|packet| packet.direction == Direction::Received)
                .collect();
            longest.add_all(
                pairs(&received)
                    .filter(|(first, second)| is_same(*first, *second))
                    .map(|(first, second)| second.saturating_sub(first)),
            );
        }
        longest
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

    fn relay_start(&self, timeline: &Timeline, playing: Span) -> Option<u64> {
        let relay = self.relay(timeline, playing.number)?;
        relay
            .packets
            .iter()
            .find(|packet| timeline.run(packet.time) == Some(playing.number))
            .map(|packet| packet.time)
    }

    fn silent_players(
        &self,
        timeline: &Timeline,
        window: &JoinWindow,
        relay_start: u64,
        least_each_way: Option<u64>,
    ) -> Vec<u64> {
        self.series
            .iter()
            .filter(|series| series.is_player(least_each_way.unwrap_or(1)))
            .filter_map(|series| {
                let last = series
                    .packets
                    .iter()
                    .filter(|packet| timeline.run(packet.time) == Some(window.join.number))
                    .map(|packet| packet.time)
                    .max()?;
                let is_silent = !series.packets.iter().any(|packet| {
                    window.join.end.is_none_or(|end| packet.time >= end)
                        && window.next_session.is_none_or(|next| packet.time < next)
                });
                is_silent.then(|| last.abs_diff(relay_start))
            })
            .collect()
    }

    fn together(&self, timeline: &Timeline, least_each_way: Option<u64>) -> (Longest, Outcome) {
        let mut within = Longest::new();
        let mut fewest: Option<u64> = None;
        let mut joins = 0_usize;
        for window in join_windows(timeline) {
            let Some(at) = self.relay_start(timeline, window.playing) else {
                continue;
            };
            let distances = self.silent_players(timeline, &window, at, least_each_way);
            if !distances.is_empty() {
                joins = joins.saturating_add(1);
                let count = u64::try_from(distances.len()).unwrap_or(u64::MAX);
                fewest = Some(fewest.map_or(count, |present_fewest| present_fewest.min(count)));
                within.add_all(distances.into_iter());
            }
        }
        let together = fewest.map_or_else(
            || Outcome::NotMeasured(Unmeasured::NoRelayedJoin),
            |present_fewest| Outcome::Measured {
                value: MeasuredValue::Peers(present_fewest),
                count: joins,
                evidence: Evidence::Joins,
            },
        );
        (within, together)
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

struct JoinWindow {
    join: Span,
    playing: Span,
    next_session: Option<u64>,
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

fn join_windows(timeline: &Timeline) -> Vec<JoinWindow> {
    let runs = timeline.runs();
    let mut windows = Vec::new();
    for (position, join) in runs
        .iter()
        .enumerate()
        .filter(|(_, run)| run.activity == Some(Activity::Joining))
    {
        let after = runs.iter().skip(position.saturating_add(1));
        let next_session = after
            .clone()
            .find(|run| matches!(run.activity, Some(Activity::Home | Activity::Joining)))
            .map(|run| run.start);
        let Some(playing) = after
            .take_while(|run| next_session.is_none_or(|next| run.start < next))
            .find(|run| run.activity == Some(Activity::Playing))
        else {
            continue;
        };
        windows.push(JoinWindow {
            join: *join,
            playing: *playing,
            next_session,
        });
    }
    windows
}
