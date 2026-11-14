use super::report::{MeasuredValue, Outcome, how};
use super::timeline::{Activity, Span, Timeline, is_in_play, segments};
use crate::analysis::{Facts, Owner, Packet, Series};
use crate::datagram::Direction;
use crate::session::Measurement;

impl Series {
    fn is_player(&self, least_each_way: u64) -> bool {
        self.owner == Owner::Unlisted
            && [Direction::Sent, Direction::Received]
                .iter()
                .all(|direction| {
                    self.packets
                        .iter()
                        .filter(|packet| packet.direction == *direction)
                        .count() as u64
                        >= least_each_way
                })
    }

    fn is_company(&self) -> bool {
        self.owner != Owner::Unlisted
    }
}

fn pairs(packets: &[&Packet]) -> impl Iterator<Item = (u64, u64)> {
    packets
        .iter()
        .zip(packets.iter().skip(1))
        .filter(|(first, second)| first.run == second.run)
        .map(|(first, second)| (first.time, second.time))
}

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
            self.count += 1;
            self.value = Some(
                self.value
                    .map_or(candidate, |longest| longest.max(candidate)),
            );
        }
        if self.count > before {
            self.sources += 1;
        }
    }
}

fn measured(
    longest: &Longest,
    unit: impl Fn(u64) -> MeasuredValue,
    what: &str,
    sources: &str,
) -> Outcome {
    match longest.value {
        Some(longest_value) => Outcome::Measured {
            value: unit(longest_value),
            count: longest.count,
            counted: format!("{what} of {} {sources}", longest.sources),
        },
        None => Outcome::NotMeasured(format!("the recording has no {what} to measure")),
    }
}

impl Facts {
    #[must_use]
    pub fn measure(&self) -> Vec<(Measurement, Outcome)> {
        let timeline = Timeline {
            segments: segments(&self.notes),
        };
        let quiet = self.silences(|first, second| {
            timeline.run(first) == timeline.run(second)
                && timeline.is_activity(first, Activity::Playing)
        });
        let left = self.silences(|first, second| {
            let (from, to) = (timeline.segment(first), timeline.segment(second));
            from.zip(to).is_some_and(|(from, to)| {
                from.region == to.region && is_in_play(from.activity) && is_in_play(to.activity)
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
        Measurement::ALL
            .into_iter()
            .map(|name| {
                let outcome = match name {
                    Measurement::QuietAfter => {
                        measured(&quiet, MeasuredValue::Microseconds, "gaps", "players")
                    }
                    Measurement::LeftAfter => {
                        measured(&left, MeasuredValue::Microseconds, "gaps", "players")
                    }
                    Measurement::PacketsToShow => packets_to_show.clone(),
                    Measurement::StreamGap => measured(
                        &stream_gap,
                        MeasuredValue::Microseconds,
                        "gaps",
                        "relay streams",
                    ),
                    Measurement::StreamLasts => stream_lasts.clone(),
                    Measurement::TogetherWithin => measured(
                        &within,
                        MeasuredValue::Microseconds,
                        "silent peers",
                        "joins",
                    ),
                    Measurement::TogetherCount => together.clone(),
                    Measurement::VoiceSmallest => voice.0.clone(),
                    Measurement::VoiceLargest => voice.1.clone(),
                    Measurement::RelayingAbove => Outcome::NotMeasured(how(name).to_owned()),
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
            .filter(|series| series.owner == Owner::Unlisted)
            .filter_map(|series| {
                let at_home = |direction| {
                    series
                        .packets
                        .iter()
                        .filter(|packet| {
                            packet.direction == direction
                                && timeline.is_activity(packet.time, Activity::Home)
                        })
                        .count() as u64
                };
                let (sent, received) = (at_home(Direction::Sent), at_home(Direction::Received));
                (sent + received > 0).then_some(sent.min(received))
            })
            .collect();
        scarcer.iter().max().map_or_else(
            || Outcome::NotMeasured("the recording has no unlisted address at home".to_owned()),
            |most| Outcome::Measured {
                value: MeasuredValue::Packets(most + 1),
                count: scarcer.len(),
                counted: "unlisted addresses at home".to_owned(),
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
        let Some(stream_gap) = stream_gap else {
            return Outcome::NotMeasured("Stream gap was not measured".to_owned());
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
                    && second.time.saturating_sub(first.time) <= stream_gap;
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
            "burst lengths",
            "company addresses",
        )
    }

    fn relay_start(&self, timeline: &Timeline, playing: Span) -> Option<u64> {
        self.relay(timeline, playing.number).and_then(|relay| {
            relay
                .packets
                .iter()
                .find(|packet| timeline.run(packet.time) == Some(playing.number))
                .map(|packet| packet.time)
        })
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
        let mut joins = 0;
        for window in join_windows(timeline) {
            let Some(at) = self.relay_start(timeline, window.playing) else {
                continue;
            };
            let distances = self.silent_players(timeline, &window, at, least_each_way);
            if !distances.is_empty() {
                joins += 1;
                let count = distances.len() as u64;
                fewest = Some(fewest.map_or(count, |fewest| fewest.min(count)));
                within.add_all(distances.into_iter());
            }
        }
        let together = fewest.map_or_else(
            || {
                Outcome::NotMeasured(
                    "the recording has no join whose playing stretch had a relay".to_owned(),
                )
            },
            |fewest| Outcome::Measured {
                value: MeasuredValue::Peers(fewest),
                count: joins,
                counted: "joins".to_owned(),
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
            .filter(|series| series.owner == Owner::PartyHost)
            .map(|series| (series.packets.iter().filter(is_voice).count(), series))
            .filter(|(count, _)| *count > 0)
            .max_by_key(|(count, _)| *count);
        let Some((count, host)) = host else {
            let why = "the recording has no party chat at home".to_owned();
            return (Outcome::NotMeasured(why.clone()), Outcome::NotMeasured(why));
        };
        let sizes = || {
            host.packets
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
            counted: "packets of party chat".to_owned(),
        };
        (outcome(smallest), outcome(largest))
    }
}

struct JoinWindow {
    join: Span,
    playing: Span,
    next_session: Option<u64>,
}

fn join_windows(timeline: &Timeline) -> Vec<JoinWindow> {
    let runs = timeline.runs();
    let mut windows = Vec::new();
    for (position, join) in runs
        .iter()
        .enumerate()
        .filter(|(_, run)| run.activity == Some(Activity::Joining))
    {
        let after = runs.iter().skip(position + 1);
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
