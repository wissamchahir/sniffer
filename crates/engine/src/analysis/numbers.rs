use std::fmt::{self, Write as _};

use super::{Facts, Owner, Packet, Series};
use crate::datagram::Direction;
use crate::microseconds::Microseconds;
use crate::recording::Marker;
use crate::session::Number;
use crate::session::numbers::{
    BYTES_SUFFIX, EVIDENCE_SEPARATOR, FROM_PREFIX, HEADING, ITEM_PREFIX, NOT_MEASURED,
    PACKETS_SUFFIX, PEERS_SUFFIX, RECORDING, SECONDS_SUFFIX, VALUE_SEPARATOR,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activity {
    Home,
    Joining,
    Playing,
    Idle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Segment {
    start: u64,
    activity: Option<Activity>,
    is_party_on: bool,
    region: usize,
    run: usize,
}

fn how<'text>(number: Number) -> &'text str {
    match number {
        Number::QuietAfter => {
            "the longest gap between two packets received from one unlisted address that went both ways, both inside one playing stretch"
        }
        Number::LeftAfter => {
            "the longest gap between two packets received from one unlisted address that went both ways, both inside one run of playing and idle stretches"
        }
        Number::PacketsToShow => {
            "one more than the most packets, in its scarcer direction, that an unlisted address exchanged with the console while at home"
        }
        Number::StreamGap => {
            "the longest gap both ways in the stream of the company address with the most packets in each playing stretch"
        }
        Number::StreamLasts => {
            "the longest burst of a company address at home with party chat off, its packets never further apart than Stream gap"
        }
        Number::TogetherWithin => {
            "the largest distance between the last packet received in a joining stretch from an unlisted address that then went silent and the first packet of the next playing stretch's relay"
        }
        Number::TogetherCount => {
            "the fewest unlisted addresses that went silent after one joining stretch whose playing stretch had a relay"
        }
        Number::VoiceSmallest => {
            "the smallest packet of the Sony or Microsoft address with the most packets at home with party chat on"
        }
        Number::VoiceLargest => {
            "the largest packet of the Sony or Microsoft address with the most packets at home with party chat on"
        }
        Number::RelayingAbove => "nothing at the console tells which player relays others",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeasuredValue {
    Seconds(u64),
    Packets(u64),
    Peers(u64),
    Bytes(u64),
}

impl fmt::Display for MeasuredValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Seconds(microseconds) => {
                write!(
                    formatter,
                    "{}{SECONDS_SUFFIX}",
                    Microseconds::of(*microseconds)
                )
            }
            Self::Packets(count) => write!(formatter, "{count}{PACKETS_SUFFIX}"),
            Self::Peers(count) => write!(formatter, "{count}{PEERS_SUFFIX}"),
            Self::Bytes(count) => write!(formatter, "{count}{BYTES_SUFFIX}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Measured {
        value: MeasuredValue,
        count: usize,
        counted: String,
    },
    NotMeasured(String),
}

fn segments(notes: &[(u64, String)]) -> Vec<Segment> {
    let mut notes: Vec<_> = notes.iter().collect();
    notes.sort_by_key(|(time, _)| *time);
    let mut current = Segment {
        start: 0,
        activity: None,
        is_party_on: false,
        region: 0,
        run: 0,
    };
    let mut segments = vec![current];
    for (time, note) in notes {
        let previous = current;
        match Marker::named(note) {
            Some(Marker::Home) => current.activity = Some(Activity::Home),
            Some(Marker::Joining) => current.activity = Some(Activity::Joining),
            Some(Marker::Playing) => current.activity = Some(Activity::Playing),
            Some(Marker::Idle) => current.activity = Some(Activity::Idle),
            Some(Marker::PartyOn) => current.is_party_on = true,
            Some(Marker::PartyOff) => current.is_party_on = false,
            None => continue,
        }
        current.start = *time;
        if !(is_in_play(previous.activity) && is_in_play(current.activity)) {
            current.region += 1;
        }
        if previous.activity != current.activity {
            current.run += 1;
        }
        segments.push(current);
    }
    segments
}

fn is_in_play(activity: Option<Activity>) -> bool {
    matches!(activity, Some(Activity::Playing | Activity::Idle))
}

struct Timeline {
    segments: Vec<Segment>,
}

impl Timeline {
    fn segment(&self, time: u64) -> Option<&Segment> {
        self.segments.get(
            self.segments
                .partition_point(|segment| segment.start <= time)
                .saturating_sub(1),
        )
    }

    fn run(&self, time: u64) -> Option<usize> {
        self.segment(time).map(|segment| segment.run)
    }

    fn runs(&self) -> Vec<Span> {
        let mut runs: Vec<Span> = Vec::new();
        for segment in &self.segments {
            match runs.last_mut() {
                Some(last) if last.number == segment.run => {}
                _ => {
                    if let Some(last) = runs.last_mut() {
                        last.end = segment.start;
                    }
                    runs.push(Span {
                        number: segment.run,
                        activity: segment.activity,
                        start: segment.start,
                        end: u64::MAX,
                    });
                }
            }
        }
        runs
    }

    fn is(&self, time: u64, activity: Activity) -> bool {
        self.segment(time)
            .is_some_and(|segment| segment.activity == Some(activity))
    }
}

#[derive(Clone, Copy)]
struct Span {
    number: usize,
    activity: Option<Activity>,
    start: u64,
    end: u64,
}

fn is_player(series: &Series) -> bool {
    series.owner == Owner::Unlisted
        && [Direction::Sent, Direction::Received]
            .iter()
            .all(|direction| {
                series
                    .packets
                    .iter()
                    .any(|packet| packet.direction == *direction)
            })
}

fn is_company(series: &Series) -> bool {
    series.owner != Owner::Unlisted
}

fn pairs(packets: &[&Packet]) -> impl Iterator<Item = (u64, u64)> {
    packets
        .iter()
        .zip(packets.iter().skip(1))
        .filter(|(first, second)| first.stretch == second.stretch)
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

fn silences(facts: &Facts, is_same: impl Fn(u64, u64) -> bool) -> Longest {
    let mut longest = Longest::new();
    for series in facts.series.iter().filter(|series| is_player(series)) {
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

fn relay<'facts>(facts: &'facts Facts, timeline: &Timeline, run: usize) -> Option<&'facts Series> {
    facts
        .series
        .iter()
        .filter(|series| is_company(series))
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

#[must_use]
pub fn measure(facts: &Facts) -> Vec<(Number, Outcome)> {
    let timeline = Timeline {
        segments: segments(&facts.notes),
    };
    let quiet = silences(facts, |first, second| {
        timeline.run(first) == timeline.run(second) && timeline.is(first, Activity::Playing)
    });
    let left = silences(facts, |first, second| {
        let (from, to) = (timeline.segment(first), timeline.segment(second));
        from.zip(to).is_some_and(|(from, to)| {
            from.region == to.region && is_in_play(from.activity) && is_in_play(to.activity)
        })
    });
    let stream_gap = stream_gap(facts, &timeline);
    let stream_lasts = stream_lasts(facts, &timeline, stream_gap.value);
    let (within, together) = together(facts, &timeline);
    let voice = voice(facts, &timeline);
    Number::ALL
        .into_iter()
        .map(|name| {
            let outcome = match name {
                Number::QuietAfter => measured(&quiet, MeasuredValue::Seconds, "gaps", "players"),
                Number::LeftAfter => measured(&left, MeasuredValue::Seconds, "gaps", "players"),
                Number::PacketsToShow => packets_to_show(facts, &timeline),
                Number::StreamGap => {
                    measured(&stream_gap, MeasuredValue::Seconds, "gaps", "relay streams")
                }
                Number::StreamLasts => stream_lasts.clone(),
                Number::TogetherWithin => {
                    measured(&within, MeasuredValue::Seconds, "silent peers", "joins")
                }
                Number::TogetherCount => together.clone(),
                Number::VoiceSmallest => voice.0.clone(),
                Number::VoiceLargest => voice.1.clone(),
                Number::RelayingAbove => Outcome::NotMeasured(how(name).to_owned()),
            };
            (name, outcome)
        })
        .collect()
}

fn packets_to_show(facts: &Facts, timeline: &Timeline) -> Outcome {
    let scarcer: Vec<u64> = facts
        .series
        .iter()
        .filter(|series| series.owner == Owner::Unlisted)
        .filter_map(|series| {
            let at_home = |direction| {
                series
                    .packets
                    .iter()
                    .filter(|packet| {
                        packet.direction == direction && timeline.is(packet.time, Activity::Home)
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

fn stream_gap(facts: &Facts, timeline: &Timeline) -> Longest {
    let mut longest = Longest::new();
    for run in timeline
        .runs()
        .into_iter()
        .filter(|run| run.activity == Some(Activity::Playing))
    {
        if let Some(relay) = relay(facts, timeline, run.number) {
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

fn stream_lasts(facts: &Facts, timeline: &Timeline, stream_gap: Option<u64>) -> Outcome {
    let Some(stream_gap) = stream_gap else {
        return Outcome::NotMeasured("Stream gap was not measured".to_owned());
    };
    let mut longest = Longest::new();
    for series in facts.series.iter().filter(|series| is_company(series)) {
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
            let is_steady = first.stretch == second.stretch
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
        MeasuredValue::Seconds,
        "burst lengths",
        "company addresses",
    )
}

fn together(facts: &Facts, timeline: &Timeline) -> (Longest, Outcome) {
    let mut within = Longest::new();
    let mut fewest: Option<u64> = None;
    let mut joins = 0;
    let runs = timeline.runs();
    for (position, join) in runs
        .iter()
        .enumerate()
        .filter(|(_, run)| run.activity == Some(Activity::Joining))
    {
        let after = runs.iter().skip(position + 1);
        let next_session = after
            .clone()
            .find(|run| matches!(run.activity, Some(Activity::Home | Activity::Joining)))
            .map_or(u64::MAX, |run| run.start);
        let Some(playing) = after
            .take_while(|run| run.start < next_session)
            .find(|run| run.activity == Some(Activity::Playing))
        else {
            continue;
        };
        let Some(relay_start) = relay(facts, timeline, playing.number).and_then(|relay| {
            relay
                .packets
                .iter()
                .find(|packet| timeline.run(packet.time) == Some(playing.number))
                .map(|packet| packet.time)
        }) else {
            continue;
        };
        let distances: Vec<u64> = facts
            .series
            .iter()
            .filter(|series| series.owner == Owner::Unlisted)
            .filter_map(|series| {
                let last = series
                    .packets
                    .iter()
                    .filter(|packet| {
                        packet.direction == Direction::Received
                            && timeline.run(packet.time) == Some(join.number)
                    })
                    .map(|packet| packet.time)
                    .max()?;
                let is_silent = !series.packets.iter().any(|packet| {
                    packet.direction == Direction::Received
                        && packet.time >= join.end
                        && packet.time < next_session
                });
                is_silent.then(|| last.abs_diff(relay_start))
            })
            .collect();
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

fn voice(facts: &Facts, timeline: &Timeline) -> (Outcome, Outcome) {
    let is_voice = |packet: &&Packet| {
        timeline
            .segment(packet.time)
            .is_some_and(|segment| segment.is_party_on && segment.activity == Some(Activity::Home))
    };
    let host = facts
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

fn public_name(name: &str) -> &str {
    let has_ipv4 = name
        .split(|character: char| !(character.is_ascii_digit() || character == '.'))
        .any(|part| part.trim_matches('.').parse::<std::net::Ipv4Addr>().is_ok());
    let has_ipv6 = name
        .split(|character: char| {
            !(character.is_ascii_hexdigit() || character == ':' || character == '.')
        })
        .any(|part| part.trim_matches('.').parse::<std::net::Ipv6Addr>().is_ok());
    if has_ipv4 || has_ipv6 || name.chars().any(char::is_control) || name.trim().is_empty() {
        "the recording"
    } else {
        name
    }
}

#[must_use]
pub fn section(facts: &Facts) -> String {
    let mut text = String::new();
    let _ = writeln!(
        text,
        "{HEADING}\n\n{ITEM_PREFIX}{RECORDING}{VALUE_SEPARATOR}{}{EVIDENCE_SEPARATOR}{}{SECONDS_SUFFIX}{EVIDENCE_SEPARATOR}{}{PACKETS_SUFFIX}",
        public_name(&facts.name),
        Microseconds::of(facts.observed),
        facts.packets
    );
    for (name, outcome) in measure(facts) {
        let _ = match outcome {
            Outcome::Measured {
                value: measured,
                count,
                counted,
            } => writeln!(
                text,
                "{ITEM_PREFIX}{name}{VALUE_SEPARATOR}{measured}{EVIDENCE_SEPARATOR}{FROM_PREFIX}{count} {counted}{EVIDENCE_SEPARATOR}{}",
                how(name)
            ),
            Outcome::NotMeasured(why) => {
                writeln!(
                    text,
                    "{ITEM_PREFIX}{name}{VALUE_SEPARATOR}{NOT_MEASURED}{why}"
                )
            }
        };
    }
    text
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use super::{MeasuredValue, Outcome, measure, section};
    use crate::analysis::tests::{PLAYER, RELAY, VOICE, facts, line, packet, recording};
    use crate::session::Number;
    use crate::session::Numbers;

    const STRAY: Ipv4Addr = Ipv4Addr::new(5, 5, 5, 5);
    const LONE: Ipv4Addr = Ipv4Addr::new(6, 6, 6, 6);
    const SILENT: Ipv4Addr = Ipv4Addr::new(7, 7, 7, 7);
    const FIRST: Ipv4Addr = Ipv4Addr::new(81, 2, 0, 1);
    const SECOND: Ipv4Addr = Ipv4Addr::new(81, 2, 0, 2);

    fn evening() -> String {
        recording(&[
            line(0, "started 1 mobile-hotspot 192.168.137.0/24 {3C5D6B5A}"),
            line(1000, "note home"),
            packet(1100, "received", STRAY, 60),
            packet(1250, "sent", STRAY, 60),
            packet(1200, "received", STRAY, 60),
            packet(1300, "received", STRAY, 60),
            packet(1400, "received", LONE, 60),
            packet(2000, "sent", RELAY, 80),
            packet(2100, "received", RELAY, 80),
            packet(2200, "sent", RELAY, 80),
            packet(2900, "received", RELAY, 80),
            line(3000, "note party on"),
            packet(3100, "sent", VOICE, 120),
            packet(3120, "received", VOICE, 160),
            packet(3140, "sent", VOICE, 140),
            line(3500, "note party off"),
            line(4000, "note joining"),
            packet(4100, "sent", FIRST, 90),
            packet(4100, "sent", PLAYER, 90),
            packet(4150, "sent", SECOND, 90),
            packet(4200, "received", FIRST, 90),
            packet(4250, "received", SECOND, 90),
            packet(4300, "received", FIRST, 90),
            packet(4400, "received", PLAYER, 90),
            packet(4900, "received", RELAY, 200),
            line(5000, "note playing"),
            packet(5100, "sent", RELAY, 200),
            packet(5200, "received", PLAYER, 90),
            packet(5300, "received", RELAY, 200),
            packet(5600, "sent", RELAY, 200),
            packet(5700, "received", PLAYER, 90),
            packet(6000, "received", PLAYER, 90),
            line(6500, "note idle"),
            packet(7000, "received", PLAYER, 90),
            line(8000, "note playing"),
            packet(8100, "received", PLAYER, 90),
            line(8500, "note friend left"),
            line(9000, "note home"),
            line(10_000, "closed 1"),
            line(10_000, "ended"),
        ])
    }

    fn outcome(name: Number) -> Outcome {
        measure(&facts(&evening()))
            .into_iter()
            .find(|(measured, _)| *measured == name)
            .map(|(_, outcome)| outcome)
            .expect("every name is measured")
    }

    fn value(name: Number) -> Option<(MeasuredValue, usize, String)> {
        match outcome(name) {
            Outcome::Measured {
                value,
                count,
                counted,
            } => Some((value, count, counted)),
            Outcome::NotMeasured(_) => None,
        }
    }

    #[test]
    fn measures_each_number_inside_the_stretches_the_notes_mark() {
        let expected = [
            (
                Number::QuietAfter,
                MeasuredValue::Seconds(500_000),
                2,
                "gaps of 1 players",
            ),
            (
                Number::LeftAfter,
                MeasuredValue::Seconds(1_100_000),
                4,
                "gaps of 1 players",
            ),
            (
                Number::PacketsToShow,
                MeasuredValue::Packets(2),
                2,
                "unlisted addresses at home",
            ),
            (
                Number::StreamGap,
                MeasuredValue::Seconds(300_000),
                2,
                "gaps of 1 relay streams",
            ),
            (
                Number::StreamLasts,
                MeasuredValue::Seconds(200_000),
                2,
                "burst lengths of 1 company addresses",
            ),
            (
                Number::TogetherWithin,
                MeasuredValue::Seconds(850_000),
                2,
                "silent peers of 1 joins",
            ),
            (Number::TogetherCount, MeasuredValue::Peers(2), 1, "joins"),
            (
                Number::VoiceSmallest,
                MeasuredValue::Bytes(120),
                3,
                "packets of party chat",
            ),
            (
                Number::VoiceLargest,
                MeasuredValue::Bytes(160),
                3,
                "packets of party chat",
            ),
        ];
        for (name, measured, count, counted) in expected {
            assert_eq!(
                value(name),
                Some((measured, count, counted.to_owned())),
                "{name}"
            );
        }
        assert_eq!(value(Number::RelayingAbove), None);
    }

    #[test]
    fn writes_the_section_the_session_model_reads() {
        let section = section(&facts(&evening()));
        assert!(section.starts_with(
            "## Session numbers\n\n- Recording: test.recording, 10.000000 s, 28 packets\n- Quiet after: 0.500000 s, from 2 gaps of 1 players, the longest gap"
        ), "{section}");
        assert!(section.contains("\n- Together count: 2 peers, from 1 joins, "));
        assert!(section.contains("\n- Voice smallest: 120 bytes, from 3 packets of party chat, "));
        assert!(
            section.contains("\n- Packets to show: 2 packets, from 2 unlisted addresses at home, ")
        );
        assert!(section.ends_with(
            "\n- Relaying above: not measured, nothing at the console tells which player relays others\n"
        ));
        assert_eq!(section.lines().count(), 13);
        for address in [PLAYER, RELAY, VOICE, STRAY, LONE, FIRST, SECOND] {
            assert!(!section.contains(&address.to_string()), "{address}");
        }
        let numbers = Numbers::read(&section).expect("the session model reads the section");
        assert_eq!(numbers.recording().length, Duration::from_secs(10));
        assert_eq!(numbers.recording().packets, 28);
        for (number, measured, microseconds, samples) in [
            (Number::QuietAfter, numbers.quiet_after(), 500_000, 2),
            (Number::LeftAfter, numbers.left_after(), 1_100_000, 4),
            (Number::StreamGap, numbers.stream_gap(), 300_000, 2),
            (Number::StreamLasts, numbers.stream_lasts(), 200_000, 2),
            (
                Number::TogetherWithin,
                numbers.together_within(),
                850_000,
                2,
            ),
        ] {
            assert_eq!(
                (measured.amount(), measured.samples()),
                (Duration::from_micros(microseconds), samples),
                "{number}"
            );
        }
        for (number, measured, amount, samples) in [
            (Number::PacketsToShow, numbers.packets_to_show(), 2, 2),
            (Number::TogetherCount, numbers.together_count(), 2, 1),
        ] {
            assert_eq!(
                (measured.amount(), measured.samples()),
                (amount, samples),
                "{number}"
            );
        }
        let voice = numbers.voice().expect("the recording measured party chat");
        assert_eq!(
            (
                (voice.smallest.amount(), voice.smallest.samples()),
                (voice.largest.amount(), voice.largest.samples())
            ),
            ((120, 3), (160, 3))
        );
        assert_eq!(numbers.relaying_above(), None);
    }

    #[test]
    fn reads_back_a_section_for_a_recording_with_no_time_or_packet() {
        let mut empty = facts(&evening());
        empty.observed = 0;
        empty.packets = 0;
        let section = section(&empty);
        assert!(
            section.starts_with(
                "## Session numbers\n\n- Recording: test.recording, 0.000000 s, 0 packets\n"
            ),
            "{section}"
        );
        let numbers = Numbers::read(&section).expect("a zero recording reads back");
        assert_eq!(numbers.recording().length, Duration::ZERO);
        assert_eq!(numbers.recording().packets, 0);
    }

    #[test]
    fn says_why_a_recording_without_markers_measures_nothing() {
        let text = recording(&[
            line(0, "started 1 this-pc 192.168.1.0/24 {8EAF1B11}"),
            packet(100, "sent", PLAYER, 48),
            packet(200, "received", PLAYER, 48),
            packet(300, "received", RELAY, 48),
            packet(400, "received", VOICE, 48),
            line(1000, "closed 1"),
        ]);
        let section = section(&facts(&text));
        for expected in [
            "- Quiet after: not measured, the recording has no gaps to measure\n",
            "- Packets to show: not measured, the recording has no unlisted address at home\n",
            "- Stream lasts: not measured, Stream gap was not measured\n",
            "- Together count: not measured, the recording has no join whose playing stretch had a relay\n",
            "- Voice largest: not measured, the recording has no party chat at home\n",
        ] {
            assert!(section.contains(expected), "{expected}\n{section}");
        }
    }

    #[test]
    fn keeps_a_join_whole_when_party_chat_starts_inside_it() {
        let evening = evening().replace(
            "1793999004.400000 received",
            "1793999004.350000 note party on\n1793999004.400000 received",
        );
        assert!(evening.contains("note party on\n1793999004.4"));
        let measured = measure(&facts(&evening));
        assert!(measured.contains(&(
            Number::TogetherCount,
            Outcome::Measured {
                value: MeasuredValue::Peers(2),
                count: 1,
                counted: "joins".to_owned()
            }
        )));
    }

    #[test]
    fn takes_the_relay_packet_from_the_playing_stretch_and_counts_a_peer_that_sent_before_the_join()
    {
        let evening = inserted(
            4000,
            "note joining",
            &format!(
                "{}{}",
                packet(3900, "sent", SILENT, 90),
                packet(4400, "received", SILENT, 90)
            ),
        );
        assert_eq!(
            found(&evening, Number::TogetherWithin),
            Outcome::Measured {
                value: MeasuredValue::Seconds(850_000),
                count: 3,
                counted: "silent peers of 1 joins".to_owned()
            }
        );
        assert_eq!(
            found(&evening, Number::TogetherCount),
            Outcome::Measured {
                value: MeasuredValue::Peers(3),
                count: 1,
                counted: "joins".to_owned()
            }
        );
    }

    #[test]
    fn names_the_recording_only_when_its_name_holds_no_address() {
        let mut named = facts(&evening());
        for (name, shown) in [
            ("81.2.0.1.recording", "the recording"),
            ("lobby-81.2.0.1", "the recording"),
            ("2001:db8::1.recording", "the recording"),
            ("lobby-2001:4860:4860::8888", "the recording"),
            ("lobby\n- Quiet after: 1 s", "the recording"),
            ("", "the recording"),
            ("   ", "the recording"),
            ("ps5-evening-1.recording", "ps5-evening-1.recording"),
        ] {
            name.clone_into(&mut named.name);
            assert!(
                section(&named)
                    .starts_with(&format!("## Session numbers\n\n- Recording: {shown}, ")),
                "{name}"
            );
        }
    }

    #[test]
    fn measures_no_join_without_a_playing_stretch_and_its_relay() {
        let text = recording(&[
            line(0, "started 1 mobile-hotspot 192.168.137.0/24 {3C5D6B5A}"),
            line(1000, "note joining"),
            packet(1100, "sent", FIRST, 90),
            packet(1200, "received", FIRST, 90),
            line(2000, "note home"),
            line(3000, "note joining"),
            packet(3100, "sent", SECOND, 90),
            packet(3200, "received", SECOND, 90),
            line(4000, "note playing"),
            packet(4100, "received", RELAY, 90),
            packet(4200, "received", SECOND, 90),
            line(5000, "note joining"),
            packet(5100, "sent", FIRST, 90),
            packet(5200, "received", FIRST, 90),
            line(6000, "note playing"),
            packet(6100, "received", PLAYER, 90),
            line(6500, "note home"),
            packet(6600, "received", RELAY, 90),
            line(7000, "closed 1"),
        ]);
        let measured = measure(&facts(&text));
        assert!(
            measured
                .iter()
                .any(|(name, outcome)| *name == Number::TogetherCount
                    && matches!(outcome, Outcome::NotMeasured(_)))
        );
    }

    fn found(text: &str, name: Number) -> Outcome {
        measure(&facts(text))
            .into_iter()
            .find(|(measured, _)| *measured == name)
            .map(|(_, outcome)| outcome)
            .expect("every name is measured")
    }

    fn inserted(before: u64, rest: &str, added: &str) -> String {
        let at = line(before, rest);
        let evening = evening();
        assert!(evening.contains(&at), "{at}");
        evening.replace(&at, &format!("{added}{at}"))
    }

    #[test]
    fn keeps_a_playing_stretch_whole_when_party_chat_starts_inside_it() {
        let evening = inserted(6500, "note idle", &line(5400, "note party on"));
        assert_eq!(
            found(&evening, Number::StreamGap),
            Outcome::Measured {
                value: MeasuredValue::Seconds(300_000),
                count: 2,
                counted: "gaps of 1 relay streams".to_owned()
            }
        );
    }

    #[test]
    fn counts_only_players_who_talk_both_ways() {
        let text = recording(&[
            line(0, "started 1 mobile-hotspot 192.168.137.0/24 {3C5D6B5A}"),
            line(1000, "note playing"),
            packet(1100, "sent", PLAYER, 90),
            packet(1100, "sent", RELAY, 90),
            packet(1200, "received", PLAYER, 90),
            packet(1200, "received", RELAY, 90),
            packet(1200, "received", LONE, 90),
            packet(1400, "received", PLAYER, 90),
            packet(1900, "received", RELAY, 90),
            packet(2000, "received", LONE, 90),
            line(3000, "closed 1"),
        ]);
        assert_eq!(
            found(&text, Number::QuietAfter),
            Outcome::Measured {
                value: MeasuredValue::Seconds(200_000),
                count: 1,
                counted: "gaps of 1 players".to_owned()
            }
        );
    }

    #[test]
    fn measures_no_silence_across_a_return_home() {
        let text = recording(&[
            line(0, "started 1 mobile-hotspot 192.168.137.0/24 {3C5D6B5A}"),
            line(1000, "note playing"),
            packet(1100, "sent", PLAYER, 90),
            packet(1200, "received", PLAYER, 90),
            packet(1300, "received", PLAYER, 90),
            line(2000, "note home"),
            line(3000, "note playing"),
            packet(3500, "received", PLAYER, 90),
            line(4000, "closed 1"),
        ]);
        assert_eq!(
            found(&text, Number::LeftAfter),
            Outcome::Measured {
                value: MeasuredValue::Seconds(100_000),
                count: 1,
                counted: "gaps of 1 players".to_owned()
            }
        );
    }

    #[test]
    fn ends_party_chat_at_party_off() {
        let evening = inserted(4000, "note joining", &packet(3600, "received", VOICE, 40));
        assert_eq!(
            found(&evening, Number::VoiceSmallest),
            Outcome::Measured {
                value: MeasuredValue::Bytes(120),
                count: 3,
                counted: "packets of party chat".to_owned()
            }
        );
    }

    #[test]
    fn hears_nothing_at_the_moment_the_next_session_starts() {
        let evening = inserted(9000, "note home", &packet(9000, "received", FIRST, 90));
        assert_eq!(
            found(&evening, Number::TogetherCount),
            Outcome::Measured {
                value: MeasuredValue::Peers(2),
                count: 1,
                counted: "joins".to_owned()
            }
        );
    }
}
