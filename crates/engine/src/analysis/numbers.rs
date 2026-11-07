use std::fmt::{self, Write as _};

use super::{Facts, Owner, Packet, Series, seconds};
use crate::datagram::Direction;
use crate::recording::MARKERS;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Name {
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

impl Name {
    pub const ALL: [Self; 10] = [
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

    fn how(self) -> String {
        match self {
            Self::QuietAfter => "the longest gap between two packets received from one unlisted address that went both ways, both inside one playing stretch",
            Self::LeftAfter => "the longest gap between two packets received from one unlisted address that went both ways, both inside one run of playing and idle stretches",
            Self::PacketsToShow => "one more than the most packets, in its scarcer direction, that an unlisted address exchanged with the console while at home",
            Self::StreamGap => "the longest gap both ways in the stream of the company address with the most packets in each playing stretch",
            Self::StreamLasts => "the longest burst of a company address at home with party chat off, its packets never further apart than Stream gap",
            Self::TogetherWithin => "the largest distance between the last packet received in a joining stretch from an unlisted address that then went silent and the first packet of the next playing stretch's relay",
            Self::TogetherCount => "the fewest unlisted addresses that went silent after one joining stretch whose playing stretch had a relay",
            Self::VoiceSmallest => "the smallest packet of the Sony or Microsoft address with the most packets at home with party chat on",
            Self::VoiceLargest => "the largest packet of the Sony or Microsoft address with the most packets at home with party chat on",
            Self::RelayingAbove => "nothing at the console tells which player relays others",
        }
        .to_owned()
    }
}

impl fmt::Display for Name {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value {
    Seconds(u64),
    Packets(u64),
    Peers(u64),
    Bytes(u64),
}

impl fmt::Display for Value {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Seconds(microseconds) => write!(formatter, "{} s", seconds(*microseconds)),
            Self::Packets(count) => write!(formatter, "{count} packets"),
            Self::Peers(count) => write!(formatter, "{count} peers"),
            Self::Bytes(count) => write!(formatter, "{count} bytes"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Measured {
        value: Value,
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
        match MARKERS.iter().position(|marker| marker == note) {
            Some(0) => current.activity = Some(Activity::Home),
            Some(1) => current.activity = Some(Activity::Joining),
            Some(2) => current.activity = Some(Activity::Playing),
            Some(3) => current.activity = Some(Activity::Idle),
            Some(4) => current.is_party_on = true,
            Some(5) => current.is_party_on = false,
            _ => continue,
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

fn measured(longest: &Longest, unit: impl Fn(u64) -> Value, what: &str, sources: &str) -> Outcome {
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
pub fn measure(facts: &Facts) -> Vec<(Name, Outcome)> {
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
    Name::ALL
        .into_iter()
        .map(|name| {
            let outcome = match name {
                Name::QuietAfter => measured(&quiet, Value::Seconds, "gaps", "players"),
                Name::LeftAfter => measured(&left, Value::Seconds, "gaps", "players"),
                Name::PacketsToShow => packets_to_show(facts, &timeline),
                Name::StreamGap => measured(&stream_gap, Value::Seconds, "gaps", "relay streams"),
                Name::StreamLasts => stream_lasts.clone(),
                Name::TogetherWithin => measured(&within, Value::Seconds, "silent peers", "joins"),
                Name::TogetherCount => together.clone(),
                Name::VoiceSmallest => voice.0.clone(),
                Name::VoiceLargest => voice.1.clone(),
                Name::RelayingAbove => Outcome::NotMeasured(name.how()),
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
            value: Value::Packets(most + 1),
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
        Value::Seconds,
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
                .map(|packet| packet.time)
                .find(|time| *time >= join.start)
        }) else {
            continue;
        };
        let distances: Vec<u64> = facts
            .series
            .iter()
            .filter(|series| series.owner == Owner::Unlisted)
            .filter_map(|series| {
                let inside = |direction| {
                    series.packets.iter().filter(move |packet| {
                        packet.direction == direction
                            && timeline.run(packet.time) == Some(join.number)
                    })
                };
                let last = inside(Direction::Received)
                    .map(|packet| packet.time)
                    .max()?;
                inside(Direction::Sent).next()?;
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
            value: Value::Peers(fewest),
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
        value: Value::Bytes(size),
        count,
        counted: "packets of party chat".to_owned(),
    };
    (outcome(smallest), outcome(largest))
}

fn public_name(name: &str) -> &str {
    let has_address = name
        .split(|character: char| !(character.is_ascii_digit() || character == '.'))
        .any(|part| part.trim_matches('.').parse::<std::net::Ipv4Addr>().is_ok());
    if has_address || name.chars().any(char::is_control) {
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
        "## Session numbers\n\n- Recording: {}, {} s, {} packets",
        public_name(&facts.name),
        seconds(facts.observed),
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
                "- {name}: {measured}, from {count} {counted}, {}",
                name.how()
            ),
            Outcome::NotMeasured(why) => writeln!(text, "- {name}: not measured, {why}"),
        };
    }
    text
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{Name, Outcome, Value, measure, section};
    use crate::analysis::tests::{PLAYER, RELAY, VOICE, facts, line, packet, recording};

    const STRAY: Ipv4Addr = Ipv4Addr::new(5, 5, 5, 5);
    const LONE: Ipv4Addr = Ipv4Addr::new(6, 6, 6, 6);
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

    fn outcome(name: Name) -> Outcome {
        measure(&facts(&evening()))
            .into_iter()
            .find(|(measured, _)| *measured == name)
            .map(|(_, outcome)| outcome)
            .expect("every name is measured")
    }

    fn value(name: Name) -> Option<(Value, usize, String)> {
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
                Name::QuietAfter,
                Value::Seconds(500_000),
                2,
                "gaps of 1 players",
            ),
            (
                Name::LeftAfter,
                Value::Seconds(1_100_000),
                4,
                "gaps of 1 players",
            ),
            (
                Name::PacketsToShow,
                Value::Packets(2),
                2,
                "unlisted addresses at home",
            ),
            (
                Name::StreamGap,
                Value::Seconds(300_000),
                2,
                "gaps of 1 relay streams",
            ),
            (
                Name::StreamLasts,
                Value::Seconds(200_000),
                2,
                "burst lengths of 1 company addresses",
            ),
            (
                Name::TogetherWithin,
                Value::Seconds(650_000),
                2,
                "silent peers of 1 joins",
            ),
            (Name::TogetherCount, Value::Peers(2), 1, "joins"),
            (
                Name::VoiceSmallest,
                Value::Bytes(120),
                3,
                "packets of party chat",
            ),
            (
                Name::VoiceLargest,
                Value::Bytes(160),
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
        assert_eq!(value(Name::RelayingAbove), None);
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
            Name::TogetherCount,
            Outcome::Measured {
                value: Value::Peers(2),
                count: 1,
                counted: "joins".to_owned()
            }
        )));
    }

    #[test]
    fn names_the_recording_only_when_its_name_holds_no_address() {
        let mut named = facts(&evening());
        for (name, shown) in [
            ("81.2.0.1.recording", "the recording"),
            ("lobby-81.2.0.1", "the recording"),
            ("lobby\n- Quiet after: 1 s", "the recording"),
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
                .any(|(name, outcome)| *name == Name::TogetherCount
                    && matches!(outcome, Outcome::NotMeasured(_)))
        );
    }

    fn found(text: &str, name: Name) -> Outcome {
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
            found(&evening, Name::StreamGap),
            Outcome::Measured {
                value: Value::Seconds(300_000),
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
            found(&text, Name::QuietAfter),
            Outcome::Measured {
                value: Value::Seconds(200_000),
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
            found(&text, Name::LeftAfter),
            Outcome::Measured {
                value: Value::Seconds(100_000),
                count: 1,
                counted: "gaps of 1 players".to_owned()
            }
        );
    }

    #[test]
    fn ends_party_chat_at_party_off() {
        let evening = inserted(4000, "note joining", &packet(3600, "received", VOICE, 40));
        assert_eq!(
            found(&evening, Name::VoiceSmallest),
            Outcome::Measured {
                value: Value::Bytes(120),
                count: 3,
                counted: "packets of party chat".to_owned()
            }
        );
    }

    #[test]
    fn hears_nothing_at_the_moment_the_next_session_starts() {
        let evening = inserted(9000, "note home", &packet(9000, "received", FIRST, 90));
        assert_eq!(
            found(&evening, Name::TogetherCount),
            Outcome::Measured {
                value: Value::Peers(2),
                count: 1,
                counted: "joins".to_owned()
            }
        );
    }
}
