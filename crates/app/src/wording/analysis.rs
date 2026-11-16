use std::fmt::Write as _;

use sniffer_engine::analysis::numbers::{Evidence, Prose, Sample, Source, Unmeasured};
use std::fmt::Display;

use sniffer_engine::VariantArray as _;
use sniffer_engine::analysis::{Counted, Counts, Ending, Facts, Series, Spread};
use sniffer_engine::datagram::Direction;
use sniffer_engine::microseconds::Microseconds;
use sniffer_engine::session::{Measurement, Owner};

use super::general::NONE;

const UNNAMED_RECORDING: &str = "the recording";

pub(crate) fn report(facts: &Facts) -> String {
    let start = facts.first.unwrap_or_default();
    let mut text = String::new();
    writeln!(
        text,
        "# Recording {}\n\n## Recording\n",
        facts.name.text().unwrap_or(UNNAMED_RECORDING)
    )
    .unwrap_or_default();
    writeln!(
        text,
        "- Observed for {} s, in {} runs, {} packets, {}",
        Microseconds::of(facts.observed),
        facts.runs.len(),
        facts.packets,
        match facts.ending {
            Ending::Ended => "ended",
            Ending::Cut => "cut short, its last line left out",
            Ending::Unended => "stopped without its end line",
        }
    )
    .unwrap_or_default();
    writeln!(
        text,
        "- Every time below is in seconds since the first entry"
    )
    .unwrap_or_default();
    for statistics in facts.kernel_statistics() {
        writeln!(
            text,
            "- Kernel, run {}: {} packets received, {} dropped",
            statistics.run, statistics.statistics.received, statistics.statistics.dropped
        )
        .unwrap_or_default();
    }
    writeln!(text, "\n## Notes\n").unwrap_or_default();
    for (time, note) in &facts.notes {
        writeln!(text, "- {} s {note}", since(start, *time)).unwrap_or_default();
    }
    writeln!(text, "\n## Peers").unwrap_or_default();
    for (number, series) in facts.series.iter().enumerate() {
        text.push_str(&peer(
            series,
            number.saturating_add(1),
            start,
            facts.can_hold_syns,
        ));
    }
    text
}

fn peer(series: &Series, number: usize, start: u64, can_hold_syns: bool) -> String {
    let network = series.location.network.as_ref().map_or_else(
        || "unknown network".to_owned(),
        |network| format!("{} ({})", network.name, network.number),
    );
    let country = series
        .location
        .country
        .as_ref()
        .map_or("unknown country", |country| country.code.as_str());
    let mut text = format!(
        "\n### Peer {}: {}, {country}, {network}, {}\n",
        number,
        series.address,
        owner(series.owner)
    );
    if let (Some(first), Some(last)) = (series.packets.first(), series.packets.last()) {
        writeln!(
            text,
            "- First packet {} s, last {} s",
            since(start, first.time),
            since(start, last.time)
        )
        .unwrap_or_default();
    }
    for &direction in Direction::VARIANTS {
        let one_way = series.one_way(direction);
        writeln!(
            text,
            "- {}: {} packets, {} bytes; sizes {}; gaps {}",
            direction_word(direction),
            one_way.packets,
            one_way.bytes,
            one_way.sizes.map_or_else(|| NONE.to_owned(), bytes),
            one_way.gaps.map_or_else(|| NONE.to_owned(), seconds),
        )
        .unwrap_or_default();
    }
    for &direction in Direction::VARIANTS {
        write_counts(
            &mut text,
            direction_word(direction),
            &series.counts(direction),
        );
    }
    writeln!(
        text,
        "- TCP SYN to the console: {}",
        syns_text(series, can_hold_syns, start)
    )
    .unwrap_or_default();
    text
}

fn write_counts(text: &mut String, word: &str, counts: &Counts) {
    writeln!(
        text,
        "- {word} lengths in bytes: {}",
        lengths(&counts.lengths)
    )
    .unwrap_or_default();
    writeln!(
        text,
        "- {word} source ports: {}",
        counted(&counts.source_ports)
    )
    .unwrap_or_default();
    writeln!(
        text,
        "- {word} destination ports: {}",
        counted(&counts.destination_ports)
    )
    .unwrap_or_default();
    if counts.with_header > 0 || counts.without_header == 0 {
        writeln!(text, "- {word} hop limits: {}", counted(&counts.hop_limits)).unwrap_or_default();
        writeln!(
            text,
            "- {word} DSCP: {}",
            counted(&counts.differentiated_services)
        )
        .unwrap_or_default();
        writeln!(text, "- {word} ECN: {}", counted(&counts.congestion)).unwrap_or_default();
        writeln!(
            text,
            "- {word} Don't Fragment: {}",
            tallied(&[
                ("set", counts.fragmentation.forbidden),
                ("clear", counts.fragmentation.allowed),
            ])
        )
        .unwrap_or_default();
        writeln!(
            text,
            "- {word} identification: {}",
            tallied(&[
                ("zero", counts.fragmentation.zero_identification),
                ("not zero", counts.fragmentation.nonzero_identification),
            ])
        )
        .unwrap_or_default();
    }
    if counts.without_header > 0 {
        writeln!(
            text,
            "- {word} IP header fields: not recorded for {} packets",
            counts.without_header
        )
        .unwrap_or_default();
    }
}

fn since(start: u64, time: u64) -> Microseconds {
    Microseconds::of(time.saturating_sub(start))
}

fn syns_text(series: &Series, can_hold_syns: bool, start: u64) -> String {
    match (can_hold_syns, series.syns.first()) {
        (false, _) => "not recorded".to_owned(),
        (true, None) => NONE.to_owned(),
        (true, Some(first)) => {
            format!("{}, first at {} s", series.syns.len(), since(start, *first))
        }
    }
}

fn direction_word(direction: Direction) -> &'static str {
    match direction {
        Direction::Sent => "Sent",
        Direction::Received => "Received",
    }
}

fn lengths(lengths: &Counted<u16>) -> String {
    match lengths.keys().next_back() {
        Some(largest) => format!("{}; largest {largest}", counted(lengths)),
        None => counted(lengths),
    }
}

fn counted<Value>(counted: &Counted<Value>) -> String
where
    Value: Display,
{
    listed(
        counted
            .iter()
            .map(|(value, times)| (value.to_string(), *times)),
    )
}

fn tallied(tallies: &[(&str, u64)]) -> String {
    listed(
        tallies
            .iter()
            .filter(|(_, times)| *times > 0)
            .map(|(name, times)| ((*name).to_owned(), *times)),
    )
}

fn listed(entries: impl Iterator<Item = (String, u64)>) -> String {
    let written: Vec<String> = entries
        .map(|(value, times)| format!("{value} x {times}"))
        .collect();
    if written.is_empty() {
        NONE.to_owned()
    } else {
        written.join(", ")
    }
}

pub(crate) fn owner(owner: Owner) -> &'static str {
    match owner {
        Owner::Unlisted => "Unlisted",
        Owner::Company => "Company",
        Owner::PartyHost => "PartyHost",
    }
}

fn five_values(spread: Spread) -> [u64; 5] {
    [
        spread.minimum,
        spread.lower_quartile,
        spread.median,
        spread.upper_quartile,
        spread.maximum,
    ]
}

fn bytes(spread: Spread) -> String {
    let written = five_values(spread).map(|size| size.to_string()).join(", ");
    format!("{written} bytes")
}

fn seconds(spread: Spread) -> String {
    let written = five_values(spread)
        .map(|gap| Microseconds::of(gap).to_string())
        .join(", ");
    format!("{written} s")
}

pub(crate) fn numbers(facts: &Facts) -> String {
    facts.section(prose)
}

fn prose(prose: Prose) -> String {
    match prose {
        Prose::UnnamedRecording => UNNAMED_RECORDING.to_owned(),
        Prose::Evidence(evidence) => self::evidence(evidence),
        Prose::How(measurement) => how(measurement).to_owned(),
        Prose::Unmeasured(why) => unmeasured(why),
    }
}

fn sample(sample: Sample) -> &'static str {
    match sample {
        Sample::Gaps => "gaps",
        Sample::SilentPeers => "silent peers",
        Sample::BurstLengths => "burst lengths",
    }
}

fn evidence(evidence: Evidence) -> String {
    match evidence {
        Evidence::Of {
            sample: counted,
            sources,
            source,
        } => format!(
            "{} of {sources} {}",
            sample(counted),
            match source {
                Source::Players => "players",
                Source::RelayStreams => "relay streams",
                Source::Joins => "joins",
                Source::CompanyAddresses => "company addresses",
            }
        ),
        Evidence::UnlistedAtHome => "unlisted addresses at home".to_owned(),
        Evidence::Joins => "joins".to_owned(),
        Evidence::PartyChat => "packets of party chat".to_owned(),
    }
}

fn unmeasured(why: Unmeasured) -> String {
    match why {
        Unmeasured::Nothing(counted) => {
            format!("the recording has no {} to measure", sample(counted))
        }
        Unmeasured::NoUnlistedAtHome => "the recording has no unlisted address at home".to_owned(),
        Unmeasured::NoStreamGap => "Stream gap was not measured".to_owned(),
        Unmeasured::NoRelayedJoin => {
            "the recording has no join whose playing stretch had a relay".to_owned()
        }
        Unmeasured::NoPartyChat => "the recording has no party chat at home".to_owned(),
        Unmeasured::NoRelaySign => how(Measurement::RelayingAbove).to_owned(),
    }
}

fn how(measurement: Measurement) -> &'static str {
    match measurement {
        Measurement::QuietAfter => {
            "the longest gap between two packets received from one unlisted address that went both ways, both inside one playing stretch"
        }
        Measurement::LeftAfter => {
            "the longest gap between two packets received from one unlisted address that went both ways, both inside one run of playing and idle stretches"
        }
        Measurement::PacketsToShow => {
            "one more than the most packets, in its scarcer direction, that an unlisted address exchanged with the console while at home"
        }
        Measurement::StreamGap => {
            "the longest gap both ways in the stream of the company address with the most packets in each playing stretch"
        }
        Measurement::StreamLasts => {
            "the longest burst of a company address at home with party chat off, its packets never further apart than Stream gap"
        }
        Measurement::TogetherWithin => {
            "the largest distance between the last packet either way in a joining stretch from a player that then went silent and the first packet of the next playing stretch's relay"
        }
        Measurement::TogetherCount => {
            "the fewest players that went silent after one joining stretch whose playing stretch had a relay"
        }
        Measurement::VoiceSmallest => {
            "the smallest packet of the Sony or Microsoft address with the most packets at home with party chat on"
        }
        Measurement::VoiceLargest => {
            "the largest packet of the Sony or Microsoft address with the most packets at home with party chat on"
        }
        Measurement::RelayingAbove => "nothing at the console tells which player relays others",
    }
}

#[cfg(test)]
mod tests;
