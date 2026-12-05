use std::fmt::{Display, Write as _};

use sniffer_engine::VariantArray as _;
use sniffer_engine::analysis::numbers::{Evidence, Prose, Sample, Source, Unmeasured};
use sniffer_engine::analysis::{Counted, Counts, Ending, Facts, LobbyStretch, Series, Spread};
use sniffer_engine::datagram::Direction;
use sniffer_engine::location::Country;
use sniffer_engine::microseconds::Microseconds;
use sniffer_engine::session::{Measurement, Owner, Refusal};

use super::general::NONE;
use super::session::{players, uncounted_lobbies, with_no_direct_link};

const UNNAMED_RECORDING: &str = "the recording";

pub(crate) fn report(facts: &Facts) -> String {
    let start = facts.extent.map_or_default(|extent| extent.first);
    let mut text = recording_section(facts, start);
    text.push_str(&notes_section(facts, start));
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

fn recording_section(facts: &Facts, start: u64) -> String {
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
    for pause in &facts.pauses {
        writeln!(
            text,
            "- Paused from {} s for {} s",
            since(start, pause.start),
            Microseconds::of(pause.length)
        )
        .unwrap_or_default();
    }
    for statistics in facts.kernel_statistics() {
        writeln!(
            text,
            "- Kernel, run {}: {} packets received, {} dropped",
            statistics.run, statistics.statistics.received, statistics.statistics.dropped
        )
        .unwrap_or_default();
    }
    text
}

fn notes_section(facts: &Facts, start: u64) -> String {
    let mut text = String::new();
    writeln!(text, "\n## Notes\n").unwrap_or_default();
    for (time, note) in &facts.notes {
        writeln!(text, "- {} s {note}", since(start, *time)).unwrap_or_default();
    }
    text
}

pub(crate) fn lobbies(facts: &Facts, lobbies: &Result<Vec<LobbyStretch>, Refusal>) -> String {
    let start = facts.extent.map_or_default(|extent| extent.first);
    let mut text = "\n## Lobbies\n\n".to_owned();
    let stretches = match lobbies {
        Ok(stretches) => stretches,
        Err(refused) => {
            writeln!(text, "- {}", uncounted_lobbies(refused)).unwrap_or_default();
            return text;
        }
    };
    if stretches.is_empty() {
        writeln!(text, "- No player joined").unwrap_or_default();
    }
    for stretch in stretches {
        writeln!(
            text,
            "- Lobby since {} s, {}",
            since(start, stretch.since),
            players(stretch.players)
        )
        .unwrap_or_default();
        for typed in &stretch.typed {
            let sniffer = typed.players.map_or_else(
                || "while Sniffer had no count".to_owned(),
                |counted| {
                    format!(
                        "and Sniffer {counted}{}",
                        with_no_direct_link(typed.no_direct_link)
                    )
                },
            );
            writeln!(
                text,
                "  - At {} s you counted {}, {sniffer}",
                since(start, typed.at),
                typed.typed
            )
            .unwrap_or_default();
        }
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
        .map_or("unknown country", Country::shown_name);
    let mut text = format!(
        "\n### Peer {number}: {}, {country}, {network}, {}\n",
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
        .map(|(label, times)| format!("{label} x {times}"))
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
        Owner::PartyHost => "Party host",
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
                Source::RelayStreams => "relay streams",
                Source::CompanyAddresses => "company addresses",
            }
        ),
        Evidence::Answers => "peers outside the companies that answered the console".to_owned(),
        Evidence::AfterSilence => {
            "players who got one packet from the console after their longest silence".to_owned()
        }
        Evidence::PartyChat => "packets of party chat".to_owned(),
    }
}

fn unmeasured(why: Unmeasured) -> String {
    match why {
        Unmeasured::Nothing(counted) => {
            format!("the recording has no {} to measure", sample(counted))
        }
        Unmeasured::NoAnswer => {
            "no peer outside the companies answered a packet from the console".to_owned()
        }
        Unmeasured::NoGoodbye => {
            "no one size is the packet the console sent most players after their longest silence"
                .to_owned()
        }
        Unmeasured::NoStreamGap => "Stream gap was not measured".to_owned(),
        Unmeasured::NoPartyChat => "the recording has no party chat at home".to_owned(),
        Unmeasured::NoRelaySign => how(Measurement::RelayingAbove).to_owned(),
    }
}

fn how(measurement: Measurement) -> &'static str {
    match measurement {
        Measurement::GoodbyeSize => {
            "the size of that packet for more than half of them, the game's goodbye"
        }
        Measurement::SendsBeforeAnswer => {
            "the most packets the console sent one of them before its first answer"
        }
        Measurement::StreamGap => {
            "the longest gap both ways in the stream of the company address with the most packets in each playing stretch"
        }
        Measurement::StreamLasts => {
            "the longest burst of a company address at home with party chat off, its packets never further apart than Stream gap"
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
