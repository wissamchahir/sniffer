use std::fmt::{self, Write as _};

use super::{Ending, Facts, Series, Spread, gaps};
use crate::datagram::Direction;
use crate::microseconds::Microseconds;

impl Facts {
    #[must_use]
    pub fn render(&self) -> String {
        let start = self.first.unwrap_or_default();
        let since = |time: u64| Microseconds::of(time.saturating_sub(start));
        let mut text = String::new();
        let _ = writeln!(text, "# Recording {}\n\n## Recording\n", self.name.text());
        let _ = writeln!(
            text,
            "- Observed for {} s, in {} runs, {} packets, {}",
            Microseconds::of(self.observed),
            self.runs.len(),
            self.packets,
            match self.ending {
                Ending::Ended => "ended",
                Ending::Cut => "cut short, its last line left out",
                Ending::Unended => "stopped without its end line",
            }
        );
        let _ = writeln!(
            text,
            "- Every time below is in seconds since the first entry"
        );
        let last_of_each_run = self
            .statistics
            .iter()
            .enumerate()
            .filter(|(index, statistics)| {
                self.statistics
                    .get(index + 1)
                    .is_none_or(|next| next.run != statistics.run)
            });
        for (_, statistics) in last_of_each_run {
            let _ = writeln!(
                text,
                "- Kernel, run {}: {} packets received, {} dropped",
                statistics.run, statistics.statistics.received, statistics.statistics.dropped
            );
        }
        let _ = writeln!(text, "\n## Notes\n");
        for (time, note) in &self.notes {
            let _ = writeln!(text, "- {} s {note}", since(*time));
        }
        let _ = writeln!(text, "\n## Peers");
        for (number, series) in self.series.iter().enumerate() {
            render_peer(&mut text, number + 1, series, start);
        }
        text
    }
}

fn render_peer(text: &mut String, number: usize, series: &Series, start: u64) {
    let since = |time: u64| Microseconds::of(time.saturating_sub(start));
    let network = series.location.network.as_ref().map_or_else(
        || "unknown network".to_owned(),
        |network| format!("{} ({})", network.name, network.number),
    );
    let country = series
        .location
        .country
        .as_ref()
        .map_or("unknown country", |country| country.code.as_str());
    let _ = writeln!(
        text,
        "\n### Peer {}: {}, {country}, {network}, {:?}\n",
        number, series.address, series.owner
    );
    if let (Some(first), Some(last)) = (series.packets.first(), series.packets.last()) {
        let _ = writeln!(
            text,
            "- First packet {} s, last {} s",
            since(first.time),
            since(last.time)
        );
    }
    for direction in [Direction::Sent, Direction::Received] {
        let packets = series
            .packets
            .iter()
            .filter(|packet| packet.direction == direction);
        let sizes: Vec<u64> = packets.map(|packet| u64::from(packet.bytes)).collect();
        let gaps = gaps(&series.packets, |packet| packet.direction == direction)
            .iter()
            .map(|(from, to)| to.saturating_sub(*from))
            .collect();
        let _ = writeln!(
            text,
            "- {direction:?}: {} packets, {} bytes; sizes {}; gaps {}",
            sizes.len(),
            sizes.iter().sum::<u64>(),
            Spread::of(sizes).map_or_else(|| "none".to_owned(), |spread| spread.to_string()),
            Spread::of(gaps).map_or_else(
                || "none".to_owned(),
                |spread| {
                    format!(
                        "{} s",
                        [
                            spread.minimum,
                            spread.lower_quartile,
                            spread.median,
                            spread.upper_quartile,
                            spread.maximum
                        ]
                        .map(|gap| Microseconds::of(gap).to_string())
                        .join(", ")
                    )
                }
            )
        );
    }
}

impl fmt::Display for Spread {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}, {}, {}, {}, {} bytes",
            self.minimum, self.lower_quartile, self.median, self.upper_quartile, self.maximum
        )
    }
}
