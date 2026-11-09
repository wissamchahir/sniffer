use std::fmt::Write as _;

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
            text.push_str(&series.render_peer(number + 1, start));
        }
        text
    }
}

impl Series {
    fn render_peer(&self, number: usize, start: u64) -> String {
        let since = |time: u64| Microseconds::of(time.saturating_sub(start));
        let network = self.location.network.as_ref().map_or_else(
            || "unknown network".to_owned(),
            |network| format!("{} ({})", network.name, network.number),
        );
        let country = self
            .location
            .country
            .as_ref()
            .map_or("unknown country", |country| country.code.as_str());
        let mut text = format!(
            "\n### Peer {}: {}, {country}, {network}, {:?}\n",
            number, self.address, self.owner
        );
        if let (Some(first), Some(last)) = (self.packets.first(), self.packets.last()) {
            let _ = writeln!(
                text,
                "- First packet {} s, last {} s",
                since(first.time),
                since(last.time)
            );
        }
        for direction in [Direction::Sent, Direction::Received] {
            let packets = self
                .packets
                .iter()
                .filter(|packet| packet.direction == direction);
            let sizes: Vec<u64> = packets.map(|packet| u64::from(packet.bytes)).collect();
            let gaps = gaps(&self.packets, |packet| packet.direction == direction)
                .iter()
                .map(|(from, to)| to.saturating_sub(*from))
                .collect();
            let _ = writeln!(
                text,
                "- {direction:?}: {} packets, {} bytes; sizes {}; gaps {}",
                sizes.len(),
                sizes.iter().sum::<u64>(),
                Spread::of(sizes).map_or_else(|| "none".to_owned(), |spread| spread.bytes()),
                Spread::of(gaps).map_or_else(|| "none".to_owned(), |spread| spread.seconds()),
            );
        }
        text
    }
}

impl Spread {
    fn bytes(&self) -> String {
        format!(
            "{}, {}, {}, {}, {} bytes",
            self.minimum, self.lower_quartile, self.median, self.upper_quartile, self.maximum
        )
    }

    fn seconds(&self) -> String {
        let written = [
            self.minimum,
            self.lower_quartile,
            self.median,
            self.upper_quartile,
            self.maximum,
        ]
        .map(|gap| Microseconds::of(gap).to_string())
        .join(", ");
        format!("{written} s")
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::Series;
    use crate::analysis::{Owner, Packet};
    use crate::datagram::Direction;
    use crate::location::Location;

    #[test]
    fn renders_a_series_with_its_own_packets() {
        let series = Series {
            address: Ipv4Addr::new(81, 12, 40, 7).into(),
            location: Location::default(),
            owner: Owner::Unlisted,
            packets: vec![
                Packet {
                    run: 0,
                    time: 1_000_000,
                    direction: Direction::Sent,
                    bytes: 100,
                },
                Packet {
                    run: 0,
                    time: 2_000_000,
                    direction: Direction::Received,
                    bytes: 120,
                },
            ],
        };
        let text = series.render_peer(1, 1_000_000);
        for expected in [
            "### Peer 1: 81.12.40.7, unknown country, unknown network, Unlisted",
            "- First packet 0.000000 s, last 1.000000 s",
            "- Sent: 1 packets, 100 bytes;",
            "- Received: 1 packets, 120 bytes;",
        ] {
            assert!(text.contains(expected), "{expected}\n{text}");
        }
    }
}
