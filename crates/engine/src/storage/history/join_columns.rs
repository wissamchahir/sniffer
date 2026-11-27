use std::sync::LazyLock;

use crate::ports::PortTrail;
use crate::storage::database::{DatabaseError, DatabaseRefusal, Row};

pub(super) const SNIFF: &str = "sniff";
pub(super) const ADDRESS: &str = "address";
pub(super) const NUMBER: &str = "number";
pub(super) const FIRST: &str = "first";
pub(super) const LAST: &str = "last";

pub(super) const SENT: TrafficColumns = TrafficColumns {
    packets: "packets_sent",
    bytes: "bytes_sent",
    smallest: "smallest_bytes_sent",
    largest: "largest_bytes_sent",
};

pub(super) const RECEIVED: TrafficColumns = TrafficColumns {
    packets: "packets_received",
    bytes: "bytes_received",
    smallest: "smallest_bytes_received",
    largest: "largest_bytes_received",
};

pub(super) const SENT_PEAKS: PeaksColumns = PeaksColumns {
    packets: PeakColumns {
        packets: "most_packets_sent",
        bytes: "most_packets_sent_bytes",
        start: "most_packets_sent_at",
    },
    bytes: PeakColumns {
        packets: "most_bytes_sent_packets",
        bytes: "most_bytes_sent",
        start: "most_bytes_sent_at",
    },
};

pub(super) const RECEIVED_PEAKS: PeaksColumns = PeaksColumns {
    packets: PeakColumns {
        packets: "most_packets_received",
        bytes: "most_packets_received_bytes",
        start: "most_packets_received_at",
    },
    bytes: PeakColumns {
        packets: "most_bytes_received_packets",
        bytes: "most_bytes_received",
        start: "most_bytes_received_at",
    },
};

pub(super) const GAPS: GapColumns = GapColumns {
    count: "gap_count",
    smallest: "gap_smallest",
    lower_quartile: "gap_lower_quartile",
    median: "gap_median",
    upper_quartile: "gap_upper_quartile",
    largest: "gap_largest",
};

pub(super) const REMOTE_PORTS: PortColumns = PortColumns {
    first: "remote_first",
    last: "remote_last",
    between: "remote_between",
    more: "remote_more",
    changes: "remote_changes",
};

pub(super) const LOCAL_PORTS: PortColumns = PortColumns {
    first: "local_first",
    last: "local_last",
    between: "local_between",
    more: "local_more",
    changes: "local_changes",
};

const MEASURES: [&str; 38] = [
    FIRST,
    LAST,
    SENT.packets,
    SENT.bytes,
    SENT.smallest,
    SENT.largest,
    RECEIVED.packets,
    RECEIVED.bytes,
    RECEIVED.smallest,
    RECEIVED.largest,
    SENT_PEAKS.packets.packets,
    SENT_PEAKS.packets.bytes,
    SENT_PEAKS.packets.start,
    SENT_PEAKS.bytes.packets,
    SENT_PEAKS.bytes.bytes,
    SENT_PEAKS.bytes.start,
    RECEIVED_PEAKS.packets.packets,
    RECEIVED_PEAKS.packets.bytes,
    RECEIVED_PEAKS.packets.start,
    RECEIVED_PEAKS.bytes.packets,
    RECEIVED_PEAKS.bytes.bytes,
    RECEIVED_PEAKS.bytes.start,
    GAPS.count,
    GAPS.smallest,
    GAPS.lower_quartile,
    GAPS.median,
    GAPS.upper_quartile,
    GAPS.largest,
    REMOTE_PORTS.first,
    REMOTE_PORTS.last,
    REMOTE_PORTS.between,
    REMOTE_PORTS.more,
    REMOTE_PORTS.changes,
    LOCAL_PORTS.first,
    LOCAL_PORTS.last,
    LOCAL_PORTS.between,
    LOCAL_PORTS.more,
    LOCAL_PORTS.changes,
];

pub(super) static INSERT: LazyLock<String> = LazyLock::new(|| {
    let columns: Vec<&str> = [SNIFF, ADDRESS].into_iter().chain(MEASURES).collect();
    format!(
        "INSERT INTO joins({}) VALUES ({}) RETURNING {NUMBER}",
        listed(&columns, str::to_owned),
        listed(&columns, |column| format!(":{column}")),
    )
});

pub(super) static UPDATE: LazyLock<String> = LazyLock::new(|| {
    format!(
        "UPDATE joins SET {} WHERE {NUMBER} = :{NUMBER}",
        listed(&MEASURES, |column| format!("{column} = :{column}")),
    )
});

pub(super) static SELECT: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT {} FROM joins WHERE {ADDRESS} = ? ORDER BY {FIRST}, {NUMBER}",
        listed(&selected(), str::to_owned),
    )
});

pub(super) struct TrafficColumns {
    pub(super) packets: &'static str,
    pub(super) bytes: &'static str,
    pub(super) smallest: &'static str,
    pub(super) largest: &'static str,
}

pub(super) struct PeakColumns {
    pub(super) packets: &'static str,
    pub(super) bytes: &'static str,
    pub(super) start: &'static str,
}

pub(super) struct PeaksColumns {
    pub(super) packets: PeakColumns,
    pub(super) bytes: PeakColumns,
}

pub(super) struct GapColumns {
    pub(super) count: &'static str,
    pub(super) smallest: &'static str,
    pub(super) lower_quartile: &'static str,
    pub(super) median: &'static str,
    pub(super) upper_quartile: &'static str,
    pub(super) largest: &'static str,
}

pub(super) struct PortColumns {
    pub(super) first: &'static str,
    pub(super) last: &'static str,
    pub(super) between: &'static str,
    pub(super) more: &'static str,
    pub(super) changes: &'static str,
}

pub(super) struct Selected<'row, 'statement> {
    row: &'row Row<'statement>,
}

impl<'row, 'statement> Selected<'row, 'statement> {
    pub(super) fn of(row: &'row Row<'statement>) -> Self {
        Self { row }
    }

    fn position(column: &str) -> Result<usize, DatabaseError> {
        selected()
            .iter()
            .position(|selected| *selected == column)
            .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::UnknownValueName))
    }

    pub(super) fn integer(&self, column: &str) -> Result<Option<i64>, DatabaseError> {
        self.row.integer(Self::position(column)?)
    }

    pub(super) fn required_integer(&self, column: &str) -> Result<i64, DatabaseError> {
        self.row.required_integer(Self::position(column)?)
    }

    pub(super) fn text(&self, column: &str) -> Result<Option<String>, DatabaseError> {
        self.row.text(Self::position(column)?)
    }
}

fn listed(columns: &[&str], each: impl Fn(&str) -> String) -> String {
    columns
        .iter()
        .map(|column| each(column))
        .collect::<Vec<_>>()
        .join(", ")
}

fn selected() -> Vec<&'static str> {
    [SNIFF].into_iter().chain(MEASURES).collect()
}

pub(super) fn between_text(trail: PortTrail) -> String {
    trail
        .between
        .ports()
        .map(|port| port.to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) fn parse_between(text: &str) -> Result<Vec<u16>, DatabaseError> {
    text.split_whitespace()
        .map(|port| {
            port.parse::<u16>()
                .ok()
                .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::NotAPort))
        })
        .collect()
}
