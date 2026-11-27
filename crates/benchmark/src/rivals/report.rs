#[cfg(test)]
mod tests;

use std::net::Ipv4Addr;

use super::arguments::{Scenario, Tool};
use super::json::Json;
use super::plan::Steady;
use super::seen::Seen;
use super::statistics::{Sample, window};

pub(crate) struct Counted {
    pub(crate) tool: Tool,
    pub(crate) scenario: Scenario,
    pub(crate) rate: u64,
    pub(crate) address: Ipv4Addr,
    pub(crate) sent: u64,
    pub(crate) elapsed: f64,
}

pub(crate) struct NewPeer {
    pub(crate) tool: Tool,
    pub(crate) address: Ipv4Addr,
    pub(crate) fresh: Ipv4Addr,
    pub(crate) sent_at: f64,
    pub(crate) listed_at: Option<f64>,
}

pub(crate) fn steady(counted: &Counted, plan: Steady, samples: &[Sample], seen: &Seen) -> Json {
    let counted_packets = seen.counted(counted.address);
    let dropped = i64::try_from(counted.sent)
        .unwrap_or(i64::MAX)
        .saturating_sub(i64::try_from(counted_packets).unwrap_or(i64::MAX));
    let mut fields = vec![
        ("tool", Json::from(counted.tool.name())),
        ("scenario", Json::from(counted.scenario.name())),
        ("rate", Json::from(counted.rate)),
        ("address", Json::from(counted.address.to_string())),
        ("sent", Json::from(counted.sent)),
        ("counted", Json::from(counted_packets)),
        ("dropped", Json::from(dropped)),
        ("elapsed", Json::from(counted.elapsed)),
        ("busy", window(samples, plan.busy.from, plan.busy.to)),
        ("seen", seen.summary()),
    ];
    if let Some(span) = plan.first_minute {
        fields.push(("first_minute", window(samples, span.from, span.to)));
    }
    if let Some(span) = plan.last_minute {
        fields.push(("last_minute", window(samples, span.from, span.to)));
    }
    Json::object(fields)
}

pub(crate) fn start(tool: Tool, address: Ipv4Addr, shown: Option<f64>, seen: &Seen) -> Json {
    Json::object([
        ("tool", Json::from(tool.name())),
        ("scenario", Json::from(Scenario::Start.name())),
        ("address", Json::from(address.to_string())),
        ("first_shown_seconds", Json::from(shown)),
        ("seen", seen.summary()),
    ])
}

pub(crate) fn new_peer(peer: &NewPeer, seen: &Seen) -> Json {
    Json::object([
        ("tool", Json::from(peer.tool.name())),
        ("scenario", Json::from(Scenario::NewPeer.name())),
        ("address", Json::from(peer.address.to_string())),
        ("fresh", Json::from(peer.fresh.to_string())),
        ("sent_at", Json::from(peer.sent_at)),
        ("listed_at", Json::from(peer.listed_at)),
        (
            "listed_after_seconds",
            Json::from(peer.listed_at.map(|listed| listed - peer.sent_at)),
        ),
        ("seen", seen.summary()),
    ])
}
