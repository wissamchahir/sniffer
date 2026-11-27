#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use super::json::Json;

const ERRORS_SHOWN: usize = 6;

#[derive(Debug, Default)]
pub(crate) struct Seen {
    pub(crate) first: BTreeMap<Ipv4Addr, f64>,
    pub(crate) counts: BTreeMap<Ipv4Addr, u64>,
    pub(crate) kernel_drops: Option<u64>,
    pub(crate) lines: u64,
    pub(crate) errors: Vec<String>,
}

impl Seen {
    pub(crate) fn first_shown(&self, address: Ipv4Addr) -> Option<f64> {
        self.first.get(&address).copied()
    }

    pub(crate) fn counted(&self, address: Ipv4Addr) -> u64 {
        self.counts.get(&address).copied().unwrap_or(0)
    }

    pub(crate) fn note_line(&mut self) {
        self.lines = self.lines.saturating_add(1);
    }

    pub(crate) fn note_first(&mut self, address: Ipv4Addr, at: f64) {
        self.first.entry(address).or_insert(at);
    }

    pub(crate) fn summary(&self) -> Json {
        Json::object([
            ("first", addresses(&self.first)),
            ("counts", addresses(&self.counts)),
            ("kernel_drops", Json::from(self.kernel_drops)),
            ("lines", Json::from(self.lines)),
            (
                "errors",
                Json::from(
                    self.errors
                        .iter()
                        .rev()
                        .take(ERRORS_SHOWN)
                        .cloned()
                        .collect::<Vec<_>>(),
                ),
            ),
        ])
    }
}

fn addresses<Value>(values: &BTreeMap<Ipv4Addr, Value>) -> Json
where
    Value: Copy + Into<Json>,
{
    Json::Object(
        values
            .iter()
            .map(|(address, value)| (address.to_string(), (*value).into()))
            .collect(),
    )
}
