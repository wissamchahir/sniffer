#[cfg(test)]
mod tests;

use super::json::Json;

const MEGABYTE: f64 = 1e6;
const HUNDRED_NANOSECONDS: f64 = 1e7;

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Sample {
    pub(crate) at: f64,
    pub(crate) cpu: f64,
    pub(crate) cycles: f64,
    pub(crate) clock_cycles: f64,
    pub(crate) working: f64,
    pub(crate) private: f64,
    pub(crate) processes: usize,
}

#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    reason = "a count of bytes or ticks is far below the 53 bits a float keeps exactly"
)]
pub(crate) const fn exact(count: u64) -> f64 {
    count as f64
}

#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the value is never negative, and a cast to an integer saturates"
)]
pub(crate) const fn whole(value: f64) -> u64 {
    value as u64
}

pub(crate) fn megabytes(bytes: usize) -> f64 {
    exact(u64::try_from(bytes).unwrap_or(u64::MAX)) / MEGABYTE
}

pub(crate) fn seconds_of_ticks(low: u32, high: u32) -> f64 {
    exact((u64::from(high) << u32::BITS) | u64::from(low)) / HUNDRED_NANOSECONDS
}

pub(crate) fn window(samples: &[Sample], from: f64, to: f64) -> Json {
    let inside: Vec<&Sample> = samples
        .iter()
        .filter(|sample| sample.at >= from && sample.at <= to)
        .collect();
    let (Some(first), Some(last)) = (inside.first(), inside.last()) else {
        return Json::Null;
    };
    if inside.len() < 2 {
        return Json::Null;
    }
    let share = (last.cpu - first.cpu) / (last.at - first.at) * 100.0_f64;
    let clock_cycles = last.clock_cycles - first.clock_cycles;
    let cycles_share = if clock_cycles > 0.0_f64 {
        Json::from((last.cycles - first.cycles) / clock_cycles * 100.0_f64)
    } else {
        Json::Null
    };
    let peak_working = inside
        .iter()
        .map(|sample| sample.working)
        .fold(0.0_f64, f64::max);
    let peak_private = inside
        .iter()
        .map(|sample| sample.private)
        .fold(0.0_f64, f64::max);
    Json::object([
        ("from", Json::from(first.at)),
        ("to", Json::from(last.at)),
        ("cpu_percent_of_one_core", Json::from(share)),
        ("cycles_percent_of_one_core", cycles_share),
        ("peak_working_mb", Json::from(peak_working)),
        ("peak_private_mb", Json::from(peak_private)),
        ("end_working_mb", Json::from(last.working)),
        ("end_private_mb", Json::from(last.private)),
        ("processes", Json::from(last.processes)),
    ])
}
