#[cfg(test)]
mod tests;

use super::arguments::Scenario;

pub(crate) const WARMUP: f64 = 20.0;
pub(crate) const DRAIN: f64 = 6.0;
pub(crate) const IDLE_TRAFFIC: f64 = 30.0;
pub(crate) const RATE_TRAFFIC: f64 = 30.0;
pub(crate) const LONG_TRAFFIC: f64 = 600.0;
pub(crate) const BUSY_AFTER: f64 = 2.0;
pub(crate) const IDLE_FROM: f64 = 10.0;
pub(crate) const MINUTE: f64 = 60.0;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Span {
    pub(crate) from: f64,
    pub(crate) to: f64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Steady {
    pub(crate) traffic: f64,
    pub(crate) total: f64,
    pub(crate) busy: Span,
    pub(crate) first_minute: Option<Span>,
    pub(crate) last_minute: Option<Span>,
}

impl Steady {
    pub(crate) const fn of(scenario: Scenario) -> Option<Self> {
        match scenario {
            Scenario::Idle => Some(Self {
                traffic: 0.0,
                total: WARMUP + IDLE_TRAFFIC + DRAIN,
                busy: Span {
                    from: IDLE_FROM,
                    to: WARMUP + IDLE_TRAFFIC,
                },
                first_minute: None,
                last_minute: None,
            }),
            Scenario::Rate => Some(Self {
                traffic: RATE_TRAFFIC,
                total: WARMUP + RATE_TRAFFIC + DRAIN,
                busy: Span {
                    from: WARMUP + BUSY_AFTER,
                    to: WARMUP + RATE_TRAFFIC,
                },
                first_minute: None,
                last_minute: None,
            }),
            Scenario::Long => Some(Self {
                traffic: LONG_TRAFFIC,
                total: WARMUP + LONG_TRAFFIC + DRAIN,
                busy: Span {
                    from: WARMUP + BUSY_AFTER,
                    to: WARMUP + LONG_TRAFFIC,
                },
                first_minute: Some(Span {
                    from: WARMUP + BUSY_AFTER,
                    to: WARMUP + MINUTE,
                }),
                last_minute: Some(Span {
                    from: WARMUP + LONG_TRAFFIC - MINUTE,
                    to: WARMUP + LONG_TRAFFIC,
                }),
            }),
            Scenario::Start | Scenario::NewPeer => None,
        }
    }

    pub(crate) fn has_traffic(self) -> bool {
        self.traffic > 0.0
    }
}
