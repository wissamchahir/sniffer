use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::http::HostName;
use crate::lookups::Host;
use crate::lookups::registry::pause_after_refusal;
use crate::retry;
use crate::service::Moment;

#[derive(Debug, Default)]
pub(super) struct Hosts {
    states: HashMap<HostName, Host>,
}

impl Hosts {
    pub(super) fn of(&self, host: &HostName) -> Host {
        self.states.get(host).copied().unwrap_or(Host::Open)
    }

    pub(super) fn until(&self, host: &HostName) -> Option<Instant> {
        match self.states.get(host) {
            Some(Host::Spaced { until } | Host::Refused { until, .. }) => Some(*until),
            Some(Host::Open) | None => None,
        }
    }

    pub(super) fn answered(&mut self, host: &HostName, spacing: Duration, now: Moment) {
        self.states.remove(host);
        if !spacing.is_zero()
            && let Some(until) = now.instant.checked_add(spacing)
        {
            self.states.insert(host.clone(), Host::Spaced { until });
        }
    }

    pub(super) fn refused(
        &mut self,
        host: &HostName,
        wait: Option<Duration>,
        spacing: Duration,
        now: Moment,
    ) {
        let count = self.count(host).saturating_add(1);
        let scheduled = pause_after_refusal(host, wait, retry::delay(count), now);
        let until = now
            .instant
            .checked_add(spacing)
            .map_or(scheduled, |spaced| scheduled.max(spaced));
        let latest_until = self.until(host).map_or(until, |current| current.max(until));
        self.states.insert(
            host.clone(),
            Host::Refused {
                count,
                until: latest_until,
            },
        );
    }

    fn count(&self, host: &HostName) -> u32 {
        match self.of(host) {
            Host::Refused { count, .. } => count,
            Host::Open | Host::Spaced { .. } => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::Hosts;
    use crate::http::HostName;
    use crate::lookups::Host;

    use crate::test_support::moment as now;

    fn host(text: &str) -> HostName {
        HostName::parse(text).expect("a host")
    }

    #[test]
    fn spaces_a_host_after_a_healthy_answer_and_opens_it_at_once_without_one() {
        let now = now();
        let host = host("rdap.lacnic.net");
        let mut hosts = Hosts::default();
        assert_eq!(hosts.of(&host), Host::Open);
        assert_eq!(hosts.until(&host), None);
        hosts.answered(&host, Duration::from_secs(6), now);
        assert_eq!(
            hosts.of(&host),
            Host::Spaced {
                until: now.instant + Duration::from_secs(6)
            }
        );
        assert_eq!(
            hosts.until(&host),
            Some(now.instant + Duration::from_secs(6))
        );
        hosts.answered(&host, Duration::ZERO, now);
        assert_eq!(hosts.of(&host), Host::Open);
        assert_eq!(hosts.until(&host), None);
    }

    #[test]
    fn starts_a_refusal_streak_over_when_the_host_answers_anything() {
        let now = now();
        let host = host("rdap.arin.net");
        let mut hosts = Hosts::default();
        let wait = Some(Duration::from_secs(90));
        hosts.refused(&host, wait, Duration::ZERO, now);
        assert_eq!(
            hosts.of(&host),
            Host::Refused {
                count: 1,
                until: now.instant + Duration::from_secs(90)
            }
        );
        hosts.refused(&host, wait, Duration::ZERO, now);
        assert_eq!(
            hosts.of(&host),
            Host::Refused {
                count: 2,
                until: now.instant + Duration::from_secs(120)
            }
        );
        hosts.answered(&host, Duration::ZERO, now);
        assert_eq!(hosts.of(&host), Host::Open);
        hosts.refused(&host, wait, Duration::ZERO, now);
        assert_eq!(
            hosts.of(&host),
            Host::Refused {
                count: 1,
                until: now.instant + Duration::from_secs(90)
            }
        );
    }

    #[test]
    fn keeps_a_spaced_host_closed_until_the_later_of_its_spacing_and_a_refusal() {
        let now = now();
        let host = host("rdap.lacnic.net");
        let mut hosts = Hosts::default();
        hosts.answered(&host, Duration::from_mins(10), now);
        hosts.refused(&host, Some(Duration::from_secs(30)), Duration::ZERO, now);
        assert_eq!(
            hosts.of(&host),
            Host::Refused {
                count: 1,
                until: now.instant + Duration::from_mins(10)
            }
        );
    }
}
