use std::net::IpAddr;
use std::panic::{self, AssertUnwindSafe};
use std::sync::mpsc::{self, Sender};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::http::{
    Accept, AddressError, Ceiling, Conditional, Exchange, FetchError, HostName, Http, HttpsAddress,
    PLATFORM_PATIENCE, Request,
};
use crate::retry;
use crate::service::{Errand, Moment, Reply, Sink, Worker};
use crate::time::SECONDS_PER_DAY;

use super::hostname::Family;

const BOOTSTRAP_IPV4: &str = "https://data.iana.org/rdap/ipv4.json";
const BOOTSTRAP_IPV6: &str = "https://data.iana.org/rdap/ipv6.json";
const BOOTSTRAP_IPV4_CEILING: Ceiling = Ceiling(22_516);
const BOOTSTRAP_IPV6_CEILING: Ceiling = Ceiling(5_904);
pub(crate) const ANSWER_CEILING: Ceiling = Ceiling(73_904);
const LACNIC: &str = "rdap.lacnic.net";
pub(crate) const LACNIC_SPACING: Duration = Duration::from_secs(6);
const RIPE: &str = "rdap.db.ripe.net";
const BUDGET: Duration = PLATFORM_PATIENCE;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Job {
    Bootstrap {
        family: Family,
        address: HttpsAddress,
        ceiling: Ceiling,
        accept: Accept,
    },
    Registration {
        peer: IpAddr,
        address: HttpsAddress,
        ceiling: Ceiling,
        accept: Accept,
    },
}

impl Job {
    pub(crate) fn bootstrap(family: Family) -> Option<Self> {
        let (text, ceiling) = match family {
            Family::Ipv4 => (BOOTSTRAP_IPV4, BOOTSTRAP_IPV4_CEILING),
            Family::Ipv6 => (BOOTSTRAP_IPV6, BOOTSTRAP_IPV6_CEILING),
        };
        Some(Self::Bootstrap {
            family,
            address: base(text).ok()?,
            ceiling,
            accept: Accept::Anything,
        })
    }

    pub(crate) fn registration(base: &HttpsAddress, peer: IpAddr) -> Option<Self> {
        Some(Self::Registration {
            peer,
            address: rdap(base, peer)?,
            ceiling: ANSWER_CEILING,
            accept: Accept::RdapJson,
        })
    }

    pub(crate) fn host(&self) -> &HostName {
        self.address().host()
    }

    pub(crate) fn peer(&self) -> Option<IpAddr> {
        match self {
            Self::Bootstrap { .. } => None,
            Self::Registration { peer, .. } => Some(*peer),
        }
    }

    fn address(&self) -> &HttpsAddress {
        match self {
            Self::Bootstrap { address, .. } | Self::Registration { address, .. } => address,
        }
    }

    fn ceiling(&self) -> Ceiling {
        match self {
            Self::Bootstrap { ceiling, .. } | Self::Registration { ceiling, .. } => *ceiling,
        }
    }

    fn accept(&self) -> Accept {
        match self {
            Self::Bootstrap { accept, .. } | Self::Registration { accept, .. } => *accept,
        }
    }
}

#[derive(Debug)]
pub struct Fetch {
    pub job: Job,
    pub outcome: Result<Vec<u8>, FetchError>,
    pub final_host: HostName,
}

#[derive(Debug)]
pub(crate) struct Courier {
    jobs: Sender<(Job, Errand)>,
    worker: Worker,
}

impl Courier {
    pub(crate) fn has_sent(&self, job: Job, errand: Errand) -> bool {
        self.jobs.send((job, errand)).is_ok()
    }
}

impl Drop for Courier {
    fn drop(&mut self) {
        self.worker.stop();
    }
}

pub(crate) fn base(text: &str) -> Result<HttpsAddress, AddressError> {
    HttpsAddress::parse_list(text)
}

pub(crate) fn rdap(base: &HttpsAddress, address: IpAddr) -> Option<HttpsAddress> {
    (!base.object().contains('?')).then(|| base.with_object(&format!("ip/{address}")))
}

pub(crate) fn start_courier(
    exchange: Box<dyn Exchange>,
    done: Sink<Fetch>,
) -> Result<Courier, String> {
    let (jobs, inbox) = mpsc::channel::<(Job, Errand)>();
    let mut http = Http::new(exchange);
    Worker::spawn("lookups-fetch", None, move |stop| {
        for (job, errand) in inbox {
            let _here = errand.on_this_thread();
            let reply = Reply::new(
                done.clone(),
                Fetch {
                    job: job.clone(),
                    outcome: Err(FetchError::Lost),
                    final_host: job.host().clone(),
                },
            );
            let fetched = panic::catch_unwind(AssertUnwindSafe(|| {
                let mut body = Vec::new();
                let (outcome, final_host) = http.fetch_and_host(
                    &Request {
                        address: job.address(),
                        conditional: Conditional::Unconditional,
                        ceiling: job.ceiling(),
                        accept: job.accept(),
                        budget: BUDGET,
                        stop: Some(stop.flag()),
                    },
                    &mut body,
                );
                (outcome.map(|_| body), final_host)
            }));
            let Ok((outcome, final_host)) = fetched else {
                continue;
            };
            let resolved_host = final_host.unwrap_or_else(|| job.host().clone());
            reply.send(Fetch {
                job,
                outcome,
                final_host: resolved_host,
            });
        }
    })
    .map(|worker| Courier { jobs, worker })
    .map_err(|error| error.to_string())
}

pub(crate) fn spacing(host: &HostName) -> Duration {
    if host.text().eq_ignore_ascii_case(LACNIC) {
        LACNIC_SPACING
    } else {
        Duration::ZERO
    }
}

pub(crate) fn pause_after_refusal(
    host: &HostName,
    wait: Option<Duration>,
    schedule: Duration,
    now: Moment,
) -> Instant {
    let asked = wait.or_else(|| {
        host.text()
            .eq_ignore_ascii_case(RIPE)
            .then(|| until_midnight(now.wall))
    });
    retry::not_before(now.instant, schedule, asked)
}

fn until_midnight(wall: SystemTime) -> Duration {
    let seconds = wall
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    let seconds_per_day = SECONDS_PER_DAY.unsigned_abs();
    let into_day = seconds.checked_rem(seconds_per_day).unwrap_or_default();
    Duration::from_secs(
        seconds_per_day
            .saturating_sub(into_day)
            .checked_rem(seconds_per_day)
            .unwrap_or_default(),
    )
}

#[cfg(test)]
mod tests {
    use crate::test_support::after_epoch;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    use crate::test_support::fixed;
    use proptest::prelude::*;

    use super::{Job, base, pause_after_refusal, rdap, spacing};
    use crate::http::{AddressError, Ceiling, HostName, HttpsAddress};
    use crate::lookups::hostname::Family;
    use crate::service::Moment;
    use crate::test_support;
    use crate::test_support::GOOGLE as GOOGLE_IPV4;

    fn address(text: &str) -> HttpsAddress {
        base(text).expect("the test base is HTTPS with no public address")
    }

    fn at(seconds: u64) -> Moment {
        test_support::moment_at(after_epoch(Duration::from_secs(seconds)))
    }

    #[test]
    fn asks_each_registry_for_the_address_under_its_base() {
        let base = address("https://rdap.lacnic.net/rdap/");
        let job = Job::registration(&base, IpAddr::V4(Ipv4Addr::new(200, 3, 14, 10)));
        assert_eq!(
            job.as_ref().map(|present_job| present_job.host().text()),
            Some("rdap.lacnic.net")
        );
        assert_eq!(
            job.as_ref().and_then(Job::peer),
            Some(IpAddr::V4(Ipv4Addr::new(200, 3, 14, 10)))
        );
        assert_eq!(
            job.map(|present_job| present_job.address().text().to_owned())
                .as_deref(),
            Some("https://rdap.lacnic.net/rdap/ip/200.3.14.10")
        );
        assert_eq!(
            Job::bootstrap(Family::Ipv4).map(|bootstrap_job| bootstrap_job.ceiling()),
            Some(Ceiling(22_516))
        );
        assert_eq!(
            Job::bootstrap(Family::Ipv6).map(|bootstrap_job| bootstrap_job.ceiling()),
            Some(Ceiling(5_904))
        );
        assert_eq!(
            Job::bootstrap(Family::Ipv6)
                .map(|bootstrap_job| bootstrap_job.address().text().to_owned())
                .as_deref(),
            Some("https://data.iana.org/rdap/ipv6.json")
        );
    }

    #[test]
    fn spaces_lacnic_requests_six_seconds_apart_and_no_one_else() {
        let host = |text| HostName::parse(text).expect("a host");
        assert_eq!(spacing(&host("rdap.lacnic.net")), Duration::from_secs(6));
        assert_eq!(spacing(&host("rdap.arin.net")), Duration::ZERO);
        let ported = address("https://rdap.example.net:8443/rdap");
        assert_eq!(ported.host().text(), "rdap.example.net");
        assert_eq!(ported.port(), 8443);
    }

    #[test]
    fn puts_a_peer_address_on_the_rdap_ip_path() {
        let peer = IpAddr::V4(GOOGLE_IPV4);
        assert_eq!(
            rdap(&address("https://rdap.arin.net/registry/"), peer)
                .map(|lookup| lookup.text().to_owned()),
            Some("https://rdap.arin.net/registry/ip/8.8.8.8".to_owned())
        );
        assert_eq!(
            rdap(&address("https://rdap.db.ripe.net"), peer).map(|lookup| lookup.text().to_owned()),
            Some("https://rdap.db.ripe.net/ip/8.8.8.8".to_owned())
        );
        assert_eq!(
            rdap(&address("https://rdap.example/registry?format=json"), peer),
            None
        );
        let peer6 = IpAddr::V6(
            "2001:4860:4860::8888"
                .parse::<Ipv6Addr>()
                .expect("an address"),
        );
        assert_eq!(
            rdap(&address("https://rdap.arin.net/registry/"), peer6)
                .map(|lookup| lookup.text().to_owned()),
            Some("https://rdap.arin.net/registry/ip/2001:4860:4860::8888".to_owned())
        );
    }

    #[test]
    fn refuses_a_base_that_already_asks_a_question() {
        let base = address("https://rdap.example.net/registry?format=json");
        assert_eq!(
            Job::registration(&base, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            None
        );
    }

    #[test]
    fn refuses_a_base_that_carries_a_public_ipv4_address() {
        for text in [
            "https://rdap.arin.net/registry/ip/8.8.8.8",
            "https://rdap.arin.net/registry?ip=8.8.8.8&format=json",
            "https://rdap.arin.net/registry/ip/008.008.008.008",
            "https://rdap.arin.net/registry/v10.8.8.8.8",
        ] {
            assert_eq!(
                base(text),
                Err(AddressError::CarriesAPublicAddress),
                "{text}"
            );
        }
    }

    #[test]
    fn pauses_for_the_later_of_retry_after_and_the_retry_schedule() {
        let now = at(10 * 86_400 + 86_000);
        let minute = Duration::from_mins(1);
        let pause = |host: &str, wait| {
            pause_after_refusal(&HostName::parse(host).expect("a host"), wait, minute, now)
                - now.instant
        };
        let hour = Duration::from_hours(1);
        assert_eq!(pause("rdap.arin.net", Some(hour)), hour);
        assert_eq!(pause("rdap.arin.net", Some(Duration::ZERO)), minute);
        assert_eq!(pause("rdap.arin.net", Some(Duration::MAX)), minute);
        assert_eq!(pause("rdap.db.ripe.net", None), Duration::from_secs(400));
        assert_eq!(pause("rdap.apnic.net", None), minute);
    }

    #[test]
    fn pauses_a_refused_ripe_answer_until_the_next_midnight_and_not_a_whole_day() {
        let pause = |seconds| {
            let now = at(seconds);
            pause_after_refusal(
                &HostName::parse("rdap.db.ripe.net").expect("a host"),
                None,
                Duration::ZERO,
                now,
            ) - now.instant
        };
        assert_eq!(pause(10 * 86_400), Duration::ZERO);
        assert_eq!(pause(10 * 86_400 + 86_399), Duration::from_secs(1));
        assert_eq!(pause(10 * 86_400 + 86_000), Duration::from_secs(400));
    }

    proptest! {
        #![proptest_config(fixed(256))]

        #[test]
        fn reads_any_text_as_a_registry_base_or_refuses_it(
            text in any::<String>(),
            ipv4 in any::<u32>(),
            ipv6 in any::<u128>(),
        ) {
            if let Ok(base) = base(&text) {
                prop_assert!(base.text().starts_with("https://"), "{}", base.text());
                for address in [
                    IpAddr::V4(Ipv4Addr::from_bits(ipv4)),
                    IpAddr::V6(Ipv6Addr::from_bits(ipv6)),
                ] {
                    drop(rdap(&base, address));
                }
            }
        }
    }
}
