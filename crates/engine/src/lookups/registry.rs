use std::net::Ipv4Addr;
use std::panic::{self, AssertUnwindSafe};
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::http::{
    Accept, Ceiling, Conditional, Exchange, FetchError, Http, HttpsAddress, Request, RetryAfter,
    Validators,
};
use crate::service::{Moment, Reply, Sink};

const BOOTSTRAP: &str = "https://data.iana.org/rdap/ipv4.json";
const BOOTSTRAP_CEILING: Ceiling = Ceiling(22_516);
const ANSWER_CEILING: Ceiling = Ceiling(73_904);
const LACNIC: &str = "rdap.lacnic.net";
const LACNIC_SPACING: Duration = Duration::from_secs(6);
const RIPE: &str = "rdap.db.ripe.net";
const SECONDS_PER_DAY: u64 = 24 * 60 * 60;
const BUDGET: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wanted {
    Bootstrap,
    Registration(Ipv4Addr),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    pub wanted: Wanted,
    address: HttpsAddress,
    ceiling: Ceiling,
    accept: Accept,
}

impl Job {
    pub(crate) fn bootstrap() -> Option<Self> {
        Some(Self {
            wanted: Wanted::Bootstrap,
            address: HttpsAddress::parse(BOOTSTRAP).ok()?,
            ceiling: BOOTSTRAP_CEILING,
            accept: Accept::Anything,
        })
    }

    pub(crate) fn registration(base: &HttpsAddress, address: Ipv4Addr) -> Option<Self> {
        Some(Self {
            wanted: Wanted::Registration(address),
            address: HttpsAddress::rdap(base, address)?,
            ceiling: ANSWER_CEILING,
            accept: Accept::RdapJson,
        })
    }

    pub(crate) fn host(&self) -> &str {
        host(&self.address)
    }
}

pub struct Fetch {
    pub job: Job,
    pub outcome: Result<Vec<u8>, FetchError>,
}

pub(crate) fn start_courier(
    exchange: Box<dyn Exchange>,
    done: Sink<Fetch>,
) -> Result<Sender<Job>, String> {
    let (jobs, inbox) = mpsc::channel::<Job>();
    let mut http = Http::new(exchange);
    thread::Builder::new()
        .name("lookups-fetch".to_owned())
        .spawn(move || {
            for job in inbox {
                let reply = Reply::new(
                    done.clone(),
                    Fetch {
                        job: job.clone(),
                        outcome: Err(FetchError::Lost),
                    },
                );
                let fetched = panic::catch_unwind(AssertUnwindSafe(|| {
                    let mut body = Vec::new();
                    http.fetch(
                        &Request {
                            address: &job.address,
                            validators: &Validators::default(),
                            conditional: Conditional::Unconditional,
                            ceiling: job.ceiling,
                            accept: job.accept,
                            budget: BUDGET,
                            stop: None,
                        },
                        &mut body,
                    )
                    .map(|_| body)
                }));
                let Ok(outcome) = fetched else {
                    continue;
                };
                reply.send(Fetch { job, outcome });
            }
        })
        .map(|_| jobs)
        .map_err(|error| error.to_string())
}

pub(crate) fn host(base: &HttpsAddress) -> &str {
    let text = base.text();
    let after_scheme = text.get("https://".len()..).unwrap_or(text);
    after_scheme
        .split(['/', '?', ':'])
        .next()
        .unwrap_or(after_scheme)
}

pub(crate) fn spacing(host: &str) -> Duration {
    if host.eq_ignore_ascii_case(LACNIC) {
        LACNIC_SPACING
    } else {
        Duration::ZERO
    }
}

pub(crate) fn pause_after_refusal(
    host: &str,
    retry_after: Option<RetryAfter>,
    schedule: Duration,
    now: Moment,
) -> Instant {
    let wait = match retry_after {
        Some(RetryAfter::Delay(delay)) => delay,
        Some(RetryAfter::At(time)) => time.duration_since(now.wall).unwrap_or(Duration::ZERO),
        None if host.eq_ignore_ascii_case(RIPE) => until_midnight(now.wall),
        None => Duration::ZERO,
    };
    let scheduled = now.instant.checked_add(schedule).unwrap_or(now.instant);
    now.instant
        .checked_add(wait)
        .map_or(scheduled, |asked| asked.max(scheduled))
}

fn until_midnight(wall: SystemTime) -> Duration {
    let seconds = wall
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    Duration::from_secs(SECONDS_PER_DAY - seconds % SECONDS_PER_DAY)
}

pub(crate) fn describe(error: &FetchError) -> String {
    match error {
        FetchError::Unreachable(reason) => format!("Couldn't reach the registry: {reason}"),
        FetchError::Status { code, .. } => format!("The registry answered {code}"),
        FetchError::TimedOut => "The registry didn't answer in time".to_owned(),
        FetchError::Lost => "The lookup thread stopped before it answered".to_owned(),
        other => format!("The registry's answer failed: {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use super::{Job, describe, host, pause_after_refusal, spacing};
    use crate::http::{Ceiling, FetchError, HttpsAddress, RetryAfter};
    use crate::service::Moment;

    fn at(seconds: u64) -> Moment {
        Moment {
            instant: Instant::now(),
            wall: UNIX_EPOCH + Duration::from_secs(seconds),
        }
    }

    #[test]
    fn asks_each_registry_for_the_address_under_its_base() {
        let base = HttpsAddress::parse("https://rdap.lacnic.net/rdap/").expect("an HTTPS base");
        let job = Job::registration(&base, Ipv4Addr::new(200, 3, 14, 10));
        assert_eq!(job.as_ref().map(Job::host), Some("rdap.lacnic.net"));
        assert_eq!(
            job.map(|job| job.address.text().to_owned()).as_deref(),
            Some("https://rdap.lacnic.net/rdap/ip/200.3.14.10")
        );
        assert_eq!(
            Job::bootstrap().map(|job| job.ceiling),
            Some(Ceiling(22_516))
        );
    }

    #[test]
    fn spaces_lacnic_requests_six_seconds_apart_and_no_one_else() {
        assert_eq!(spacing("rdap.lacnic.net"), Duration::from_secs(6));
        assert_eq!(spacing("rdap.arin.net"), Duration::ZERO);
        let ported =
            HttpsAddress::parse("https://rdap.example.net:8443/rdap").expect("an HTTPS base");
        assert_eq!(host(&ported), "rdap.example.net");
    }

    #[test]
    fn pauses_for_the_later_of_retry_after_and_the_retry_schedule() {
        let now = at(10 * 86_400 + 86_000);
        let minute = Duration::from_mins(1);
        let pause =
            |host, retry_after| pause_after_refusal(host, retry_after, minute, now) - now.instant;
        let hour = Duration::from_hours(1);
        assert_eq!(pause("rdap.arin.net", Some(RetryAfter::Delay(hour))), hour);
        assert_eq!(
            pause("rdap.arin.net", Some(RetryAfter::At(now.wall + hour))),
            hour
        );
        assert_eq!(
            pause("rdap.arin.net", Some(RetryAfter::Delay(Duration::ZERO))),
            minute
        );
        assert_eq!(
            pause(
                "rdap.arin.net",
                Some(RetryAfter::At(SystemTime::UNIX_EPOCH))
            ),
            minute
        );
        assert_eq!(
            pause("rdap.arin.net", Some(RetryAfter::Delay(Duration::MAX))),
            minute
        );
        assert_eq!(pause("rdap.db.ripe.net", None), Duration::from_secs(400));
        assert_eq!(pause("rdap.apnic.net", None), minute);
    }

    #[test]
    fn describes_each_failure_in_words() {
        assert_eq!(
            describe(&FetchError::Unreachable("timed out".to_owned())),
            "Couldn't reach the registry: timed out"
        );
        assert_eq!(
            describe(&FetchError::Status {
                code: 503,
                retry_after: None
            }),
            "The registry answered 503"
        );
        assert_eq!(
            describe(&FetchError::TooLarge(Ceiling(73_904))),
            "The registry's answer failed: TooLarge(Ceiling(73904))"
        );
        assert_eq!(
            describe(&FetchError::TimedOut),
            "The registry didn't answer in time"
        );
    }
}
