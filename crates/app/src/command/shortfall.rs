use std::net::IpAddr;

use sniffer_engine::capture::Fault;
use sniffer_engine::capturing::{Snapshot, StartRefusal};
use sniffer_engine::lists::Failure;
use sniffer_engine::lookups::{Lookup, LookupFailure, Pending};
use sniffer_engine::ping::Ending;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Shortfall {
    Findings(usize),
    Refused(StartRefusal),
    Failed(Fault),
    Unechoed {
        target: IpAddr,
        sent: u32,
    },
    Untraced {
        target: IpAddr,
        ending: Ending,
        last_hop: Option<u8>,
        maximum_hops: u8,
    },
    Untried {
        key: String,
        failure: Option<Failure>,
    },
    Unlooked {
        address: IpAddr,
        missing: Missing,
    },
}

impl Shortfall {
    pub(crate) fn refused(snapshot: &Snapshot) -> Self {
        Self::Refused(
            snapshot
                .start_refusal
                .clone()
                .unwrap_or(StartRefusal::Stopped),
        )
    }

    pub(crate) fn ended(snapshot: &Snapshot) -> Self {
        snapshot.state.failure().map_or_else(
            || Self::refused(snapshot),
            |fault| Self::Failed(fault.clone()),
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Missing {
    Registration(Unanswered),
    Hostname(Unanswered),
    Both {
        registration: Unanswered,
        hostname: Unanswered,
    },
}

impl Missing {
    pub(crate) fn of<Registration, Hostname>(
        registration: &Lookup<Registration>,
        hostname: &Lookup<Hostname>,
    ) -> Option<Self> {
        match (Unanswered::of(registration), Unanswered::of(hostname)) {
            (None, None) => None,
            (Some(registration_left), None) => Some(Self::Registration(registration_left)),
            (None, Some(hostname_left)) => Some(Self::Hostname(hostname_left)),
            (Some(registration_left), Some(hostname_left)) => Some(Self::Both {
                registration: registration_left,
                hostname: hostname_left,
            }),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unanswered {
    Waiting,
    Offline,
    Failed(LookupFailure),
}

impl Unanswered {
    fn of<T>(lookup: &Lookup<T>) -> Option<Self> {
        match lookup {
            Lookup::Pending(Pending::Queued { .. } | Pending::InFlight { .. }) => {
                Some(Self::Waiting)
            }
            Lookup::Pending(Pending::Retrying { reason, .. }) | Lookup::Failed(reason) => {
                Some(Self::Failed(reason.clone()))
            }
            Lookup::Offline => Some(Self::Offline),
            Lookup::Nothing | Lookup::Found(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use sniffer_engine::lookups::{Lookup, LookupFailure};

    use super::{Missing, Unanswered};

    #[test]
    fn names_only_the_lookups_left_unanswered() {
        let answered: Lookup<()> = Lookup::Found(());
        let empty: Lookup<()> = Lookup::Nothing;
        let offline: Lookup<()> = Lookup::Offline;
        let failed: Lookup<()> = Lookup::Failed(LookupFailure::NoRegistry);
        assert_eq!(Missing::of(&answered, &empty), None);
        assert_eq!(
            Missing::of(&offline, &answered),
            Some(Missing::Registration(Unanswered::Offline))
        );
        assert_eq!(
            Missing::of(&empty, &failed),
            Some(Missing::Hostname(Unanswered::Failed(
                LookupFailure::NoRegistry
            )))
        );
        assert_eq!(
            Missing::of(&failed, &offline),
            Some(Missing::Both {
                registration: Unanswered::Failed(LookupFailure::NoRegistry),
                hostname: Unanswered::Offline,
            })
        );
    }
}
