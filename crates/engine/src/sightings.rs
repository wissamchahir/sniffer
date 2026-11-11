use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use crate::devices::Device;
use crate::lists::Lists;
use crate::lists::hiding::{Observed, Rule, RuleBook};
use crate::lists::ip_types::Classification;
use crate::location::Place;
use crate::lookups::{AnswerSet, Lookup, ResolvedHostname};
use crate::peers::{Peer, Traffic};
use crate::rates::Rates;
use crate::session::{Kind, State};
use crate::sniffer::Sniffer;
use crate::storage::Problem;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionSighting {
    pub kind: Kind,
    pub state: State,
    pub rejoins: u32,
    pub first_seen: SystemTime,
    pub last_seen: SystemTime,
    pub last_rejoin: Option<SystemTime>,
    pub stayed: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrafficSighting {
    pub sent: Traffic,
    pub received: Traffic,
    pub sent_rates: Rates,
    pub received_rates: Rates,
    pub last_packet: SystemTime,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sighting {
    pub address: IpAddr,
    pub traffic: Option<TrafficSighting>,
    pub place: Option<Place>,
    pub classification: Classification<'static>,
    pub organization: Option<String>,
    pub hostname: Option<ResolvedHostname>,
    pub label: Option<String>,
    pub hidden_by: Option<Rule>,
    pub session: Option<SessionSighting>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSighting {
    pub device: Device,
    pub maker: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sightings {
    pub rows: Vec<Sighting>,
    pub devices: Vec<DeviceSighting>,
    pub is_measured: bool,
    pub problems: Vec<Problem>,
}

impl Sniffer {
    #[must_use]
    pub fn sightings(&self) -> Sightings {
        let book = self
            .storage_handle()
            .read(|stored| stored.rules.book().clone());
        let (peers, devices) = self.capture_handle().read(|capturing| {
            (
                capturing.peers().iter().copied().collect::<Vec<_>>(),
                capturing.devices().iter().copied().collect::<Vec<_>>(),
            )
        });
        let addresses: Vec<IpAddr> = peers.iter().map(|peer| peer.address).collect();
        let by_address = peers.into_iter().map(|peer| (peer.address, peer)).collect();
        self.join(Some(&book), &addresses, &by_address, &devices)
    }

    #[must_use]
    pub fn sightings_of(&self, addresses: &[IpAddr]) -> Sightings {
        self.join(None, addresses, &HashMap::new(), &[])
    }

    fn join(
        &self,
        book: Option<&RuleBook>,
        addresses: &[IpAddr],
        peers: &HashMap<IpAddr, Peer>,
        devices: &[Device],
    ) -> Sightings {
        let (answered, hostnames) = self.answers(addresses);
        let (observed, places, devices) = self.listed(addresses, &answered, devices);
        let (labels, problems) = self.labels(addresses);
        let session = self.sessions(addresses);
        let (shown, hidden): (Vec<Observed>, Vec<(Observed, &Rule)>) = match book {
            Some(book) => {
                let sorted = book.sort(observed);
                (sorted.shown, sorted.hidden)
            }
            None => (observed, Vec::new()),
        };
        let rows: Vec<(Observed, Option<&Rule>)> = shown
            .into_iter()
            .map(|observed| (observed, None))
            .chain(
                hidden
                    .into_iter()
                    .map(|(observed, rule)| (observed, Some(rule))),
            )
            .collect();
        Sightings {
            rows: rows
                .into_iter()
                .map(|(observed, hidden_by)| Sighting {
                    address: observed.address,
                    traffic: peers.get(&observed.address).map(|peer| TrafficSighting {
                        sent: peer.sent,
                        received: peer.received,
                        sent_rates: peer.sent_rates,
                        received_rates: peer.received_rates,
                        last_packet: peer.last_packet,
                    }),
                    place: places.get(&observed.address).cloned(),
                    classification: observed.classification,
                    organization: observed.organization,
                    hostname: hostnames.get(&observed.address).cloned(),
                    label: labels.get(&observed.address).cloned(),
                    hidden_by: hidden_by.cloned(),
                    session: session
                        .as_ref()
                        .and_then(|session| session.get(&observed.address))
                        .copied(),
                })
                .collect(),
            devices,
            is_measured: session.is_some(),
            problems,
        }
    }

    fn answers(&self, addresses: &[IpAddr]) -> (AnswerSet, HashMap<IpAddr, ResolvedHostname>) {
        self.lookups_handle().read(|lookups| {
            let answered = lookups.answered(addresses.iter().copied());
            let hostnames: HashMap<IpAddr, ResolvedHostname> = addresses
                .iter()
                .filter_map(|address| match lookups.answers(*address)?.hostname {
                    Lookup::Found(hostname) => Some((*address, hostname)),
                    Lookup::Pending(_) | Lookup::Offline | Lookup::Failed(_) | Lookup::Nothing => {
                        None
                    }
                })
                .collect();
            (answered, hostnames)
        })
    }

    fn listed(
        &self,
        addresses: &[IpAddr],
        answered: &AnswerSet,
        devices: &[Device],
    ) -> (Vec<Observed>, HashMap<IpAddr, Place>, Vec<DeviceSighting>) {
        self.lists_handle().read(|lists| {
            let observed: Vec<Observed> = addresses
                .iter()
                .map(|address| lists.observe(*address, answered))
                .collect();
            let places = places(lists, addresses);
            let devices: Vec<DeviceSighting> = devices
                .iter()
                .map(|device| DeviceSighting {
                    device: *device,
                    maker: lists.maker(device.hardware),
                })
                .collect();
            (observed, places, devices)
        })
    }

    fn labels(&self, addresses: &[IpAddr]) -> (HashMap<IpAddr, String>, Vec<Problem>) {
        self.storage_handle().read(|stored| {
            let labels: HashMap<IpAddr, String> = addresses
                .iter()
                .filter_map(|address| {
                    let label = stored.label(*address)?;
                    Some((*address, label.text.clone()))
                })
                .collect();
            let problems: Vec<Problem> = stored
                .notebook_problem
                .iter()
                .chain(&stored.history_problem)
                .chain(&stored.warnings)
                .cloned()
                .collect();
            (labels, problems)
        })
    }

    fn sessions(&self, addresses: &[IpAddr]) -> Option<HashMap<IpAddr, SessionSighting>> {
        self.session_handle().map(|handle| {
            handle.read(|model| {
                addresses
                    .iter()
                    .filter_map(|address| {
                        let peer = model.peer(*address)?;
                        let times = peer.times;
                        Some((
                            *address,
                            SessionSighting {
                                kind: peer.kind,
                                state: peer.state,
                                rejoins: peer.rejoins,
                                first_seen: times.first_seen,
                                last_seen: times.last_seen,
                                last_rejoin: times.last_rejoin,
                                stayed: times.stayed,
                            },
                        ))
                    })
                    .collect()
            })
        })
    }
}

fn places(lists: &Lists, addresses: &[IpAddr]) -> HashMap<IpAddr, Place> {
    let locations = lists.locations();
    addresses
        .iter()
        .filter_map(|address| locations.place(*address).map(|place| (*address, place)))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::places;
    use crate::lists::details::holding;
    use crate::location::Place;
    use crate::test_support::fixtures::CITIES;

    #[test]
    fn places_two_peers_from_one_location_snapshot() {
        let lists = holding(&[("dbip-city-lite", CITIES)]);
        let addresses = [
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 5)),
        ];
        let snapshot_count = lists.snapshot_count();
        let places = places(&lists, &addresses);
        assert_eq!(
            lists.snapshot_count() - snapshot_count,
            1,
            "one location snapshot for the frame"
        );
        let helsinki = Place {
            region: Some("Uusimaa".to_owned()),
            city: Some("Helsinki".to_owned()),
        };
        assert_eq!(places.get(&addresses[0]), Some(&helsinki));
        assert_eq!(places.get(&addresses[1]), Some(&helsinki));
    }
}
