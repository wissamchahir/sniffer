use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::SystemTime;

use crate::devices::Device;
use crate::lists::hiding::{Observed, Rule, RuleBook};
use crate::lists::ip_types::Classification;
use crate::location::Place;
use crate::lookups::{Answered, Hostname, Lookup};
use crate::peers::{Peer, Traffic};
use crate::session::{Kind, State};
use crate::sniffer::Sniffer;
use crate::storage::Problem;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionSighting {
    pub kind: Kind,
    pub state: State,
    pub rejoins: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrafficSighting {
    pub sent: Traffic,
    pub received: Traffic,
    pub last_packet: SystemTime,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sighting<'book> {
    pub address: Ipv4Addr,
    pub traffic: Option<TrafficSighting>,
    pub place: Option<Place>,
    pub classification: Classification<'static>,
    pub organization: Option<String>,
    pub hostname: Option<Hostname>,
    pub label: Option<String>,
    pub hidden_by: Option<&'book Rule>,
    pub session: Option<SessionSighting>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSighting {
    pub device: Device,
    pub maker: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sightings<'book> {
    pub rows: Vec<Sighting<'book>>,
    pub devices: Vec<DeviceSighting>,
    pub is_measured: bool,
    pub problems: Vec<Problem>,
}

fn ipv4(address: IpAddr) -> Option<Ipv4Addr> {
    match address {
        IpAddr::V4(address) => Some(address),
        IpAddr::V6(_) => None,
    }
}

impl Sniffer {
    #[must_use]
    pub fn sightings<'book>(&self, book: &'book RuleBook) -> Sightings<'book> {
        let (peers, devices) = self.capture.read(|capturing| {
            (
                capturing.peers().iter().copied().collect::<Vec<_>>(),
                capturing.devices().iter().copied().collect::<Vec<_>>(),
            )
        });
        let addresses: Vec<Ipv4Addr> = peers.iter().map(|peer| peer.address).collect();
        let by_address = peers.into_iter().map(|peer| (peer.address, peer)).collect();
        self.join(Some(book), &addresses, &by_address, &devices)
    }

    #[must_use]
    pub fn sightings_of(&self, addresses: &[Ipv4Addr]) -> Sightings<'_> {
        self.join(None, addresses, &HashMap::new(), &[])
    }

    fn join<'book>(
        &self,
        book: Option<&'book RuleBook>,
        addresses: &[Ipv4Addr],
        peers: &HashMap<Ipv4Addr, Peer>,
        devices: &[Device],
    ) -> Sightings<'book> {
        let (answered, hostnames) = self.answers(addresses);
        let (observed, places, devices) = self.listed(addresses, &answered, devices);
        let (labels, problems) = self.labels(addresses);
        let session = self.sessions(addresses);
        let rows: Vec<(Observed, Option<&Rule>)> = match book {
            Some(book) => {
                let sorted = book.sort(observed);
                let mut rows: Vec<(Observed, Option<&Rule>)> =
                    sorted.shown.into_iter().map(|peer| (peer, None)).collect();
                rows.extend(
                    sorted
                        .hidden
                        .into_iter()
                        .map(|(peer, rule)| (peer, Some(rule))),
                );
                rows
            }
            None => observed.into_iter().map(|peer| (peer, None)).collect(),
        };
        Sightings {
            rows: rows
                .into_iter()
                .filter_map(|(observed, hidden_by)| {
                    let address = ipv4(observed.address)?;
                    Some(Sighting {
                        address,
                        traffic: peers.get(&address).map(|peer| TrafficSighting {
                            sent: peer.sent,
                            received: peer.received,
                            last_packet: peer.last_packet,
                        }),
                        place: places.get(&address).cloned(),
                        classification: observed.classification,
                        organization: observed.organization,
                        hostname: hostnames.get(&address).cloned(),
                        label: labels.get(&address).cloned(),
                        hidden_by,
                        session: session
                            .as_ref()
                            .and_then(|session| session.get(&address))
                            .copied(),
                    })
                })
                .collect(),
            devices,
            is_measured: session.is_some(),
            problems,
        }
    }

    fn answers(&self, addresses: &[Ipv4Addr]) -> (Answered, HashMap<Ipv4Addr, Hostname>) {
        self.lookups.read(|lookups| {
            let answered = lookups.answered(addresses.iter().copied());
            let hostnames: HashMap<Ipv4Addr, Hostname> = addresses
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
        addresses: &[Ipv4Addr],
        answered: &Answered,
        devices: &[Device],
    ) -> (Vec<Observed>, HashMap<Ipv4Addr, Place>, Vec<DeviceSighting>) {
        self.lists.read(|lists| {
            let observed: Vec<Observed> = addresses
                .iter()
                .map(|address| lists.observe(*address, answered))
                .collect();
            let places: HashMap<Ipv4Addr, Place> = addresses
                .iter()
                .filter_map(|address| lists.place(*address).map(|place| (*address, place)))
                .collect();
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

    fn labels(&self, addresses: &[Ipv4Addr]) -> (HashMap<Ipv4Addr, String>, Vec<Problem>) {
        self.storage.read(|stored| {
            let labels: HashMap<Ipv4Addr, String> = addresses
                .iter()
                .filter_map(|address| {
                    let label = stored.notebook.peer((*address).into())?.label.as_ref()?;
                    Some((*address, label.text.clone()))
                })
                .collect();
            let problems: Vec<Problem> = stored
                .unavailable
                .iter()
                .chain(&stored.history)
                .chain(&stored.warnings)
                .cloned()
                .collect();
            (labels, problems)
        })
    }

    fn sessions(&self, addresses: &[Ipv4Addr]) -> Option<HashMap<Ipv4Addr, SessionSighting>> {
        self.session().map(|handle| {
            handle.read(|model| {
                addresses
                    .iter()
                    .filter_map(|address| {
                        let peer = model.peer(*address)?;
                        Some((
                            *address,
                            SessionSighting {
                                kind: peer.kind,
                                state: peer.state,
                                rejoins: peer.rejoins,
                            },
                        ))
                    })
                    .collect()
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::ipv4;

    #[test]
    fn names_an_ipv4_peer_and_skips_an_ipv6_one_until_the_peer_table_takes_it() {
        assert_eq!(
            ipv4("203.0.113.7".parse().expect("an address")),
            Some(Ipv4Addr::new(203, 0, 113, 7))
        );
        assert_eq!(ipv4("2001:db8::1".parse().expect("an address")), None);
    }
}
