use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use crate::analysis::Spread;
use crate::charts::Second;
use crate::devices::{Device, Devices};
use crate::hiding::Rule;
use crate::hops::HopTrail;
use crate::lists::Lists;
use crate::lists::Observed;
use crate::lists::details::Located;
use crate::lists::ip_types::{Classification, Matched};
use crate::location::{Country, Locations, NetworkName, Place};
use crate::lookups::{AnswerSet, Heard, Lookup, Lookups, Registration, ResolvedHostname};
use crate::peers::{Peer, Peers, Traffic};
use crate::ports::PortTrail;
use crate::processes::ProcessName;
use crate::rates::{Factors, Rate, Rates, factors};
use crate::session::{Kind, Lobby, Member, Owner, State};
use crate::source::{Source, Sourced};
use crate::storage::Problem;

pub(crate) type SourcedHostnames = HashMap<IpAddr, Sourced<ResolvedHostname>>;
pub(crate) type SourcedRegistrations = HashMap<IpAddr, Sourced<Registration>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionSighting {
    pub kind: Kind,
    pub state: State,
    pub rejoins: u32,
    pub first_seen: SystemTime,
    pub last_seen: SystemTime,
    pub last_rejoin: Option<SystemTime>,
    pub stayed: Duration,
    pub stay_started: Second,
}

impl SessionSighting {
    pub(crate) fn of(member: Member<'_>) -> Self {
        let times = member.times;
        Self {
            kind: member.kind,
            state: member.state,
            rejoins: u32::try_from(times.rejoins).unwrap_or(u32::MAX),
            first_seen: times.first_seen,
            last_seen: times.last_seen,
            last_rejoin: times.last_rejoin,
            stayed: times.stayed,
            stay_started: member.latest.first_second,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrafficSighting {
    pub sent: Traffic,
    pub received: Traffic,
    pub sent_rates: Rates,
    pub received_rates: Rates,
    pub remote_ports: PortTrail,
    pub local_ports: PortTrail,
    pub remote_players: usize,
    pub received_gaps: Option<Spread>,
    pub hops: Option<HopTrail>,
    pub first_packet: SystemTime,
    pub last_packet: SystemTime,
}

impl TrafficSighting {
    pub(crate) fn of(peer: &Peer) -> Self {
        Self {
            sent: peer.flow.sent,
            received: peer.flow.received,
            sent_rates: peer.flow.sent_rates,
            received_rates: peer.flow.received_rates,
            remote_ports: peer.flow.remote_ports,
            local_ports: peer.flow.local_ports,
            remote_players: peer.flow.remote_players.count(),
            received_gaps: peer.flow.received_gaps.spread(),
            hops: peer.flow.hops,
            first_packet: peer.first_packet,
            last_packet: peer.last_packet,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sighting {
    pub address: IpAddr,
    pub traffic: Option<TrafficSighting>,
    pub country: Option<Country>,
    pub country_source: Option<Source>,
    pub place: Option<Place>,
    pub place_source: Option<Source>,
    pub network: Option<NetworkName>,
    pub network_source: Option<Source>,
    pub classification: Classification<'static>,
    pub classification_source: Option<Source>,
    pub owner: Owner,
    pub is_tunnel: bool,
    pub organization: Option<String>,
    pub organization_source: Option<Source>,
    pub hostname: Option<ResolvedHostname>,
    pub hostname_source: Option<Source>,
    pub label: Option<String>,
    pub note: Option<String>,
    pub seen_before: Option<u64>,
    pub hidden_by: Option<Rule>,
    pub session: Option<SessionSighting>,
    pub process: Option<ProcessName>,
    pub rate_factors: Option<Factors>,
}

impl Sighting {
    #[must_use]
    pub fn is_hidden(&self) -> bool {
        self.hidden_by.is_some()
    }

    #[must_use]
    pub fn is_shown(&self) -> bool {
        self.hidden_by.is_none()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSighting {
    pub device: Device,
    pub maker: Option<Sourced<String>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sightings {
    pub rows: Vec<Sighting>,
    pub devices: Vec<DeviceSighting>,
    pub measured: Option<Measured>,
    pub problems: Vec<Problem>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Measured {
    pub lobby: Option<Lobby>,
}

impl Sightings {
    #[must_use]
    pub const fn is_measured(&self) -> bool {
        self.measured.is_some()
    }

    #[must_use]
    pub fn lobby(&self) -> Option<Lobby> {
        let measured = self.measured?;
        measured.lobby
    }
}

pub(crate) struct Placings(HashMap<IpAddr, (usize, Located)>);

impl Placings {
    pub(crate) fn fill(&self, observed: &mut [Observed], peers: &Peers) {
        for peer in observed {
            peer.country = self.country_code(peer.address);
            peer.ports = peers
                .get(peer.address)
                .map_or_else(Vec::new, |found| found.flow.remote_port_list());
        }
    }

    pub(crate) fn country_code(&self, address: IpAddr) -> Option<String> {
        let (_, located) = self.0.get(&address)?;
        located
            .country
            .as_ref()
            .map(|country| country.value.code.clone())
    }

    pub(crate) fn take(&mut self, address: IpAddr) -> Located {
        let Entry::Occupied(mut entry) = self.0.entry(address) else {
            return Located::default();
        };
        let (left, located) = entry.get_mut();
        if *left > 1 {
            *left = left.saturating_sub(1);
            return located.clone();
        }
        entry.remove().1
    }
}

#[derive(Debug, Default)]
pub(crate) struct Remembered {
    revision: u64,
    placed: HashMap<IpAddr, Located>,
    observed: HashMap<IpAddr, (Option<Heard>, Observed)>,
    #[cfg(test)]
    pub(crate) fresh: usize,
    #[cfg(test)]
    pub(crate) classified: usize,
}

impl Remembered {
    fn follow(&mut self, revision: u64) {
        if self.revision != revision {
            self.placed.clear();
            self.observed.clear();
            self.revision = revision;
        }
    }

    pub(crate) fn observed(&mut self, request: Request<'_>, answered: &AnswerSet) -> Vec<Observed> {
        let Request {
            revision,
            lists,
            locations,
            addresses,
        } = request;
        self.follow(revision);
        let mut kept: HashMap<IpAddr, (Option<Heard>, Observed)> =
            HashMap::with_capacity(addresses.len());
        let observed = addresses
            .iter()
            .map(|address| {
                if let Some((_, repeated)) = kept.get(address) {
                    return repeated.clone();
                }
                let heard = answered.about(*address);
                let (known, observed) = match self.observed.remove(address) {
                    Some((known, observed)) if known.as_ref() == heard => (known, observed),
                    Some(_) | None => {
                        #[cfg(test)]
                        {
                            self.classified = self.classified.saturating_add(1);
                        }
                        (
                            heard.cloned(),
                            lists.observe_in(locations, *address, answered),
                        )
                    }
                };
                kept.insert(*address, (known, observed.clone()));
                observed
            })
            .collect();
        self.observed = kept;
        observed
    }

    pub(crate) fn located(&mut self, request: Request<'_>) -> Placings {
        let Request {
            revision,
            lists,
            locations,
            addresses,
        } = request;
        self.follow(revision);
        let mut kept = HashMap::with_capacity(addresses.len());
        let mut placings = HashMap::with_capacity(addresses.len());
        for address in addresses {
            let placing = placings.entry(*address).or_insert_with(|| {
                let located = self.placed.remove(address).unwrap_or_else(|| {
                    #[cfg(test)]
                    {
                        self.fresh = self.fresh.saturating_add(1);
                    }
                    lists.located_in(locations, *address)
                });
                kept.insert(*address, located.clone());
                (0, located)
            });
            placing.0 = usize::saturating_add(placing.0, 1);
        }
        self.placed = kept;
        Placings(placings)
    }
}

pub(crate) struct RowContext<'peers> {
    pub(crate) located: Placings,
    pub(crate) hostnames: SourcedHostnames,
    pub(crate) registrations: SourcedRegistrations,
    pub(crate) labels: HashMap<IpAddr, String>,
    pub(crate) notes: HashMap<IpAddr, String>,
    pub(crate) session: Option<HashMap<IpAddr, SessionSighting>>,
    pub(crate) peers: &'peers Peers,
}

impl RowContext<'_> {
    pub(crate) fn sighting(
        &mut self,
        observed: Observed,
        hidden_by: Option<&Rule>,
        owner: Owner,
    ) -> Sighting {
        let address = observed.address;
        let Located {
            country,
            place,
            network,
            is_tunnel,
        } = self.located.take(address);
        let registration = self.registrations.get(&address);
        let hostname = self.hostnames.get(&address);
        let classification_source =
            classification_source(&observed, &self.hostnames, &self.registrations);
        let (organization, organization_source) = organization_of(registration);
        Sighting {
            address,
            traffic: self.peers.get(address).map(TrafficSighting::of),
            country_source: country
                .as_ref()
                .map(|present_country| present_country.source),
            country: country.map(|present_country| present_country.value),
            place_source: place.as_ref().map(|present_place| present_place.source),
            place: place.map(|present_place| present_place.value),
            network_source: network
                .as_ref()
                .map(|present_network| present_network.source),
            network: network.map(|present_network| present_network.value),
            classification: observed.classification,
            classification_source,
            is_tunnel,
            owner,
            organization,
            organization_source,
            hostname: hostname.map(|present_hostname| present_hostname.value.clone()),
            hostname_source: hostname.map(|present_hostname| present_hostname.source),
            label: self.labels.get(&address).cloned(),
            note: self.notes.get(&address).cloned(),
            seen_before: None,
            hidden_by: hidden_by.cloned(),
            session: self
                .session
                .as_ref()
                .and_then(|present_session| present_session.get(&address))
                .copied(),
            process: self.peers.process(address).cloned(),
            rate_factors: None,
        }
    }
}

pub(crate) struct Notebook {
    pub(crate) labels: HashMap<IpAddr, String>,
    pub(crate) notes: HashMap<IpAddr, String>,
    pub(crate) problems: Vec<Problem>,
}

pub(crate) struct LookedUp {
    pub(crate) answers: AnswerSet,
    pub(crate) hostnames: SourcedHostnames,
    pub(crate) registrations: SourcedRegistrations,
}

#[derive(Clone, Copy)]
pub(crate) struct Request<'run> {
    pub(crate) revision: u64,
    pub(crate) lists: &'run Lists,
    pub(crate) locations: &'run Locations,
    pub(crate) addresses: &'run [IpAddr],
}

pub(crate) struct Listed {
    pub(crate) observed: Vec<Observed>,
    pub(crate) located: Placings,
    pub(crate) devices: Vec<DeviceSighting>,
}

pub(crate) fn give_rate_factors(rows: &mut [Sighting], now: SystemTime) {
    let mut counted: Vec<&mut Sighting> = rows
        .iter_mut()
        .filter(|sighting| sighting.is_shown() && sighting.traffic.is_some())
        .collect();
    let rates: Vec<Rate> = counted
        .iter()
        .filter_map(|sighting| sighting.traffic)
        .map(|traffic| {
            traffic
                .sent_rates
                .at(now)
                .plus(traffic.received_rates.at(now))
        })
        .collect();
    for (sighting, found) in counted.iter_mut().zip(factors(&rates)) {
        sighting.rate_factors = found;
    }
}

pub(crate) fn sourced_maps(addresses: &[IpAddr], lookups: &Lookups) -> LookedUp {
    let answered = lookups.answered(addresses.iter().copied());
    let mut hostnames = HashMap::new();
    let mut registrations = HashMap::new();
    for address in addresses {
        let Some(answers) = lookups.sourced_answers(*address) else {
            continue;
        };
        if let Lookup::Found(hostname) = answers.hostname {
            hostnames.insert(*address, hostname);
        }
        if let Lookup::Found(registration) = answers.registration {
            registrations.insert(*address, registration);
        }
    }
    LookedUp {
        answers: answered,
        hostnames,
        registrations,
    }
}

pub(crate) fn organization_of(
    registration: Option<&Sourced<Registration>>,
) -> (Option<String>, Option<Source>) {
    (
        registration.and_then(|present_registration| {
            present_registration.value.organization().map(str::to_owned)
        }),
        registration.map(|present_registration| present_registration.source),
    )
}

pub(crate) fn owned_texts<'text>(
    addresses: &[IpAddr],
    read: impl Fn(IpAddr) -> Option<&'text str>,
) -> HashMap<IpAddr, String> {
    addresses
        .iter()
        .filter_map(|&address| Some((address, read(address)?.to_owned())))
        .collect()
}

pub(crate) fn listings(
    lists: &Lists,
    revision: u64,
    remembered: &mut Remembered,
    addresses: &[IpAddr],
    answered: &AnswerSet,
    devices: &Devices,
) -> Listed {
    let locations = lists.locations();
    let request = Request {
        revision,
        lists,
        locations: &locations,
        addresses,
    };
    let observed = remembered.observed(request, answered);
    let located = remembered.located(request);
    let device_sightings: Vec<DeviceSighting> = devices
        .iter()
        .map(|device| DeviceSighting {
            device: *device,
            maker: lists.sourced_maker(device.hardware),
        })
        .collect();
    Listed {
        observed,
        located,
        devices: device_sightings,
    }
}

pub(crate) fn classification_source(
    observed: &Observed,
    hostnames: &SourcedHostnames,
    registrations: &SourcedRegistrations,
) -> Option<Source> {
    observed
        .classification_source
        .or_else(|| match observed.classification.matched() {
            Matched::Hostname => hostnames
                .get(&observed.address)
                .map(|hostname| hostname.source),
            Matched::Registration => registrations
                .get(&observed.address)
                .map(|registration| registration.source),
            Matched::List(_)
            | Matched::Company { .. }
            | Matched::Network { .. }
            | Matched::Nothing => None,
        })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};

    use super::{
        Listed, LookedUp, Placings, Remembered, Request, classification_source, listings,
        organization_of, sourced_maps,
    };
    use crate::connectivity::Link;
    use crate::devices::Devices;
    use crate::lists::Lists;
    use crate::lists::Observed;
    use crate::lists::details::{Located, holding_at};
    use crate::lists::ip_types::{Classification, IpType, Matched, Typing};
    use crate::location::{Locations, Place};
    use crate::lookups::{
        AnswerSet, KeptAnswers, Lookups, Registration, ResolvedHostname, Settled,
    };
    use crate::source::{Source, Sourced};
    use crate::special::{PublicAddress, Registry};
    use crate::testing::GOOGLE;
    use crate::testing::clock;
    use crate::testing::fixtures::{CITIES, COUNTRIES};

    const HELSINKI_ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));

    fn located(lists: &Lists, locations: &Locations, addresses: &[IpAddr]) -> Placings {
        Remembered::default().located(Request {
            revision: 0,
            lists,
            locations,
            addresses,
        })
    }

    fn located_lists() -> Lists {
        holding_at(
            &[("dbip-country-lite", COUNTRIES), ("dbip-city-lite", CITIES)],
            Some(clock()),
        )
    }

    #[test]
    fn observes_and_places_two_peers_from_one_location_snapshot() {
        let lists = located_lists();
        let addresses = [HELSINKI_ADDRESS, IpAddr::V4(Ipv4Addr::new(1, 2, 3, 5))];
        let snapshot_count = lists.snapshot_count();
        let Listed {
            observed,
            mut located,
            ..
        } = listings(
            &lists,
            0,
            &mut Remembered::default(),
            &addresses,
            &AnswerSet::default(),
            &Devices::default(),
        );
        assert_eq!(
            lists.snapshot_count() - snapshot_count,
            1,
            "one location snapshot for the frame"
        );
        assert_eq!(
            observed
                .iter()
                .map(|observed_peer| observed_peer.address)
                .collect::<Vec<_>>(),
            addresses
        );
        let helsinki = Place {
            region: Some("Uusimaa".to_owned()),
            city: Some("Helsinki".to_owned()),
        };
        assert_eq!(
            located.take(addresses[0]).place.map(|place| place.value),
            Some(helsinki.clone())
        );
        assert_eq!(
            located.take(addresses[1]).place.map(|place| place.value),
            Some(helsinki)
        );
    }

    #[test]
    fn places_a_peer_again_only_when_the_lists_change() {
        let lists = located_lists();
        let address = HELSINKI_ADDRESS;
        let other = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 5));
        let locations = lists.locations();
        let mut remembered = Remembered::default();
        let mut first = remembered.located(Request {
            revision: 7,
            lists: &lists,
            locations: &locations,
            addresses: &[address, other],
        });
        assert_eq!(remembered.fresh, 2);
        let mut second = remembered.located(Request {
            revision: 7,
            lists: &lists,
            locations: &locations,
            addresses: &[address, other],
        });
        assert_eq!(remembered.fresh, 2, "the same lists place no one again");
        assert_eq!(second.take(address), first.take(address));
        assert_eq!(second.take(other), first.take(other));
        assert_eq!(second.take(address), Located::default());
        remembered.located(Request {
            revision: 7,
            lists: &lists,
            locations: &locations,
            addresses: &[address],
        });
        assert_eq!(
            remembered.fresh, 2,
            "a peer that stayed is not placed again"
        );
        remembered.located(Request {
            revision: 7,
            lists: &lists,
            locations: &locations,
            addresses: &[address, other],
        });
        assert_eq!(
            remembered.fresh, 3,
            "a peer that left is placed again on return"
        );
        remembered.located(Request {
            revision: 8,
            lists: &lists,
            locations: &locations,
            addresses: &[address, other],
        });
        assert_eq!(remembered.fresh, 5, "changed lists place everyone again");
    }

    #[test]
    fn classifies_a_peer_again_only_when_its_answers_or_the_lists_change() {
        let lists = located_lists();
        let address = IpAddr::V4(GOOGLE);
        let other = HELSINKI_ADDRESS;
        let addresses = [address, other];
        let locations = lists.locations();
        let mut lookups = Lookups::default();
        lookups.admit(
            PublicAddress::parse(&Registry::built_in(), address).expect("a public address"),
            KeptAnswers::default(),
        );
        lookups.set_link(Link::Up);
        let waiting = lookups.answered(addresses);
        let mut remembered = Remembered::default();
        let first = remembered.observed(
            Request {
                revision: 3,
                lists: &lists,
                locations: &locations,
                addresses: &addresses,
            },
            &waiting,
        );
        assert_eq!(remembered.classified, 2);
        let again = remembered.observed(
            Request {
                revision: 3,
                lists: &lists,
                locations: &locations,
                addresses: &addresses,
            },
            &waiting,
        );
        assert_eq!(
            remembered.classified, 2,
            "the same answers classify no one again"
        );
        assert_eq!(again, first);
        let registration = Registration {
            organization: Some("Google LLC".to_owned()),
            ..Registration::default()
        };
        lookups.settle_registration(address, Settled::Found(registration), clock());
        let answered = lookups.answered(addresses);
        let after = remembered.observed(
            Request {
                revision: 3,
                lists: &lists,
                locations: &locations,
                addresses: &addresses,
            },
            &answered,
        );
        assert_eq!(
            remembered.classified, 3,
            "only the peer whose answers changed is classified again"
        );
        assert_eq!(after[0].organization.as_deref(), Some("Google LLC"));
        assert_eq!(after[1], first[1]);
        let twice = remembered.observed(
            Request {
                revision: 3,
                lists: &lists,
                locations: &locations,
                addresses: &[address, address],
            },
            &answered,
        );
        assert_eq!(
            remembered.classified, 3,
            "an address named twice is read once"
        );
        assert_eq!(twice[0], twice[1]);
        remembered.observed(
            Request {
                revision: 4,
                lists: &lists,
                locations: &locations,
                addresses: &addresses,
            },
            &answered,
        );
        assert_eq!(
            remembered.classified, 5,
            "changed lists classify everyone again"
        );
    }

    #[test]
    fn names_the_country_code_the_sourced_location_gives_a_peer() {
        let lists = located_lists();
        let located_address = HELSINKI_ADDRESS;
        let unlocated = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let located = located(&lists, &lists.locations(), &[located_address, unlocated]);
        assert_eq!(located.country_code(located_address).as_deref(), Some("FI"));
        assert_eq!(located.country_code(unlocated), None);
        assert_eq!(
            located.country_code(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))),
            None
        );
    }

    #[test]
    fn places_every_row_of_an_address_named_twice() {
        let lists = located_lists();
        let address = HELSINKI_ADDRESS;
        let mut located = located(&lists, &lists.locations(), &[address, address]);
        let first = located.take(address);
        assert_eq!(
            first
                .place
                .as_ref()
                .map(|place| place.value.city.as_deref()),
            Some(Some("Helsinki"))
        );
        assert_eq!(located.take(address), first);
        assert_eq!(located.take(address), Located::default());
    }

    #[test]
    fn flags_the_addresses_the_iana_registry_gives_no_reachability_of_their_own() {
        let lists = holding_at(&[], Some(clock()));
        let tunnel = |text: &str| text.parse::<IpAddr>().expect("an address");
        let addresses = [
            tunnel("2002:c001:0203::"),
            tunnel("2002:09fe:fdfc::1"),
            tunnel("2001:0:cb00:7178:0:efff:3fff:fdfe"),
            tunnel("2606:4700:4700::1111"),
            tunnel("2001:db8::1"),
            tunnel("192.1.2.3"),
        ];
        let mut located = located(&lists, &lists.locations(), &addresses);
        let flags: Vec<bool> = addresses
            .iter()
            .map(|address| located.take(*address).is_tunnel)
            .collect();
        assert_eq!(
            flags,
            [true, true, true, false, false, false],
            "RFC 3056 section 5.1 sites A and B, RFC 6081 figure 2, Cloudflare's public DNS, the IANA documentation row and an IPv4 address"
        );
    }

    #[test]
    fn names_the_lookup_that_decided_a_lookup_based_type() {
        let address = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let at = clock();
        let hostname_source = Source::reverse_dns(at);
        let hostnames = HashMap::from([(
            address,
            Sourced {
                value: ResolvedHostname::Verified("dns.google".to_owned()),
                source: hostname_source,
            },
        )]);
        let observed = Observed {
            address,
            network: None,
            organization: None,
            country: None,
            ports: Vec::new(),
            classification: Classification::Known(Typing {
                ip_type: IpType::Mobile,
                matched: Matched::Hostname,
                is_stale: false,
            }),
            classification_source: None,
        };
        assert_eq!(
            classification_source(&observed, &hostnames, &HashMap::new()),
            Some(hostname_source)
        );
        let registration_source = Source::rdap(at);
        let registrations = HashMap::from([(
            address,
            Sourced {
                value: Registration::default(),
                source: registration_source,
            },
        )]);
        let registered_observed = Observed {
            classification: Classification::Known(Typing {
                ip_type: IpType::Mobile,
                matched: Matched::Registration,
                is_stale: false,
            }),
            ..observed
        };
        assert_eq!(
            classification_source(&registered_observed, &HashMap::new(), &registrations),
            Some(registration_source)
        );
    }

    #[test]
    fn leaves_every_source_empty_for_a_peer_no_list_or_lookup_matched() {
        let address = "2001:4860:4860::8888"
            .parse::<IpAddr>()
            .expect("an IPv6 address");
        let lists = Lists::default();
        let located = lists.located(address);
        assert_eq!((located.place, located.network), (None, None));
        let observed = lists.observe(address, &AnswerSet::default());
        assert_eq!(observed.classification_source, None);
        assert_eq!(
            classification_source(&observed, &HashMap::new(), &HashMap::new()),
            None
        );
    }

    #[test]
    fn carries_a_lookup_answer_and_its_time_into_a_sighting() {
        let address = IpAddr::V4(GOOGLE);
        let at = clock();
        let mut lookups = Lookups::default();
        lookups.admit(
            PublicAddress::parse(&Registry::built_in(), address).expect("a public address"),
            KeptAnswers::default(),
        );
        lookups.set_link(Link::Up);
        let registration = Registration {
            organization: Some("Google LLC".to_owned()),
            ..Registration::default()
        };
        lookups.settle_registration(address, Settled::Found(registration), at);
        lookups.settle_hostname(
            address,
            Settled::Found(ResolvedHostname::Verified("dns.google".to_owned())),
            at,
        );
        let LookedUp {
            hostnames,
            registrations,
            ..
        } = sourced_maps(&[address], &lookups);
        assert_eq!(
            hostnames.get(&address).map(|hostname| hostname.source),
            Some(Source::reverse_dns(at))
        );
        let sourced_registration = registrations.get(&address).expect("a registration");
        assert_eq!(sourced_registration.source, Source::rdap(at));
        let (organization, source) = organization_of(Some(sourced_registration));
        assert_eq!(organization.as_deref(), Some("Google LLC"));
        assert_eq!(source, Some(Source::rdap(at)));
        assert_eq!(organization_of(None), (None, None));
    }
}
