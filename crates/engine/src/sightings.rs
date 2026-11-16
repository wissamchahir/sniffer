use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use crate::analysis::Spread;
use crate::devices::{Device, Devices};
use crate::hiding::{Rule, RuleBook};
use crate::lists::Lists;
use crate::lists::Observed;
use crate::lists::details::Located;
use crate::lists::ip_types::Classification;
use crate::location::{Country, Locations, NetworkName, Place};
use crate::lookups::{AnswerSet, Lookup, Lookups, Registration, ResolvedHostname};
use crate::peers::{Peers, Traffic};
use crate::ports::PortTrail;
use crate::processes::ProcessName;
use crate::rates::{Factors, Rate, Rates, factors};
use crate::session::{Kind, Owner, State};
use crate::sniffer::Sniffer;
use crate::source::{Source, Sourced};
use crate::storage::Problem;

type SourcedHostnames = HashMap<IpAddr, Sourced<ResolvedHostname>>;
type SourcedRegistrations = HashMap<IpAddr, Sourced<Registration>>;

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
    pub remote_ports: PortTrail,
    pub local_ports: PortTrail,
    pub received_gaps: Option<Spread>,
    pub last_packet: SystemTime,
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSighting {
    pub device: Device,
    pub maker: Option<Sourced<String>>,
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
        let book = self.storage_handle().read(|stored| stored.rules.clone());
        let (peers, devices) = self
            .capture_handle()
            .read(|capturing| (capturing.peers().clone(), capturing.devices().clone()));
        let addresses: Vec<IpAddr> = peers.iter().map(|peer| peer.address).collect();
        self.join(Some(&book), &addresses, &peers, &devices)
    }

    #[must_use]
    pub fn sightings_of(&self, addresses: &[IpAddr]) -> Sightings {
        self.join(None, addresses, &Peers::default(), &Devices::default())
    }

    fn join(
        &self,
        book: Option<&RuleBook>,
        addresses: &[IpAddr],
        peers: &Peers,
        devices: &Devices,
    ) -> Sightings {
        let (answered, hostnames, registrations) = self.answered(addresses);
        let (mut observed, mut located, devices) = self.listed(addresses, &answered, devices);
        for peer in &mut observed {
            peer.country = located.country_code(peer.address);
            peer.ports = peers
                .get(peer.address)
                .map_or_else(Vec::new, |found| found.flow.remote_ports.all().collect());
        }
        let (labels, notes, problems) = self.labels_and_notes(addresses);
        let session = self.sessions(addresses);
        let (shown, hidden): (Vec<Observed>, Vec<(Observed, &Rule)>) = match book {
            Some(book) => {
                let sorted = book.sort(observed);
                (sorted.shown, sorted.hidden)
            }
            None => (observed, Vec::new()),
        };
        let mut rows: Vec<Sighting> = shown
            .into_iter()
            .map(|observed| (observed, None))
            .chain(
                hidden
                    .into_iter()
                    .map(|(observed, rule)| (observed, Some(rule))),
            )
            .map(|(observed, hidden_by)| {
                let address = observed.address;
                let Located {
                    country,
                    place,
                    network,
                    is_tunnel,
                } = located.take(address);
                let registration = registrations.get(&address);
                let hostname = hostnames.get(&address);
                let classification_source =
                    classification_source(&observed, &hostnames, &registrations);
                let (organization, organization_source) = organization_of(registration);
                Sighting {
                    address,
                    traffic: peers.get(address).map(|peer| TrafficSighting {
                        sent: peer.flow.sent,
                        received: peer.flow.received,
                        sent_rates: peer.flow.sent_rates,
                        received_rates: peer.flow.received_rates,
                        remote_ports: peer.flow.remote_ports,
                        local_ports: peer.flow.local_ports,
                        received_gaps: peer.flow.received_gaps.spread(),
                        last_packet: peer.last_packet,
                    }),
                    country_source: country.as_ref().map(|country| country.source),
                    country: country.map(|country| country.value),
                    place_source: place.as_ref().map(|place| place.source),
                    place: place.map(|place| place.value),
                    network_source: network.as_ref().map(|network| network.source),
                    network: network.map(|network| network.value),
                    classification: observed.classification,
                    classification_source,
                    is_tunnel,
                    owner: self.owner_of(address),
                    organization,
                    organization_source,
                    hostname: hostname.map(|hostname| hostname.value.clone()),
                    hostname_source: hostname.map(|hostname| hostname.source),
                    label: labels.get(&address).cloned(),
                    note: notes.get(&address).cloned(),
                    seen_before: None,
                    hidden_by: hidden_by.cloned(),
                    session: session
                        .as_ref()
                        .and_then(|session| session.get(&address))
                        .copied(),
                    process: peers.process(address).cloned(),
                    rate_factors: None,
                }
            })
            .collect();
        give_rate_factors(&mut rows, self.now().wall);
        Sightings {
            rows,
            devices,
            is_measured: session.is_some(),
            problems,
        }
    }

    fn answered(
        &self,
        addresses: &[IpAddr],
    ) -> (AnswerSet, SourcedHostnames, SourcedRegistrations) {
        self.lookups_handle()
            .read(|lookups| sourced_maps(addresses, lookups))
    }

    fn listed(
        &self,
        addresses: &[IpAddr],
        answered: &AnswerSet,
        devices: &Devices,
    ) -> (Vec<Observed>, Placings, Vec<DeviceSighting>) {
        self.lists_handle()
            .read(|lists| listings(lists, addresses, answered, devices))
    }

    fn labels_and_notes(
        &self,
        addresses: &[IpAddr],
    ) -> (
        HashMap<IpAddr, String>,
        HashMap<IpAddr, String>,
        Vec<Problem>,
    ) {
        self.storage_handle().read(|stored| {
            let labels: HashMap<IpAddr, String> = addresses
                .iter()
                .filter_map(|address| {
                    let label = stored.label(*address)?;
                    Some((*address, label.to_owned()))
                })
                .collect();
            let notes: HashMap<IpAddr, String> = addresses
                .iter()
                .filter_map(|address| {
                    let note = stored.note(*address)?;
                    Some((*address, note.to_owned()))
                })
                .collect();
            let problems: Vec<Problem> = stored
                .notebook_problem
                .iter()
                .chain(&stored.history_problem)
                .chain(&stored.warnings)
                .cloned()
                .collect();
            (labels, notes, problems)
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
                                rejoins: u32::try_from(times.rejoins).unwrap_or(u32::MAX),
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

fn give_rate_factors(rows: &mut [Sighting], now: SystemTime) {
    let mut counted: Vec<&mut Sighting> = rows
        .iter_mut()
        .filter(|sighting| sighting.hidden_by.is_none() && sighting.traffic.is_some())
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

fn sourced_maps(
    addresses: &[IpAddr],
    lookups: &Lookups,
) -> (AnswerSet, SourcedHostnames, SourcedRegistrations) {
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
    (answered, hostnames, registrations)
}

fn organization_of(
    registration: Option<&Sourced<Registration>>,
) -> (Option<String>, Option<Source>) {
    (
        registration.and_then(|registration| registration.value.organization().map(str::to_owned)),
        registration.map(|registration| registration.source),
    )
}

struct Placings(HashMap<IpAddr, (usize, Located)>);

impl Placings {
    fn country_code(&self, address: IpAddr) -> Option<String> {
        let (_, located) = self.0.get(&address)?;
        located
            .country
            .as_ref()
            .map(|country| country.value.code.clone())
    }

    fn take(&mut self, address: IpAddr) -> Located {
        let Entry::Occupied(mut entry) = self.0.entry(address) else {
            return Located::default();
        };
        let (left, located) = entry.get_mut();
        if *left > 1 {
            *left -= 1;
            return located.clone();
        }
        entry.remove().1
    }
}

fn listings(
    lists: &Lists,
    addresses: &[IpAddr],
    answered: &AnswerSet,
    devices: &Devices,
) -> (Vec<Observed>, Placings, Vec<DeviceSighting>) {
    let locations = lists.locations();
    let observed: Vec<Observed> = addresses
        .iter()
        .map(|address| lists.observe_in(&locations, *address, answered))
        .collect();
    let located = located(lists, &locations, addresses);
    let devices: Vec<DeviceSighting> = devices
        .iter()
        .map(|device| DeviceSighting {
            device: *device,
            maker: lists.sourced_maker(device.hardware),
        })
        .collect();
    (observed, located, devices)
}

fn located(lists: &Lists, locations: &Locations, addresses: &[IpAddr]) -> Placings {
    let mut placings = HashMap::with_capacity(addresses.len());
    for address in addresses {
        placings
            .entry(*address)
            .or_insert_with(|| (0, lists.located_in(locations, *address)))
            .0 += 1;
    }
    Placings(placings)
}

fn classification_source(
    observed: &Observed,
    hostnames: &SourcedHostnames,
    registrations: &SourcedRegistrations,
) -> Option<Source> {
    observed
        .classification_source
        .or_else(|| match observed.classification.typing().matched {
            crate::lists::ip_types::Matched::Hostname => hostnames
                .get(&observed.address)
                .map(|hostname| hostname.source),
            crate::lists::ip_types::Matched::Registration => registrations
                .get(&observed.address)
                .map(|registration| registration.source),
            crate::lists::ip_types::Matched::List(_)
            | crate::lists::ip_types::Matched::Company { .. }
            | crate::lists::ip_types::Matched::Network { .. }
            | crate::lists::ip_types::Matched::Nothing => None,
        })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};

    use super::{classification_source, listings, located, organization_of, sourced_maps};
    use crate::connectivity::Link;
    use crate::devices::Devices;
    use crate::lists::Lists;
    use crate::lists::Observed;
    use crate::lists::details::{Located, holding_at};
    use crate::lists::ip_types::{Classification, IpType, Matched, Typing};
    use crate::location::Place;
    use crate::lookups::{
        AnswerSet, KeptAnswers, Lookups, Registration, ResolvedHostname, Settled,
    };
    use crate::source::{Source, Sourced};
    use crate::special::{PublicAddress, Registry};
    use crate::test_support::GOOGLE;
    use crate::test_support::clock;
    use crate::test_support::fixtures::{CITIES, COUNTRIES};

    #[test]
    fn observes_and_places_two_peers_from_one_location_snapshot() {
        let lists = holding_at(
            &[("user-country", COUNTRIES), ("dbip-city-lite", CITIES)],
            Some(clock()),
        );
        let addresses = [
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 5)),
        ];
        let snapshot_count = lists.snapshot_count();
        let (observed, mut located, _) = listings(
            &lists,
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
                .map(|observed| observed.address)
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
    fn names_the_country_code_the_sourced_location_gives_a_peer() {
        let lists = holding_at(
            &[("user-country", COUNTRIES), ("dbip-city-lite", CITIES)],
            Some(clock()),
        );
        let located_address = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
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
        let lists = holding_at(
            &[("user-country", COUNTRIES), ("dbip-city-lite", CITIES)],
            Some(clock()),
        );
        let address = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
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
        let observed = Observed {
            classification: Classification::Known(Typing {
                ip_type: IpType::Mobile,
                matched: Matched::Registration,
                is_stale: false,
            }),
            ..observed
        };
        assert_eq!(
            classification_source(&observed, &HashMap::new(), &registrations),
            Some(registration_source)
        );
    }

    #[test]
    fn leaves_every_source_empty_for_a_peer_no_list_or_lookup_matched() {
        let address = "2001:4860:4860::8888"
            .parse::<IpAddr>()
            .expect("an IPv6 address");
        let lists = Lists::default();
        assert_eq!(lists.located(address), Located::default());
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
        let (_, hostnames, registrations) = sourced_maps(&[address], &lookups);
        assert_eq!(
            hostnames.get(&address).map(|hostname| hostname.source),
            Some(Source::reverse_dns(at))
        );
        let registration = registrations.get(&address).expect("a registration");
        assert_eq!(registration.source, Source::rdap(at));
        let (organization, source) = organization_of(Some(registration));
        assert_eq!(organization.as_deref(), Some("Google LLC"));
        assert_eq!(source, Some(Source::rdap(at)));
        assert_eq!(organization_of(None), (None, None));
    }
}
