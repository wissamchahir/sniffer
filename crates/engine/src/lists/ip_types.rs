use std::net::IpAddr;
use std::sync::Arc;

use super::catalogue::{CATALOGUE, CatalogueEntry, ListKind, Role};
use super::index::{Category, Share};
use super::refresh::Index;
use super::tables::{NetworkTable, NetworkTables};
use super::{Lists, Shelved};
use crate::VariantArray;
use crate::location::{AsNumber, Locations};
use crate::lookups::Family;
use crate::source::Source;
use crate::special::PublicAddress;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, VariantArray)]
pub enum IpType {
    Local,
    GameServer,
    Relay,
    Vpn,
    Satellite,
    Hosting,
    Mobile,
    Education,
    Isp,
    Unknown,
}

impl IpType {
    #[must_use]
    pub fn key<'key>(self) -> &'key str {
        match self {
            Self::Local => "local",
            Self::GameServer => "game-server",
            Self::Relay => "relay",
            Self::Vpn => "vpn",
            Self::Satellite => "satellite",
            Self::Hosting => "hosting",
            Self::Mobile => "mobile",
            Self::Education => "education",
            Self::Isp => "isp",
            Self::Unknown => "unknown",
        }
    }

    #[must_use]
    pub fn of(text: &str) -> Option<Self> {
        Self::VARIANTS
            .iter()
            .copied()
            .find(|ip_type| ip_type.key().eq_ignore_ascii_case(text))
    }
}

#[derive(Clone, Copy)]
enum Check {
    Local,
    Listed(Role),
    Company(NetworkTable),
    Mobile,
    RegisteredHosting,
    RegisteredEducation,
    RegisteredIsp,
}

struct Precedence {
    ip_type: IpType,
    check: Check,
}

const PRECEDENCE: [Precedence; 17] = [
    Precedence {
        ip_type: IpType::Local,
        check: Check::Local,
    },
    Precedence {
        ip_type: IpType::GameServer,
        check: Check::Listed(Role::GameServer),
    },
    Precedence {
        ip_type: IpType::GameServer,
        check: Check::Company(NetworkTable::GameServer),
    },
    Precedence {
        ip_type: IpType::Relay,
        check: Check::Listed(Role::Relay),
    },
    Precedence {
        ip_type: IpType::Vpn,
        check: Check::Listed(Role::Vpn),
    },
    Precedence {
        ip_type: IpType::Vpn,
        check: Check::Company(NetworkTable::Vpn),
    },
    Precedence {
        ip_type: IpType::Satellite,
        check: Check::Listed(Role::Satellite),
    },
    Precedence {
        ip_type: IpType::Satellite,
        check: Check::Company(NetworkTable::Satellite),
    },
    Precedence {
        ip_type: IpType::Hosting,
        check: Check::Listed(Role::Hosting),
    },
    Precedence {
        ip_type: IpType::Hosting,
        check: Check::Company(NetworkTable::Hosting),
    },
    Precedence {
        ip_type: IpType::Mobile,
        check: Check::Company(NetworkTable::Mobile),
    },
    Precedence {
        ip_type: IpType::Mobile,
        check: Check::Mobile,
    },
    Precedence {
        ip_type: IpType::Education,
        check: Check::Company(NetworkTable::Education),
    },
    Precedence {
        ip_type: IpType::Isp,
        check: Check::Company(NetworkTable::Isp),
    },
    Precedence {
        ip_type: IpType::Hosting,
        check: Check::RegisteredHosting,
    },
    Precedence {
        ip_type: IpType::Education,
        check: Check::RegisteredEducation,
    },
    Precedence {
        ip_type: IpType::Isp,
        check: Check::RegisteredIsp,
    },
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Matched<'list> {
    List(&'list str),
    Company {
        name: Arc<str>,
        network: AsNumber,
    },
    Network {
        owner: &'list str,
        network: AsNumber,
    },
    Hostname,
    Registration,
    Nothing,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Typing<'list> {
    pub ip_type: IpType,
    pub matched: Matched<'list>,
    pub is_stale: bool,
}

impl Typing<'_> {
    #[must_use]
    pub fn is_location_unreliable(&self) -> bool {
        matches!(self.ip_type, IpType::Mobile | IpType::Relay)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Classification<'list> {
    Known(Typing<'list>),
    Provisional(Typing<'list>),
}

impl Classification<'static> {
    #[must_use]
    pub fn unknown() -> Self {
        Self::Known(Typing {
            ip_type: IpType::Unknown,
            matched: Matched::Nothing,
            is_stale: false,
        })
    }
}

impl<'list> Classification<'list> {
    #[must_use]
    pub fn typing(&self) -> &Typing<'list> {
        match self {
            Self::Known(typing) | Self::Provisional(typing) => typing,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer<T> {
    Waiting,
    Offline,
    Nothing,
    Found(T),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hostname<'list> {
    pub name: &'list str,
    pub is_verified: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Registered {
    pub name: Option<String>,
    pub remarks: Vec<String>,
    pub organization: Option<String>,
}

#[must_use]
pub fn organization<'text>(
    organization: Option<&'text str>,
    name: Option<&'text str>,
) -> Option<&'text str> {
    organization.or(name)
}

impl Registered {
    #[must_use]
    pub fn organization(&self) -> Option<&str> {
        organization(self.organization.as_deref(), self.name.as_deref())
    }
}

pub trait LookupAnswers {
    fn hostname(&self, address: IpAddr) -> Answer<Hostname<'_>>;

    fn registered(&self, address: IpAddr) -> Answer<&Registered>;
}

impl Lists {
    #[cfg(test)]
    pub(crate) fn network(&self, address: impl Into<IpAddr>) -> Option<AsNumber> {
        self.locations().network_number(address)
    }

    #[cfg(test)]
    pub(crate) fn classify_on(
        &self,
        address: impl Into<IpAddr>,
        network: Option<AsNumber>,
        lookups: &dyn LookupAnswers,
    ) -> Classification<'static> {
        self.classify_with_source(&self.locations(), address, network, lookups)
            .0
    }

    pub(crate) fn classify_with_source(
        &self,
        locations: &Locations,
        address: impl Into<IpAddr>,
        network: Option<AsNumber>,
        lookups: &dyn LookupAnswers,
    ) -> (Classification<'static>, Option<Source>) {
        let address = address.into();
        let public = locations.public(address);
        let mut heard: Option<Names> = None;
        self.settled(address, public, network, lookups, &mut heard)
            .unwrap_or_else(|| (self.decide(address, lookups, &mut heard), None))
    }

    fn settled(
        &self,
        address: IpAddr,
        public: Option<PublicAddress>,
        network: Option<AsNumber>,
        lookups: &dyn LookupAnswers,
        heard: &mut Option<Names>,
    ) -> Option<(Classification<'static>, Option<Source>)> {
        PRECEDENCE.iter().find_map(|row| match row.check {
            Check::Local => public.is_none().then(|| {
                let family = Family::of(address);
                (
                    Classification::Known(self.local(family)),
                    self.source_of(|kind| is_special(kind, family)),
                )
            }),
            Check::Listed(role) => self
                .listed(address, role, row.ip_type, network)
                .map(|(typing, source)| (Classification::Known(typing), source)),
            Check::Company(table) => self.company(network, table, row.ip_type).map(|typing| {
                (
                    Classification::Known(typing),
                    self.source_of(|kind| matches!(kind, ListKind::Networks)),
                )
            }),
            Check::Mobile => {
                let heard = *heard.get_or_insert_with(|| self.names(address, lookups));
                (heard.mobile == Evidence::Yes && heard.fixed != Evidence::Yes).then(|| {
                    let typing = Typing {
                        ip_type: IpType::Mobile,
                        matched: if heard.named_mobile == Evidence::Yes {
                            Matched::Hostname
                        } else {
                            Matched::Registration
                        },
                        is_stale: false,
                    };
                    (decided(typing, heard.is_pending()), None)
                })
            }
            Check::RegisteredHosting => {
                let heard = *heard.get_or_insert_with(|| self.names(address, lookups));
                self.registered_hosting(network)
                    .map(|(typing, source)| (decided(typing, heard.is_pending()), source))
            }
            Check::RegisteredEducation => {
                let heard = *heard.get_or_insert_with(|| self.names(address, lookups));
                self.registered_education(network)
                    .map(|(typing, source)| (decided(typing, heard.is_pending()), source))
            }
            Check::RegisteredIsp => {
                let heard = *heard.get_or_insert_with(|| self.names(address, lookups));
                self.registered_isp(network)
                    .map(|(typing, source)| (decided(typing, heard.is_pending()), source))
            }
        })
    }

    fn decide(
        &self,
        address: IpAddr,
        lookups: &dyn LookupAnswers,
        heard: &mut Option<Names>,
    ) -> Classification<'static> {
        let heard = *heard.get_or_insert_with(|| self.names(address, lookups));
        decided(
            Typing {
                ip_type: IpType::Unknown,
                matched: Matched::Nothing,
                is_stale: self.is_network_list_stale(),
            },
            heard.is_pending(),
        )
    }

    fn names(&self, address: IpAddr, lookups: &dyn LookupAnswers) -> Names {
        let tables = self.tables();
        let hostname = lookups.hostname(address);
        let named = |says: fn(&NetworkTables, &str) -> bool| {
            reading(hostname, |hostname| {
                hostname.is_verified && says(tables, hostname.name)
            })
        };
        let fixed = named(NetworkTables::is_a_fixed_line_name);
        let named_mobile = named(NetworkTables::is_a_mobile_line_name);
        let registered_mobile = reading(lookups.registered(address), |registered| {
            registered
                .name
                .iter()
                .chain(&registered.remarks)
                .any(|text| tables.has_a_mobile_network(text))
        });
        Names {
            fixed,
            named_mobile,
            mobile: named_mobile.or(registered_mobile),
        }
    }

    fn held(&self, is_wanted: impl Fn(&ListKind) -> bool) -> Option<(&CatalogueEntry, &Shelved)> {
        self.shelved
            .iter()
            .find(|shelved| is_wanted(&shelved.entry().kind))
            .map(|shelved| (shelved.entry(), shelved))
    }

    fn local(&self, family: Family) -> Typing<'static> {
        let held = self.held(|kind| is_special(kind, family));
        let owner = CATALOGUE
            .iter()
            .find(|entry| is_special(&entry.kind, family))
            .map_or("", |entry| entry.owner);
        Typing {
            ip_type: IpType::Local,
            matched: Matched::List(owner),
            is_stale: held.is_some_and(|(_, shelved)| shelved.is_stale()),
        }
    }

    fn listed(
        &self,
        address: IpAddr,
        wanted: Role,
        ip_type: IpType,
        network: Option<AsNumber>,
    ) -> Option<(Typing<'static>, Option<Source>)> {
        if wanted == Role::Satellite
            && network.is_some_and(|network| {
                !self
                    .tables()
                    .has_network(NetworkTable::SatelliteFeed, network.number())
            })
        {
            return None;
        }
        self.shelved.iter().find_map(|shelved| {
            let entry = shelved.entry();
            let ListKind::Addresses { role, .. } = &entry.kind else {
                return None;
            };
            if *role != wanted {
                return None;
            }
            let blocks = shelved.index().and_then(Index::blocks)?;
            blocks.has_address(address).then(|| {
                (
                    Typing {
                        ip_type,
                        matched: Matched::List(entry.owner),
                        is_stale: shelved.is_stale(),
                    },
                    super::state::list_source(shelved),
                )
            })
        })
    }

    fn company(
        &self,
        network: Option<AsNumber>,
        table: NetworkTable,
        ip_type: IpType,
    ) -> Option<Typing<'static>> {
        let network = network?;
        let name = self.tables().company(table, network.number())?;
        Some(Typing {
            ip_type,
            matched: Matched::Company {
                name: Arc::clone(name),
                network,
            },
            is_stale: self
                .shelved
                .iter()
                .filter(|shelved| {
                    matches!(shelved.entry().kind, ListKind::Networks | ListKind::Tables)
                })
                .any(Shelved::is_stale),
        })
    }

    fn registered_hosting(
        &self,
        network: Option<AsNumber>,
    ) -> Option<(Typing<'static>, Option<Source>)> {
        let network = network?;
        let facts = self.registered_facts(network);
        let (Category::Hosting, entry, shelved) = facts.category? else {
            return None;
        };
        let (highest, _, share_shelved) = facts.share?;
        let highest = highest.map_or(0, Share::value);
        let is_flagged = facts.flagged.is_some();
        let tables = self.tables();
        if highest >= tables.hosting_share_cap()
            && !(is_flagged && highest <= tables.flagged_hosting_share_cap())
        {
            return None;
        }
        let is_stale = self.is_network_list_stale()
            || shelved.is_stale()
            || share_shelved.is_stale()
            || facts
                .flagged
                .is_some_and(|((), _, shelved)| shelved.is_stale());
        Some(registered(
            IpType::Hosting,
            entry,
            shelved,
            network,
            is_stale,
        ))
    }

    fn registered_education(
        &self,
        network: Option<AsNumber>,
    ) -> Option<(Typing<'static>, Option<Source>)> {
        let network = network.filter(|network| {
            !self
                .tables()
                .has_network(NetworkTable::NotEducation, network.number())
        })?;
        let (Category::Education, entry, shelved) = self.registered_facts(network).category? else {
            return None;
        };
        Some(registered(
            IpType::Education,
            entry,
            shelved,
            network,
            self.is_network_list_stale() || shelved.is_stale(),
        ))
    }

    fn registered_isp(
        &self,
        network: Option<AsNumber>,
    ) -> Option<(Typing<'static>, Option<Source>)> {
        let network = network?;
        let facts = self.registered_facts(network);
        let ((Some((Some(_), entry, shelved)), _) | (_, Some((Category::Isp, entry, shelved)))) =
            (facts.share, facts.category)
        else {
            return None;
        };
        Some(registered(
            IpType::Isp,
            entry,
            shelved,
            network,
            self.is_network_list_stale() || shelved.is_stale(),
        ))
    }

    fn registered_facts(&self, network: AsNumber) -> RegisteredFacts<'_> {
        RegisteredFacts {
            category: self.found(|index| index.category(network).copied()),
            share: self.found(|index| index.shares().map(|shares| shares.of(&network).copied())),
            flagged: self.found(|index| index.has_network(network).then_some(())),
        }
    }

    fn tables(&self) -> &NetworkTables {
        match self.found(Index::tables) {
            Some((tables, _, _)) => tables,
            None => NetworkTables::built_in(),
        }
    }

    fn is_network_list_stale(&self) -> bool {
        self.held(|kind| matches!(kind, ListKind::Networks))
            .is_some_and(|(_, shelved)| shelved.is_stale())
    }
}

struct RegisteredFacts<'lists> {
    category: Option<(Category, &'lists CatalogueEntry, &'lists Shelved)>,
    share: Option<(Option<Share>, &'lists CatalogueEntry, &'lists Shelved)>,
    flagged: Option<((), &'lists CatalogueEntry, &'lists Shelved)>,
}

#[derive(Clone, Copy)]
struct Names {
    fixed: Evidence,
    named_mobile: Evidence,
    mobile: Evidence,
}

impl Names {
    fn is_pending(self) -> bool {
        self.fixed.not().and(self.mobile) == Evidence::Pending
    }
}

fn is_special(kind: &ListKind, family: Family) -> bool {
    matches!(kind, ListKind::Special { family: held } if *held == family)
}

fn decided(typing: Typing<'static>, is_pending: bool) -> Classification<'static> {
    if is_pending {
        Classification::Provisional(typing)
    } else {
        Classification::Known(typing)
    }
}

fn registered(
    ip_type: IpType,
    entry: &CatalogueEntry,
    shelved: &Shelved,
    network: AsNumber,
    is_stale: bool,
) -> (Typing<'static>, Option<Source>) {
    (
        Typing {
            ip_type,
            matched: Matched::Network {
                owner: entry.owner,
                network,
            },
            is_stale,
        },
        super::state::list_source(shelved),
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompanyNetwork {
    pub company: String,
    pub network: AsNumber,
}

pub(crate) fn game_networks() -> impl Iterator<Item = CompanyNetwork> {
    NetworkTables::built_in()
        .companies(NetworkTable::GameServer)
        .map(|(company, network)| CompanyNetwork {
            company: company.to_owned(),
            network: AsNumber(network),
        })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Evidence {
    Pending,
    No,
    Yes,
}

impl Evidence {
    fn not(self) -> Self {
        match self {
            Self::Yes => Self::No,
            Self::No => Self::Yes,
            Self::Pending => Self::Pending,
        }
    }

    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::Yes, Self::Yes) => Self::Yes,
            (Self::No, _) | (_, Self::No) => Self::No,
            _ => Self::Pending,
        }
    }

    fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::Yes, _) | (_, Self::Yes) => Self::Yes,
            (Self::No, Self::No) => Self::No,
            _ => Self::Pending,
        }
    }
}

fn reading<T>(answer: Answer<T>, says: impl Fn(T) -> bool) -> Evidence {
    match answer {
        Answer::Waiting | Answer::Offline => Evidence::Pending,
        Answer::Nothing => Evidence::No,
        Answer::Found(found) => {
            if says(found) {
                Evidence::Yes
            } else {
                Evidence::No
            }
        }
    }
}

#[cfg(test)]
mod tests;
