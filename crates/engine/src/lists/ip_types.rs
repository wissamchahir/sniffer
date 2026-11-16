#[cfg(test)]
mod tests;

use std::net::IpAddr;
use std::sync::Arc;

use super::Shelved;
use super::catalogue::{ListKind, Role};
use super::index::{Category, Share};
use super::tables::{NetworkTable, NetworkTables};
use crate::VariantArray;
use crate::location::AsNumber;
use crate::lookups::Family;
use crate::source::Source;

pub(super) const PRECEDENCE: [Precedence; 17] = [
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
pub(super) enum Check {
    Local,
    Listed(Role),
    Company(NetworkTable),
    Mobile,
    RegisteredHosting,
    RegisteredEducation,
    RegisteredIsp,
}

pub(super) struct Precedence {
    pub(super) ip_type: IpType,
    pub(super) check: Check,
}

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
    #[cfg(any(test, feature = "testing"))]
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

    #[must_use]
    pub fn ip_type(&self) -> IpType {
        self.typing().ip_type
    }

    #[must_use]
    pub fn matched(&self) -> &Matched<'list> {
        &self.typing().matched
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

pub(super) struct RegisteredFacts<'lists> {
    pub(super) category: Option<(Category, &'lists Shelved)>,
    pub(super) share: Option<(Option<Share>, &'lists Shelved)>,
    pub(super) flagged: Option<((), &'lists Shelved)>,
}

#[derive(Clone, Copy)]
pub(super) struct Names {
    pub(super) fixed: Evidence,
    pub(super) named_mobile: Evidence,
    pub(super) mobile: Evidence,
}

impl Names {
    pub(super) fn decided(self, typing: Typing<'static>) -> Classification<'static> {
        if self.fixed.not().and(self.mobile) == Evidence::Pending {
            Classification::Provisional(typing)
        } else {
            Classification::Known(typing)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompanyNetwork {
    pub company: String,
    pub network: AsNumber,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Evidence {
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

    pub(super) fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::Yes, _) | (_, Self::Yes) => Self::Yes,
            (Self::No, Self::No) => Self::No,
            _ => Self::Pending,
        }
    }
}

#[must_use]
pub fn organization<'text>(
    organization: Option<&'text str>,
    name: Option<&'text str>,
) -> Option<&'text str> {
    organization.or(name)
}

pub(super) fn is_special(kind: &ListKind, family: Family) -> bool {
    matches!(kind, ListKind::Special { family: held } if *held == family)
}

pub(super) fn registered(
    ip_type: IpType,
    shelved: &Shelved,
    network: AsNumber,
    is_stale: bool,
) -> (Typing<'static>, Option<Source>) {
    (
        Typing {
            ip_type,
            matched: Matched::Network {
                owner: shelved.entry().owner,
                network,
            },
            is_stale,
        },
        super::state::list_source(shelved),
    )
}

pub(crate) fn game_networks() -> impl Iterator<Item = CompanyNetwork> {
    NetworkTables::built_in()
        .companies(NetworkTable::GameServer)
        .map(|(company, network)| CompanyNetwork {
            company: company.to_owned(),
            network: AsNumber(network),
        })
}

pub(super) fn reading<T>(answer: Answer<T>, says: impl Fn(T) -> bool) -> Evidence {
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
