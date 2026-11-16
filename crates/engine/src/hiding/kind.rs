#[cfg(test)]
mod tests;

use super::{Protocol, Target};
use crate::StaticText;
use crate::VariantArray;
use crate::block::Subnet;
use crate::lists::ip_types::IpType;
use crate::lists::{AS_PREFIX, AS_PREFIX_LOWERCASE};
use crate::location::{AsNumber, Country};

const COUNTRY_CODE_LEN: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, VariantArray)]
pub enum RuleKind {
    Address,
    Block,
    Network,
    Organization,
    Type,
    Country,
    Port,
}

#[derive(Clone, Copy)]
pub(super) struct RuleKindEntry {
    name: StaticText<'static>,
    option: StaticText<'static>,
    pub(super) parse: fn(&str) -> Option<Target>,
}

impl RuleKind {
    pub(super) fn entry(self) -> RuleKindEntry {
        match self {
            Self::Address => RuleKindEntry {
                name: "address",
                option: "--hide-address",
                parse: |text| text.parse().ok().map(Target::Address),
            },
            Self::Block => RuleKindEntry {
                name: "block",
                option: "--hide-block",
                parse: |text| Subnet::try_from(text).ok().map(Target::Block),
            },
            Self::Network => RuleKindEntry {
                name: "network",
                option: "--hide-network",
                parse: |text| {
                    text.strip_prefix(AS_PREFIX)
                        .or_else(|| text.strip_prefix(AS_PREFIX_LOWERCASE))
                        .unwrap_or(text)
                        .parse::<u32>()
                        .ok()
                        .map(AsNumber)
                        .map(Target::Network)
                },
            },
            Self::Organization => RuleKindEntry {
                name: "organization",
                option: "--hide-organization",
                parse: |text| {
                    (!text.trim().is_empty()).then(|| Target::Organization(text.to_owned()))
                },
            },
            Self::Type => RuleKindEntry {
                name: "type",
                option: "--hide-type",
                parse: |text| IpType::of(text).map(Target::Type),
            },
            Self::Country => RuleKindEntry {
                name: "country",
                option: "--hide-country",
                parse: |text| country_of(text).map(Target::Country),
            },
            Self::Port => RuleKindEntry {
                name: "port",
                option: "--hide-port",
                parse: |text| port_of(text).map(|(port, protocol)| Target::Port { port, protocol }),
            },
        }
    }

    #[must_use]
    pub fn name(self) -> StaticText<'static> {
        self.entry().name
    }

    #[must_use]
    pub fn option(self) -> StaticText<'static> {
        self.entry().option
    }

    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::VARIANTS
            .iter()
            .copied()
            .find(|kind| kind.name().eq_ignore_ascii_case(name))
    }

    #[must_use]
    pub fn of_option(option: &str) -> Option<Self> {
        Self::VARIANTS
            .iter()
            .copied()
            .find(|kind| kind.option() == option)
    }
}

fn country_of(text: &str) -> Option<Country> {
    let is_code =
        text.len() == COUNTRY_CODE_LEN && text.bytes().all(|byte| byte.is_ascii_alphabetic());
    is_code.then(|| Country {
        code: text.to_ascii_uppercase(),
    })
}

fn port_of(text: &str) -> Option<(u16, Option<Protocol>)> {
    match text.split_once('/') {
        Some((port, protocol)) => Some((port.parse().ok()?, Some(Protocol::named(protocol)?))),
        None => Some((text.parse().ok()?, None)),
    }
}
