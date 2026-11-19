use std::sync::{Arc, LazyLock};

use super::formats::{ParseError, text};
use super::index::Share;
use crate::json::{self, Json};
use crate::{VariantArray, games, platforms};

pub(super) const BUILT_IN: &str = include_str!("network-tables.json");
const NETWORKS: &str = "networks";
const WORDS: &str = "words";
const CAPS: &str = "caps";

static BUILT_IN_TABLES: LazyLock<NetworkTables> =
    LazyLock::new(|| NetworkTables::assembled(BUILT_IN, members()).unwrap_or_default());

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub(crate) enum NetworkTable {
    GameServer,
    GameCompany,
    PartyHost,
    Vpn,
    Satellite,
    SatelliteFeed,
    Hosting,
    Mobile,
    Education,
    NotEducation,
    Isp,
}

impl NetworkTable {
    pub(crate) fn key(self) -> &'static str {
        match self {
            Self::GameServer => "game-server",
            Self::GameCompany => "game-company",
            Self::PartyHost => "party-host",
            Self::Vpn => "vpn",
            Self::Satellite => "satellite",
            Self::SatelliteFeed => "satellite-feed",
            Self::Hosting => "hosting",
            Self::Mobile => "mobile",
            Self::Education => "education",
            Self::NotEducation => "not-education",
            Self::Isp => "isp",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
enum WordTable {
    HostnameMobilePart,
    HostnameMobileDomain,
    HostnameFixedWord,
    RegistryMobileWord,
    RegistryMobileWholeWord,
    RegistryNotMobileWord,
}

impl WordTable {
    fn key(self) -> &'static str {
        match self {
            Self::HostnameMobilePart => "hostname-mobile-part",
            Self::HostnameMobileDomain => "hostname-mobile-domain",
            Self::HostnameFixedWord => "hostname-fixed-word",
            Self::RegistryMobileWord => "registry-mobile-word",
            Self::RegistryMobileWholeWord => "registry-mobile-whole-word",
            Self::RegistryNotMobileWord => "registry-not-mobile-word",
        }
    }

    fn written(self, word: &str) -> String {
        match self {
            Self::HostnameMobilePart | Self::HostnameMobileDomain | Self::HostnameFixedWord => {
                word.to_ascii_lowercase()
            }
            Self::RegistryMobileWord
            | Self::RegistryMobileWholeWord
            | Self::RegistryNotMobileWord => word.to_ascii_uppercase(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
enum CapTable {
    HostingShare,
    FlaggedHostingShare,
}

impl CapTable {
    fn key(self) -> &'static str {
        match self {
            Self::HostingShare => "hosting-share-cap",
            Self::FlaggedHostingShare => "flagged-hosting-share-cap",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CompanyNetwork {
    table: NetworkTable,
    company: Arc<str>,
    network: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct NetworkTables {
    networks: Vec<CompanyNetwork>,
    words: Vec<(WordTable, String)>,
    hosting_share_cap: Share,
    flagged_hosting_share_cap: Share,
}

impl NetworkTables {
    pub(crate) fn built_in() -> &'static Self {
        &BUILT_IN_TABLES
    }

    pub(crate) fn parse(download: &[u8]) -> Result<Self, ParseError> {
        let file = json::parse(text(download)?.as_bytes()).ok_or(ParseError::NoTables)?;
        let networks = rows(&file, NETWORKS, company_network)?;
        let words = rows(&file, WORDS, |row| {
            let table = known(row, WordTable::VARIANTS, WordTable::key)?;
            let word = row.member("word")?.text()?;
            (!word.is_empty()).then(|| (table, table.written(word)))
        })?;
        let caps = rows(&file, CAPS, |row| {
            Some((
                known(row, CapTable::VARIANTS, CapTable::key)?,
                Share::of(whole_number(row.member("hundredths-of-a-percent")?)?),
            ))
        })?;
        let cap = |wanted: CapTable| {
            let mut found = caps.iter().filter(|(table, _)| *table == wanted);
            match (found.next(), found.next()) {
                (Some((_, value)), None) => Ok(*value),
                _ => Err(ParseError::NoTableCap(wanted.key().to_owned())),
            }
        };
        Ok(Self {
            hosting_share_cap: cap(CapTable::HostingShare)?,
            flagged_hosting_share_cap: cap(CapTable::FlaggedHostingShare)?,
            networks,
            words,
        })
    }

    fn assembled(
        general: &str,
        members: impl IntoIterator<Item = &'static str>,
    ) -> Result<Self, ParseError> {
        let mut tables = Self::parse(general.as_bytes())?;
        let mut networks = Vec::new();
        for member in members {
            let file = json::parse(member.as_bytes()).ok_or(ParseError::NoTables)?;
            networks.extend(rows(&file, NETWORKS, company_network)?);
        }
        networks.append(&mut tables.networks);
        tables.networks = networks;
        Ok(tables)
    }

    pub(crate) fn records(&self) -> usize {
        self.networks.len().saturating_add(self.words.len())
    }

    pub(crate) fn company(&self, table: NetworkTable, network: u32) -> Option<&Arc<str>> {
        self.networks
            .iter()
            .find(|row| row.table == table && row.network == network)
            .map(|row| &row.company)
    }

    pub(crate) fn has_network(&self, table: NetworkTable, network: u32) -> bool {
        self.company(table, network).is_some()
    }

    pub(crate) fn companies(&self, table: NetworkTable) -> impl Iterator<Item = (&str, u32)> {
        self.networks
            .iter()
            .filter(move |row| row.table == table)
            .map(|row| (&*row.company, row.network))
    }

    pub(crate) fn hosting_share_cap(&self) -> Share {
        self.hosting_share_cap
    }

    pub(crate) fn flagged_hosting_share_cap(&self) -> Share {
        self.flagged_hosting_share_cap
    }

    fn words(&self, table: WordTable) -> impl Iterator<Item = &str> {
        self.words
            .iter()
            .filter(move |(held, _)| *held == table)
            .map(|(_, word)| word.as_str())
    }

    pub(crate) fn is_a_fixed_line_name(&self, hostname: &str) -> bool {
        let lowercase_hostname = hostname.to_ascii_lowercase();
        self.words(WordTable::HostnameFixedWord)
            .any(|word| lowercase_hostname.contains(word))
    }

    pub(crate) fn is_a_mobile_line_name(&self, hostname: &str) -> bool {
        let lowercase_hostname = hostname.to_ascii_lowercase();
        let trimmed_hostname = lowercase_hostname.trim_end_matches('.');
        let has_a_mobile_part = trimmed_hostname
            .split(|character: char| {
                matches!(character, '.' | '-' | '_') || character.is_ascii_digit()
            })
            .any(|part| {
                self.words(WordTable::HostnameMobilePart)
                    .any(|word| word == part)
            });
        let is_in_a_mobile_domain = self.words(WordTable::HostnameMobileDomain).any(|domain| {
            trimmed_hostname == domain
                || trimmed_hostname
                    .strip_suffix(domain)
                    .is_some_and(|rest| rest.ends_with('.'))
        });
        has_a_mobile_part || is_in_a_mobile_domain
    }

    pub(crate) fn has_a_mobile_network(&self, text: &str) -> bool {
        let uppercase_text = text.to_ascii_uppercase();
        let cleared = self
            .words(WordTable::RegistryNotMobileWord)
            .fold(uppercase_text.clone(), |cleared, word| {
                cleared.replace(word, " ")
            });
        self.words(WordTable::RegistryMobileWord)
            .any(|word| cleared.contains(word))
            || uppercase_text
                .split(|character: char| !character.is_ascii_alphanumeric())
                .any(|part| {
                    self.words(WordTable::RegistryMobileWholeWord)
                        .any(|word| word == part)
                })
    }
}

pub(super) fn members() -> impl Iterator<Item = &'static str> {
    games::NETWORK_TABLES
        .into_iter()
        .chain(platforms::NETWORK_TABLES)
}

fn company_network(row: &Json) -> Option<CompanyNetwork> {
    Some(CompanyNetwork {
        table: known(row, NetworkTable::VARIANTS, NetworkTable::key)?,
        company: Arc::from(row.member("company")?.text()?),
        network: whole_number(row.member("network")?)?,
    })
}

fn rows<Row>(
    file: &Json,
    list: &str,
    read: impl Fn(&Json) -> Option<Row>,
) -> Result<Vec<Row>, ParseError> {
    let Some(Json::List(rows)) = file.member(list) else {
        return Err(ParseError::NoTables);
    };
    rows.iter()
        .enumerate()
        .map(|(index, row)| {
            is_sourced(row)
                .then(|| read(row))
                .flatten()
                .ok_or_else(|| ParseError::BadTableRow {
                    list: list.to_owned(),
                    row: index.saturating_add(1),
                })
        })
        .collect()
}

fn is_sourced(row: &Json) -> bool {
    ["source", "checked"].iter().all(|name| {
        row.member(name)
            .and_then(Json::text)
            .is_some_and(|text| !text.trim().is_empty())
    })
}

fn known<Table>(row: &Json, tables: &[Table], key: impl Fn(Table) -> &'static str) -> Option<Table>
where
    Table: Copy,
{
    row.member("table")?
        .known(|name| tables.iter().copied().find(|table| key(*table) == name))
}

fn whole_number(value: &Json) -> Option<u32> {
    let Json::Number(number) = value else {
        return None;
    };
    let is_whole = number.fract() == 0.0_f64 && (0.0_f64..=f64::from(u32::MAX)).contains(number);
    is_whole.then(|| format!("{number}").parse().ok()).flatten()
}

#[cfg(test)]
mod tests;
