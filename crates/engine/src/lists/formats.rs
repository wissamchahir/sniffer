use crate::json::JsonError;
use crate::location::GeoIpError;
use crate::message::Message;

mod addresses;
mod categories;
mod networks;
mod pages;
mod registry;

pub(crate) use addresses::{AddressFormat, After, addresses};
#[cfg(test)]
pub(crate) use categories::{Field, field};
pub(crate) use categories::{categories, kept_categories};
pub(crate) use networks::{hosting_networks, shares};
pub(crate) use pages::{checksum, link};
pub(crate) use registry::makers;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseError {
    NotText(Message),
    NotJson { offset: usize },
    TooDeep { offset: usize, deepest: usize },
    GeoIp(GeoIpError),
    NoMakerColumns,
    NoHostingColumn,
    NoShareColumns,
    NoAssignment { line: usize },
    NoAsNumber { line: usize },
    NoAsShare { line: usize },
    NoAddressBlock { line: usize },
    NotAnAddress(String),
    BlockTooWide { block: String, widest: u8 },
    NoChecksum,
    NoPageLink,
    NoPageFile { starts: String, ends: String },
    TwoPageFiles { first: String, second: String },
    NoRegistryRows,
    NoTables,
    BadTableRow { list: String, row: usize },
    NoTableCap(String),
}

impl From<JsonError> for ParseError {
    fn from(error: JsonError) -> Self {
        match error {
            JsonError::NotJson { offset } => Self::NotJson { offset },
            JsonError::TooDeep { offset, deepest } => Self::TooDeep { offset, deepest },
        }
    }
}

pub(crate) fn text(download: &[u8]) -> Result<&str, ParseError> {
    let text = str::from_utf8(download)
        .map_err(|error| ParseError::NotText(Message::new(error.to_string())))?;
    Ok(text.strip_prefix('\u{feff}').unwrap_or(text))
}

#[cfg(test)]
mod tests;
