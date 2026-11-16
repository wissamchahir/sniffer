use std::fmt::Display;

use super::super::catalogue::CatalogueEntry;
use super::super::failure::{Failure, SavedFailure};
use super::super::upkeep::{Stamp, file_name};
use crate::cache::FileName;
use crate::http::HttpsAddress;
use crate::message::Message;

pub(super) fn unreadable(entry: &CatalogueEntry, reason: SavedFailure) -> Failure {
    Failure::Saved {
        list: entry.key.to_owned(),
        reason,
    }
}

pub(super) fn dated(entry: &CatalogueEntry, stamp: &Stamp) -> Result<FileName, Failure> {
    file_name(entry, Some(stamp)).ok_or_else(|| Failure::NoFileName(entry.key.to_owned()))
}

pub(super) fn address(text: &str) -> Result<HttpsAddress, Failure> {
    HttpsAddress::parse_list(text)
        .ok()
        .ok_or_else(|| Failure::Address(text.to_owned()))
}

pub(super) fn named(text: &str) -> Result<FileName, Failure> {
    FileName::new(text).ok_or_else(|| Failure::NotAFileName(text.to_owned()))
}

pub(super) fn unsaved(error: impl Display) -> Failure {
    Failure::Unsaved(Message::new(error.to_string()))
}
