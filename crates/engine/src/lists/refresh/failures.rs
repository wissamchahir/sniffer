use std::io;

use super::super::catalogue::CatalogueEntry;
use super::super::failure::Failure;
use super::super::upkeep::{Stamp, file_name};
use crate::cache::FileName;
use crate::http::HttpsAddress;
use crate::message::Message;

pub(super) fn unreadable(entry: &CatalogueEntry<'_>, reason: &str) -> Failure {
    Failure::Saved {
        list: entry.key.to_owned(),
        reason: Message::new(reason),
    }
}

pub(super) fn dated(entry: &CatalogueEntry<'_>, stamp: &Stamp) -> Result<FileName, Failure> {
    file_name(entry, Some(stamp))
        .ok_or_else(|| Failure::Unsaved(Message::new(format!("{} has no file name", entry.key))))
}

pub(super) fn address(text: &str) -> Result<HttpsAddress, Failure> {
    HttpsAddress::parse_list(text).map_err(|_| Failure::Address(text.to_owned()))
}

pub(super) fn named(text: &str) -> Result<FileName, Failure> {
    FileName::new(text)
        .ok_or_else(|| Failure::Unsaved(Message::new(format!("{text} is no file name"))))
}

pub(super) fn unsaved(error: &io::Error) -> Failure {
    Failure::Unsaved(Message::new(error.to_string()))
}
