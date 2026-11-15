use std::sync::atomic::AtomicBool;
use std::time::{Duration, UNIX_EPOCH};

use super::Index;
use super::pipeline::{Existing, Order, Refresh, Refreshed};
use crate::cache::{FileName, Shelf};
use crate::http::{Header, Http, Validators};
use crate::lists::catalogue::{CATALOGUE, CatalogueEntry};
use crate::lists::failure::Failure;
use crate::lists::month::Month;
use crate::lists::upkeep::Stamp;
use crate::lists::{KnownDigests, ListsSystem};
use crate::test_support::{NOW, Page, Scratch, ServedPages};

pub(super) fn ready() -> (Scratch, Shelf, AtomicBool, Validators) {
    let scratch = Scratch::new();
    let shelf = scratch.shelf("lists").expect("a plain test shelf name");
    (
        scratch,
        shelf,
        AtomicBool::new(false),
        Validators::default(),
    )
}

pub(super) fn entry(key: &str) -> &'static CatalogueEntry {
    CATALOGUE
        .iter()
        .find(|entry| entry.key == key)
        .expect("a catalogue entry")
}

pub(super) fn day(text: &str) -> Stamp {
    Stamp::Day(text.to_owned())
}

pub(super) fn month(text: &str) -> Stamp {
    Stamp::Month(Month::parse(text).expect("a month"))
}

pub(super) fn answer(status: u16, body: &[u8]) -> Page {
    Page::answering(status, body).with_entity_tag("\"seven\"")
}

pub(super) fn serving(answers: Vec<(&str, Page)>) -> (Http, ServedPages) {
    let pages = ServedPages::default();
    pages.failing_missing("no answer for that address");
    for (fragment, answer) in answers {
        pages.serve_containing(fragment, answer);
    }
    (Http::new(Box::new(pages.clone())), pages)
}

pub(super) fn answering(status: u16, body: &[u8]) -> (Http, ServedPages) {
    serving(vec![("", answer(status, body))])
}

pub(super) fn asked_headers(pages: &ServedPages) -> Vec<Vec<Header>> {
    pages
        .asked()
        .into_iter()
        .map(|(_, headers)| headers)
        .collect()
}

pub(super) fn order<'order>(
    entry: &'order CatalogueEntry,
    held_records: usize,
    stop: &'order AtomicBool,
    validators: &'order Validators,
) -> Order<'order> {
    Order {
        entry,
        download: entry.downloadable(),
        held: Existing {
            validators,
            records: held_records,
            built: None,
            stamp: None,
        },
        stop,
        now: UNIX_EPOCH + Duration::from_secs(NOW),
        digest: &|bytes| KnownDigests::default().sha256(bytes),
    }
}

pub(super) fn refresh(
    order: &Order<'_>,
    http: &mut Http,
    shelf: &Shelf,
) -> Result<Refreshed, Failure> {
    Refresh::new(order, http, shelf).run()
}

pub(super) fn kept(refreshed: Result<Refreshed, Failure>) -> Option<(Option<Stamp>, Validators)> {
    match refreshed {
        Ok(Refreshed::Changed {
            stamp, validators, ..
        }) => Some((stamp, validators)),
        Ok(Refreshed::Unchanged) | Err(_) => None,
    }
}

pub(super) fn changed(refreshed: Result<Refreshed, Failure>) -> Option<(Index, Validators)> {
    match refreshed {
        Ok(Refreshed::Changed {
            index, validators, ..
        }) => Some((index, validators)),
        Ok(Refreshed::Unchanged) | Err(_) => None,
    }
}

pub(super) fn stored(shelf: &Shelf, key: &str) -> Option<Vec<u8>> {
    let entry = CATALOGUE
        .iter()
        .find(|entry| entry.key == key)
        .expect("a catalogue key");
    shelf
        .read(&FileName::new(key).expect("a file name"), entry.ceiling())
        .expect("the shelf reads")
}
