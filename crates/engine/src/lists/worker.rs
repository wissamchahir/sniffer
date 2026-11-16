use super::catalogue::CatalogueEntry;
use super::state::Shelved;
use crate::StaticText;
use crate::cache::Shelf;
use crate::http::Exchange;
use crate::service::{Moment, Worker};

#[derive(Debug)]
pub(super) struct ListRun {
    pub(super) key: StaticText<'static>,
    pub(super) worker: Worker,
}

pub(super) struct Task {
    pub(super) entry: &'static CatalogueEntry,
    pub(super) cache: Shelf,
    pub(super) now: Moment,
    pub(super) held: Shelved,
    pub(super) exchange: Box<dyn Exchange>,
}
