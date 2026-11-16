#[cfg(test)]
mod tests;
mod unpacking;

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::super::SHA_256_BYTES;
use super::super::catalogue::{
    Bytes, CatalogueEntry, CatalogueLink, Expected, Freshness, Provider, Remote,
};
use super::super::failure::Failure;
use super::super::formats;
use super::super::month::Month;
use super::super::upkeep::Stamp;
use super::failures::{address, dated, named, unsaved};
use super::index::Index;
use crate::cache::{Durability, FileName, Shelf, Written};
use crate::http::{
    Accept, Ceiling, Conditional, FetchError, Fetched, Http, HttpsAddress, NOT_FOUND, Request,
    Validators,
};
use crate::message::Message;
use unpacking::Unpacking;
#[cfg(feature = "fuzzing")]
pub(crate) use unpacking::unpack;

const BUDGET: Duration = Duration::from_hours(1);

pub(crate) struct Order<'order> {
    pub(crate) entry: &'order CatalogueEntry,
    pub(crate) held: Existing<'order>,
    pub(crate) stop: &'order AtomicBool,
    pub(crate) now: SystemTime,
    pub(crate) digest: &'order dyn Fn(&[u8]) -> Option<[u8; SHA_256_BYTES]>,
}

#[derive(Clone, Copy)]
pub(crate) struct Existing<'held> {
    pub(crate) validators: &'held Validators,
    pub(crate) records: usize,
    pub(crate) built: Option<SystemTime>,
    pub(crate) stamp: Option<&'held Stamp>,
}

#[derive(Debug)]
pub(crate) enum Refreshed {
    Unchanged,
    Changed {
        index: Index,
        validators: Validators,
        stamp: Option<Stamp>,
    },
}

struct Archive<'archive> {
    prefix: &'archive str,
    suffix: &'archive str,
    packed: Expected,
    unpacked: Bytes,
}

struct Install<'install> {
    name: &'install FileName,
    staged: Written,
    download: Vec<u8>,
    published: [u8; SHA_256_BYTES],
    validators: Validators,
    stamp: Stamp,
}

pub(crate) struct Refresh<'refresh, 'order> {
    order: &'refresh Order<'order>,
    http: &'refresh mut Http,
    shelf: &'refresh Shelf,
}

impl<'refresh, 'order> Refresh<'refresh, 'order> {
    pub(crate) fn new(
        order: &'refresh Order<'order>,
        http: &'refresh mut Http,
        shelf: &'refresh Shelf,
    ) -> Self {
        Self { order, http, shelf }
    }

    pub(crate) fn run(&mut self) -> Result<Refreshed, Failure> {
        if self.order.stop.load(Ordering::Acquire) {
            return Err(Failure::Stopped);
        }
        match self.order.entry.source {
            Provider::Feed(download) => {
                let address = address(download.address)?;
                let name = named(self.order.entry.key)?;
                self.whole(&address, download.expected, &name)
            }
            Provider::Page { page, link, file } => self.through_page(page, link, file),
            Provider::Checksummed { file, checksum } => self.checksummed(file, checksum),
            Provider::Monthly {
                prefix,
                suffix,
                packed,
                unpacked,
            } => self.monthly(&Archive {
                prefix,
                suffix,
                packed,
                unpacked,
            }),
        }
    }

    fn through_page(
        &mut self,
        page: Remote,
        link: CatalogueLink,
        file: Expected,
    ) -> Result<Refreshed, Failure> {
        let mut bytes = Vec::new();
        let page_address = address(page.address)?;
        self.fetch(
            &page_address,
            page.expected,
            &Validators::default(),
            &mut bytes,
        )?;
        let text = formats::text(&bytes).map_err(Failure::Unparsed)?;
        let found = formats::link(text, link).map_err(Failure::Unparsed)?;
        let name = named(self.order.entry.key)?;
        self.whole(&address(found)?, file, &name)
    }

    fn published(
        &mut self,
        checksum: Remote,
    ) -> Result<Option<(Validators, [u8; SHA_256_BYTES])>, Failure> {
        let held = self.order.held;
        let mut bytes = Vec::new();
        let Some(validators) = self.fetch(
            &address(checksum.address)?,
            checksum.expected,
            held.validators,
            &mut bytes,
        )?
        else {
            return Ok(None);
        };
        let published = formats::checksum(&bytes).map_err(Failure::Unparsed)?;
        Ok(Some((validators, published)))
    }

    fn install(&self, install: Install<'_>) -> Result<Refreshed, Failure> {
        let digest = (self.order.digest)(&install.download).ok_or(Failure::Unhashed)?;
        if digest != install.published {
            return Err(Failure::Checksum);
        }
        let index = self.keep(install.name, install.staged, install.download)?;
        Ok(Refreshed::Changed {
            index,
            validators: install.validators,
            stamp: Some(install.stamp),
        })
    }

    fn checksummed(&mut self, file: Remote, checksum: Remote) -> Result<Refreshed, Failure> {
        let Some((validators, published)) = self.published(checksum)? else {
            return Ok(Refreshed::Unchanged);
        };
        let stamp = Stamp::day(self.order.now);
        let name = dated(self.order.entry, &stamp)?;
        let mut staged = self.shelf.stage(&name).map_err(unsaved)?;
        self.fetch(
            &address(file.address)?,
            file.expected,
            &Validators::default(),
            &mut staged,
        )?;
        let mut written = staged.written().map_err(unsaved)?;
        let download = written.read().map_err(unsaved)?;
        self.install(Install {
            name: &name,
            staged: written,
            download,
            published,
            validators,
            stamp,
        })
    }

    fn months(&self) -> Vec<Month> {
        let this = Month::of(self.order.now);
        let previous = this.previous();
        let is_recent = self
            .order
            .held
            .stamp
            .and_then(Stamp::as_month)
            .is_some_and(|held| held >= previous);
        if is_recent {
            vec![this]
        } else {
            vec![this, previous]
        }
    }

    fn month(&mut self, archive: &Archive<'_>, month: Month) -> Result<Option<Refreshed>, Failure> {
        let stamp = Stamp::Month(month);
        let name = dated(self.order.entry, &stamp)?;
        let mut staged = self.shelf.stage(&name).map_err(unsaved)?;
        let mut unpacking = Unpacking::new(&mut staged, archive.unpacked.ceiling());
        let fetched = self.fetch(
            &address(&format!(
                "{}{}{}",
                archive.prefix,
                month.name(),
                archive.suffix
            ))?,
            archive.packed,
            &Validators::default(),
            &mut unpacking,
        );
        match fetched {
            Err(Failure::Fetch(FetchError::Status {
                code: NOT_FOUND, ..
            })) => return Ok(None),
            Err(failure) => return Err(failure),
            Ok(_) => {}
        }
        unpacking
            .finish()
            .map_err(|error| Failure::Unpacked(Message::new(error.to_string())))?;
        let mut written = staged.written().map_err(unsaved)?;
        let bytes = written.read().map_err(unsaved)?;
        let index = self.keep(&name, written, bytes)?;
        Ok(Some(Refreshed::Changed {
            index,
            validators: Validators::default(),
            stamp: Some(stamp),
        }))
    }

    fn monthly(&mut self, archive: &Archive<'_>) -> Result<Refreshed, Failure> {
        let this = Month::of(self.order.now);
        for month in self.months() {
            if let Some(refreshed) = self.month(archive, month)? {
                return Ok(refreshed);
            }
        }
        Err(Failure::NotPublished(this.name()))
    }

    fn whole(
        &mut self,
        address: &HttpsAddress,
        expected: Expected,
        name: &FileName,
    ) -> Result<Refreshed, Failure> {
        let held = self.order.held;
        let mut staged = self.shelf.stage(name).map_err(unsaved)?;
        let Some(validators) = self.fetch(address, expected, held.validators, &mut staged)? else {
            return Ok(Refreshed::Unchanged);
        };
        let mut written = staged.written().map_err(unsaved)?;
        let bytes = written.read().map_err(unsaved)?;
        let index = self.keep(name, written, bytes)?;
        Ok(Refreshed::Changed {
            index,
            validators,
            stamp: None,
        })
    }

    fn fetch(
        &mut self,
        address: &HttpsAddress,
        expected: Expected,
        validators: &Validators,
        sink: &mut dyn Write,
    ) -> Result<Option<Validators>, Failure> {
        let stop = self.order.stop;
        let fetched = self
            .http
            .fetch(&request(address, validators, expected, Some(stop)), sink);
        match fetched {
            _ if stop.load(Ordering::Acquire) => Err(Failure::Stopped),
            Ok(Fetched::Unchanged) => Ok(None),
            Ok(Fetched::Changed {
                validators: fresh, ..
            }) => Ok(Some(fresh)),
            Err(error) => Err(Failure::Fetch(error)),
        }
    }

    fn commit(&self, name: &FileName, written: Written, index: &Index) -> Result<(), Failure> {
        if let Some(categories) = index.categories() {
            self.shelf
                .put(
                    name,
                    &formats::kept_categories(categories),
                    Durability::Synced,
                )
                .map_err(unsaved)?;
        } else {
            written.commit().map_err(unsaved)?;
        }
        Ok(())
    }

    fn keep(&self, name: &FileName, written: Written, bytes: Vec<u8>) -> Result<Index, Failure> {
        let index = admitted(self.order.entry, bytes, &self.order.held)?;
        if self.order.stop.load(Ordering::Acquire) {
            return Err(Failure::Stopped);
        }
        self.commit(name, written, &index)?;
        Ok(index.settled(&self.shelf.path(name)))
    }
}

fn admit(index: &Index, held: &Existing<'_>) -> Result<(), Failure> {
    let records = index.records();
    if records == 0 {
        return Err(Failure::Empty);
    }
    if records.saturating_mul(2) < held.records {
        return Err(Failure::TooFew {
            records,
            held: held.records,
        });
    }
    let built = index.built().unwrap_or(UNIX_EPOCH);
    let held_built = held.built.unwrap_or(UNIX_EPOCH);
    if built < held_built {
        return Err(Failure::Older {
            built: Some(built),
            held: Some(held_built),
        });
    }
    Ok(())
}

fn request<'request>(
    address: &'request HttpsAddress,
    validators: &'request Validators,
    expected: Expected,
    stop: Option<&'request AtomicBool>,
) -> Request<'request> {
    let conditional = match expected.conditional {
        Freshness::Unconditional => Conditional::Unconditional,
        Freshness::IfChanged => Conditional::IfChanged(validators),
    };
    Request {
        address,
        conditional,
        ceiling: Ceiling(expected.ceiling()),
        accept: Accept::Anything,
        budget: BUDGET,
        stop,
    }
}

fn admitted(
    entry: &CatalogueEntry,
    download: Vec<u8>,
    held: &Existing<'_>,
) -> Result<Index, Failure> {
    let index = entry
        .kind
        .parse(download)
        .and_then(Index::walked)
        .map_err(Failure::Unparsed)?;
    admit(&index, held)?;
    Ok(index)
}

pub(crate) fn trial(
    entry: &CatalogueEntry,
    address: &HttpsAddress,
    held: &Existing<'_>,
    stop: &AtomicBool,
    http: &mut Http,
) -> Result<usize, Failure> {
    let expected = match entry.source {
        Provider::Feed(download) => download.expected,
        Provider::Page { file, .. } => file,
        Provider::Checksummed { .. } | Provider::Monthly { .. } => {
            return Err(Failure::NoTrial(entry.key.to_owned()));
        }
    };
    let validators = Validators::default();
    let mut download = Vec::new();
    http.fetch(
        &request(address, &validators, expected, Some(stop)),
        &mut download,
    )
    .map_err(Failure::Fetch)?;
    let index = admitted(entry, download, held)?;
    Ok(index.records())
}
