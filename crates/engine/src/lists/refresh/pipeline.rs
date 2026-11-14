use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::write::GzDecoder;

use super::super::SHA_256_BYTES;
use super::super::catalogue::{
    Bytes, CatalogueEntry, CatalogueLink, Downloadable, Expected, Freshness, GROWTH, ListSource,
    Remote,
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
use crate::replacement::is_at_least_half;

const BUDGET: Duration = Duration::from_hours(1);

pub(crate) struct Order<'order> {
    pub(crate) entry: &'order CatalogueEntry<'order>,
    pub(crate) download: Downloadable<'order>,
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

pub(crate) enum Refreshed {
    Unchanged,
    Changed {
        index: Index,
        validators: Validators,
        stamp: Option<Stamp>,
    },
}

struct Install<'install> {
    name: &'install FileName,
    staged: Written,
    download: Vec<u8>,
    published: [u8; SHA_256_BYTES],
    validators: Validators,
    stamp: Stamp,
}

fn admit(index: &Index, held: &Existing<'_>) -> Result<(), Failure> {
    let records = index.records();
    if records == 0 {
        return Err(Failure::Empty);
    }
    if !is_at_least_half(records, held.records) {
        return Err(Failure::TooFew {
            records,
            held: held.records,
        });
    }
    let built = index.built().unwrap_or(UNIX_EPOCH);
    let held = held.built.unwrap_or(UNIX_EPOCH);
    if built < held {
        return Err(Failure::Older {
            built: Some(built),
            held: Some(held),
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

pub(crate) fn trial(
    entry: &CatalogueEntry<'_>,
    address: &HttpsAddress,
    held: &Existing<'_>,
    stop: &AtomicBool,
    http: &mut Http,
) -> Result<usize, Failure> {
    let expected = match entry.source {
        ListSource::Feed(download) => download.expected,
        ListSource::Page { file, .. } => file,
        ListSource::BuiltIn | ListSource::Checksummed { .. } | ListSource::Monthly { .. } => {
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
    let index = entry
        .kind
        .parse(download)
        .and_then(Index::walked)
        .map_err(Failure::Unparsed)?;
    admit(&index, held)?;
    Ok(index.records())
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
        match self.order.download {
            Downloadable::Feed(download) => {
                let address = address(download.address)?;
                let name = named(self.order.entry.key)?;
                self.whole(&address, download.expected, &name)
            }
            Downloadable::Page { page, link, file } => self.through_page(page, link, file),
            Downloadable::Checksummed { file, checksum } => self.checksummed(file, checksum),
            Downloadable::Monthly {
                prefix,
                suffix,
                packed,
                unpacked,
            } => self.monthly((prefix, suffix), packed, unpacked),
        }
    }

    fn through_page(
        &mut self,
        page: Remote<'_>,
        link: CatalogueLink<'_>,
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
        let found = formats::link(text, link.starts, link.ends).map_err(Failure::Unparsed)?;
        let name = named(self.order.entry.key)?;
        self.whole(&address(found)?, file, &name)
    }

    fn published(
        &mut self,
        checksum: Remote<'_>,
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

    fn install(&mut self, install: Install<'_>) -> Result<Refreshed, Failure> {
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

    fn checksummed(
        &mut self,
        file: Remote<'_>,
        checksum: Remote<'_>,
    ) -> Result<Refreshed, Failure> {
        let Some((validators, published)) = self.published(checksum)? else {
            return Ok(Refreshed::Unchanged);
        };
        let stamp = Stamp::day(self.order.now);
        let name = dated(self.order.entry, &stamp)?;
        let mut staged = self.shelf.stage(&name).map_err(|error| unsaved(&error))?;
        self.fetch(
            &address(file.address)?,
            file.expected,
            &Validators::default(),
            &mut staged,
        )?;
        let mut written = staged.written().map_err(|error| unsaved(&error))?;
        let download = written.read().map_err(|error| unsaved(&error))?;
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

    fn month(
        &mut self,
        prefix: &str,
        suffix: &str,
        packed: Expected,
        unpacked: Bytes,
        month: Month,
    ) -> Result<Option<Refreshed>, Failure> {
        let stamp = Stamp::Month(month);
        let name = dated(self.order.entry, &stamp)?;
        let staged = self.shelf.stage(&name).map_err(|error| unsaved(&error))?;
        let mut unpacking = Unpacking::new(staged, unpacked.value().saturating_mul(GROWTH));
        let fetched = self.fetch(
            &address(&format!("{prefix}{}{suffix}", month.name()))?,
            packed,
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
        let staged = unpacking
            .finish()
            .map_err(|error| Failure::Unpacked(Message::new(error.to_string())))?;
        let mut written = staged.written().map_err(|error| unsaved(&error))?;
        let bytes = written.read().map_err(|error| unsaved(&error))?;
        let index = self.keep(&name, written, bytes)?;
        Ok(Some(Refreshed::Changed {
            index,
            validators: Validators::default(),
            stamp: Some(stamp),
        }))
    }

    fn monthly(
        &mut self,
        (prefix, suffix): (&str, &str),
        packed: Expected,
        unpacked: Bytes,
    ) -> Result<Refreshed, Failure> {
        let this = Month::of(self.order.now);
        for month in self.months() {
            if let Some(refreshed) = self.month(prefix, suffix, packed, unpacked, month)? {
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
        let mut staged = self.shelf.stage(name).map_err(|error| unsaved(&error))?;
        let Some(validators) = self.fetch(address, expected, held.validators, &mut staged)? else {
            return Ok(Refreshed::Unchanged);
        };
        let mut written = staged.written().map_err(|error| unsaved(&error))?;
        let bytes = written.read().map_err(|error| unsaved(&error))?;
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
            Ok(Fetched::Changed { validators, .. }) => Ok(Some(validators)),
            Err(error) => Err(Failure::Fetch(error)),
        }
    }

    fn commit(&mut self, name: &FileName, written: Written, index: &Index) -> Result<(), Failure> {
        if let Some(categories) = index.categories() {
            self.shelf
                .put(
                    name,
                    &formats::kept_categories(categories),
                    Durability::Synced,
                )
                .map_err(|error| unsaved(&error))?;
        } else {
            written.commit().map_err(|error| unsaved(&error))?;
        }
        Ok(())
    }

    fn keep(
        &mut self,
        name: &FileName,
        written: Written,
        bytes: Vec<u8>,
    ) -> Result<Index, Failure> {
        let index = self
            .order
            .entry
            .kind
            .parse(bytes)
            .and_then(Index::walked)
            .map_err(Failure::Unparsed)?;
        admit(&index, &self.order.held)?;
        if self.order.stop.load(Ordering::Acquire) {
            return Err(Failure::Stopped);
        }
        self.commit(name, written, &index)?;
        Ok(index.settled(&self.shelf.path(name)))
    }
}

struct Capped<W: Write> {
    inner: W,
    left: u64,
}

#[cfg(test)]
impl<W: Write> Capped<W> {
    fn recording(inner: W, left: u64) -> Self {
        Self { inner, left }
    }

    fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: Write> Write for Capped<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if length > self.left {
            return Err(io::Error::other("the unpacked file passed its ceiling"));
        }
        let written = self.inner.write(bytes)?;
        self.left -= u64::try_from(written).unwrap_or(u64::MAX).min(self.left);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

#[cfg(feature = "fuzzing")]
pub(crate) fn unpack(download: &[u8], ceiling: u64) -> Option<Vec<u8>> {
    if !download.starts_with(&GZIP_MAGIC) {
        return None;
    }
    let mut unpacking = Unpacking::new(Vec::new(), ceiling);
    if unpacking.write_all(download).is_err() {
        return Some(Vec::new());
    }
    match unpacking.finish() {
        Ok(bytes) => Some(bytes),
        Err(_) => Some(Vec::new()),
    }
}

struct Unpacking<W: Write> {
    capped: Option<Capped<W>>,
    decoder: Option<GzDecoder<Capped<W>>>,
    head: Vec<u8>,
    is_deciding: bool,
}

impl<W: Write> Unpacking<W> {
    fn new(inner: W, left: u64) -> Self {
        Self {
            capped: Some(Capped { inner, left }),
            decoder: None,
            head: Vec::with_capacity(GZIP_MAGIC.len()),
            is_deciding: true,
        }
    }

    fn finish(&mut self) -> io::Result<W> {
        if let Some(mut capped) = self.capped.take() {
            capped.write_all(&std::mem::take(&mut self.head))?;
            return Ok(capped.inner);
        }
        let decoder = self
            .decoder
            .take()
            .ok_or_else(|| io::Error::other("the unpacking has no file"))?;
        Ok(decoder.finish()?.inner)
    }

    fn forward(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(decoder) = &mut self.decoder {
            return decoder.write(bytes);
        }
        match self.capped.as_mut() {
            Some(capped) => capped.write(bytes),
            None => Err(io::Error::other("the unpacking has no file")),
        }
    }
}

impl<W: Write> Write for Unpacking<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if !self.is_deciding {
            return self.forward(bytes);
        }
        let take = GZIP_MAGIC
            .len()
            .saturating_sub(self.head.len())
            .min(bytes.len());
        self.head
            .extend_from_slice(bytes.get(..take).unwrap_or_default());
        if self.head.len() < GZIP_MAGIC.len() {
            return Ok(take);
        }
        let is_packed = self.head == GZIP_MAGIC;
        let head = std::mem::take(&mut self.head);
        let capped = self
            .capped
            .take()
            .ok_or_else(|| io::Error::other("the unpacking has no file"))?;
        self.is_deciding = false;
        if is_packed {
            let mut decoder = GzDecoder::new(capped);
            decoder.write_all(&head)?;
            self.decoder = Some(decoder);
        } else {
            let mut capped = capped;
            capped.write_all(&head)?;
            self.capped = Some(capped);
        }
        Ok(take)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(decoder) = &mut self.decoder {
            return decoder.flush();
        }
        self.capped.as_mut().map_or(Ok(()), Write::flush)
    }
}

#[cfg(test)]
mod tests;
