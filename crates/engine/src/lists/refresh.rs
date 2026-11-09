use std::io::{self, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use flate2::write::GzDecoder;

use super::SHA_256_BYTES;
use super::catalogue::{
    CatalogueEntry, CatalogueLink, Download, Downloadable, Expected, Freshness, GROWTH, ListKind,
    ListSource,
};
use super::failure::Failure;
use super::formats::{self, ParseError};
use super::index::{Blocks, Categories, Category, Makers, Networks, Shares};
use super::month::Month;
use super::upkeep::{Stamp, file_name};
use crate::cache::{Durability, FileName, Shelf, Written};
use crate::http::{
    Accept, Ceiling, Conditional, FetchError, Fetched, Http, HttpsAddress, NOT_FOUND, Request,
    Validators,
};
use crate::location::{AsNumber, Cities, Locations, MaxMindDatabase, MaxMindLayout};
use crate::replacement::is_at_least_half;
use crate::special::SpecialBlocks;
const BUDGET: Duration = Duration::from_hours(1);

pub(crate) enum Index {
    Blocks(Blocks),
    Categories(Categories),
    Networks(Networks),
    Shares(Shares),
    Makers(Makers),
    Special(SpecialBlocks),
    Countries(Arc<MaxMindDatabase>),
    Registry(Arc<MaxMindDatabase>),
    Cities(Arc<Cities>),
}

impl Index {
    pub(crate) fn records(&self) -> usize {
        match self {
            Self::Blocks(blocks) => blocks.records(),
            Self::Categories(categories) => categories.records(),
            Self::Networks(networks) => networks.records(),
            Self::Shares(shares) => shares.records(),
            Self::Makers(makers) => makers.records(),
            Self::Special(blocks) => blocks.records(),
            Self::Countries(database) | Self::Registry(database) => database.records(),
            Self::Cities(cities) => cities.records(),
        }
    }

    pub(crate) fn built(&self) -> u64 {
        match self {
            Self::Countries(database) | Self::Registry(database) => database.built(),
            Self::Cities(cities) => cities.built(),
            Self::Blocks(_)
            | Self::Categories(_)
            | Self::Networks(_)
            | Self::Shares(_)
            | Self::Makers(_)
            | Self::Special(_) => 0,
        }
    }

    pub(crate) fn blocks(&self) -> Option<&Blocks> {
        match self {
            Self::Blocks(blocks) => Some(blocks),
            Self::Categories(_)
            | Self::Networks(_)
            | Self::Shares(_)
            | Self::Makers(_)
            | Self::Special(_)
            | Self::Countries(_)
            | Self::Registry(_)
            | Self::Cities(_) => None,
        }
    }

    pub(crate) fn categories(&self) -> Option<&Categories> {
        match self {
            Self::Categories(categories) => Some(categories),
            Self::Blocks(_)
            | Self::Networks(_)
            | Self::Shares(_)
            | Self::Makers(_)
            | Self::Special(_)
            | Self::Countries(_)
            | Self::Registry(_)
            | Self::Cities(_) => None,
        }
    }

    pub(crate) fn category(&self, network: AsNumber) -> Option<&Category> {
        match self {
            Self::Categories(categories) => categories.of(&network),
            Self::Blocks(_)
            | Self::Networks(_)
            | Self::Shares(_)
            | Self::Makers(_)
            | Self::Special(_)
            | Self::Countries(_)
            | Self::Registry(_)
            | Self::Cities(_) => None,
        }
    }

    pub(crate) fn shares(&self) -> Option<&Shares> {
        match self {
            Self::Shares(shares) => Some(shares),
            Self::Blocks(_)
            | Self::Categories(_)
            | Self::Networks(_)
            | Self::Makers(_)
            | Self::Special(_)
            | Self::Countries(_)
            | Self::Registry(_)
            | Self::Cities(_) => None,
        }
    }

    pub(crate) fn has_network(&self, network: AsNumber) -> bool {
        match self {
            Self::Networks(networks) => networks.of(&network).is_some(),
            Self::Blocks(_)
            | Self::Categories(_)
            | Self::Shares(_)
            | Self::Makers(_)
            | Self::Special(_)
            | Self::Countries(_)
            | Self::Registry(_)
            | Self::Cities(_) => false,
        }
    }

    pub(crate) fn maker(&self, prefix: [u8; 3]) -> Option<&str> {
        match self {
            Self::Makers(makers) => makers.of(&prefix).map(|maker| &**maker),
            Self::Blocks(_)
            | Self::Categories(_)
            | Self::Networks(_)
            | Self::Shares(_)
            | Self::Special(_)
            | Self::Countries(_)
            | Self::Registry(_)
            | Self::Cities(_) => None,
        }
    }

    pub(crate) fn special(&self) -> Option<&SpecialBlocks> {
        match self {
            Self::Special(blocks) => Some(blocks),
            Self::Blocks(_)
            | Self::Categories(_)
            | Self::Networks(_)
            | Self::Shares(_)
            | Self::Makers(_)
            | Self::Countries(_)
            | Self::Registry(_)
            | Self::Cities(_) => None,
        }
    }

    pub(crate) fn install(&self, locations: &mut Locations) {
        match self {
            Self::Countries(database) => locations.set_countries(Arc::clone(database)),
            Self::Registry(database) => locations.set_networks(Arc::clone(database)),
            Self::Cities(cities) => locations.set_cities(Arc::clone(cities)),
            Self::Special(blocks) => locations.set_special(blocks.clone()),
            Self::Blocks(_)
            | Self::Categories(_)
            | Self::Networks(_)
            | Self::Shares(_)
            | Self::Makers(_) => {}
        }
    }
}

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
    pub(crate) built: u64,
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

pub(crate) fn parse(kind: &ListKind<'_>, download: Vec<u8>) -> Result<Index, ParseError> {
    match kind {
        ListKind::Addresses { format, .. } => {
            formats::addresses(format, &download).map(Index::Blocks)
        }
        ListKind::Categories => formats::categories(&download).map(Index::Categories),
        ListKind::HostingNetworks => formats::hosting_networks(&download).map(Index::Networks),
        ListKind::Shares => formats::shares(&download).map(Index::Shares),
        ListKind::Makers => formats::makers(&download).map(Index::Makers),
        ListKind::Special => SpecialBlocks::parse(formats::text(&download)?)
            .map(Index::Special)
            .ok_or(ParseError::NoRegistryRows),
        ListKind::Countries => database(download, MaxMindLayout::Countries),
        ListKind::Networks => database(download, MaxMindLayout::Networks),
        ListKind::Cities => Cities::open(download)
            .map(|cities| Index::Cities(Arc::new(cities)))
            .map_err(|error| ParseError::GeoIp(error.to_string())),
    }
}

fn database(download: Vec<u8>, layout: MaxMindLayout) -> Result<Index, ParseError> {
    let database = MaxMindDatabase::open(download, layout)
        .map_err(|error| ParseError::GeoIp(error.to_string()))?;
    Ok(match layout {
        MaxMindLayout::Countries => Index::Countries(Arc::new(database)),
        MaxMindLayout::Networks => Index::Registry(Arc::new(database)),
    })
}

pub(crate) fn load(
    entry: &CatalogueEntry<'_>,
    shelf: &Shelf,
    stamp: Option<&Stamp>,
) -> Result<Option<Index>, Failure> {
    if matches!(entry.source, ListSource::BuiltIn) {
        return Ok(parse(&entry.kind, Vec::new()).ok());
    }
    let Some(name) = file_name(entry, stamp) else {
        return Ok(None);
    };
    let Some(download) = shelf
        .read(&name)
        .map_err(|error| unreadable(entry, &error.to_string()))?
    else {
        return Ok(None);
    };
    let index =
        parse(&entry.kind, download).map_err(|error| unreadable(entry, &error.to_string()))?;
    if index.records() == 0 {
        return Err(unreadable(entry, "it holds no records"));
    }
    Ok(Some(index))
}

fn unreadable(entry: &CatalogueEntry<'_>, reason: &str) -> Failure {
    Failure::Saved {
        list: entry.key.to_owned(),
        reason: reason.to_owned(),
    }
}

fn dated(entry: &CatalogueEntry<'_>, stamp: &Stamp) -> Result<FileName, Failure> {
    file_name(entry, Some(stamp))
        .ok_or_else(|| Failure::Unsaved(format!("{} has no file name", entry.key)))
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
    if index.built() < held.built {
        return Err(Failure::Older {
            built: index.built(),
            held: held.built,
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
        &request(address, &validators, expected, None),
        &mut download,
    )
    .map_err(Failure::Fetch)?;
    let index = parse(&entry.kind, download).map_err(Failure::Unparsed)?;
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
        page: Download<'_>,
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
        checksum: Download<'_>,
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
        file: Download<'_>,
        checksum: Download<'_>,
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
        unpacked: u64,
        month: Month,
    ) -> Result<Option<Refreshed>, Failure> {
        let stamp = Stamp::Month(month);
        let name = dated(self.order.entry, &stamp)?;
        let staged = self.shelf.stage(&name).map_err(|error| unsaved(&error))?;
        let mut unpacking = Unpacking::new(staged, unpacked.saturating_mul(GROWTH));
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
            .map_err(|error| Failure::Unpacked(error.to_string()))?;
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
        unpacked: u64,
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
        let index = parse(&self.order.entry.kind, bytes).map_err(Failure::Unparsed)?;
        admit(&index, &self.order.held)?;
        if self.order.stop.load(Ordering::Acquire) {
            return Err(Failure::Stopped);
        }
        self.commit(name, written, &index)?;
        Ok(index)
    }
}

fn address(text: &str) -> Result<HttpsAddress, Failure> {
    HttpsAddress::parse_list(text).map_err(|_| Failure::Address(text.to_owned()))
}

fn named(text: &str) -> Result<FileName, Failure> {
    FileName::new(text).ok_or_else(|| Failure::Unsaved(format!("{text} is no file name")))
}

fn unsaved(error: &io::Error) -> Failure {
    Failure::Unsaved(error.to_string())
}

struct Capped<W: Write> {
    inner: W,
    left: u64,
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
mod tests {
    use std::io::{self, Read};
    use std::path::PathBuf;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use std::{env, fs};

    use std::fmt::Write;
    use std::net::Ipv4Addr;

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::{
        Capped, Existing, Index, Order, Refresh, Refreshed, SHA_256_BYTES, Unpacking, admit, load,
        parse, request,
    };
    use crate::block::IpRange;
    use crate::cache::{FileName, Shelf};
    use crate::folders::Folders;
    use crate::http::{
        Conditional, Exchange, FetchError, Header, Headers, Http, HttpsAddress, Incoming, Outgoing,
        Validators,
    };
    use crate::lists::catalogue::{CATALOGUE, CatalogueEntry, Expected, ListKind, ListSource};
    use crate::lists::failure::Failure;
    use crate::lists::formats::ParseError;
    use crate::lists::index::Blocks;
    use crate::lists::month::Month;
    use crate::lists::upkeep::Stamp;
    use crate::location::{Cities, MaxMindDatabase, MaxMindLayout};
    use crate::test_support::NOW;
    use crate::test_support::fixtures::{CITIES, CLOUDFLARE, COUNTRIES, NETWORKS};

    #[derive(Clone)]
    struct Answer {
        status: u16,
        entity_tag: Option<String>,
        body: Vec<u8>,
    }

    struct Feed {
        answers: Vec<(String, Answer)>,
        heard: Arc<Mutex<Vec<Vec<Header>>>>,
    }

    impl Exchange for Feed {
        fn exchange(&mut self, outgoing: &Outgoing<'_>) -> Result<Incoming<'_>, String> {
            self.heard
                .lock()
                .expect("the log is writable")
                .push(outgoing.headers().to_vec());
            let answer = self
                .answers
                .iter()
                .find(|(fragment, _)| outgoing.address().text().contains(fragment.as_str()))
                .map(|(_, answer)| answer.clone())
                .ok_or("no answer for that address")?;
            let body: Box<dyn Read> = Box::new(io::Cursor::new(answer.body));
            Ok(Incoming::new(
                answer.status,
                outgoing.address().text().to_owned(),
                SystemTime::now(),
                Headers {
                    entity_tag: answer.entity_tag,
                    ..Headers::default()
                },
                body,
            ))
        }
    }

    struct Stopping(Arc<AtomicBool>);

    impl Read for Stopping {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.0.store(true, std::sync::atomic::Ordering::Release);
            let mut list = CLOUDFLARE;
            list.read(bytes)
        }
    }

    struct Midway(Arc<AtomicBool>);

    impl Exchange for Midway {
        fn exchange(&mut self, outgoing: &Outgoing<'_>) -> Result<Incoming<'_>, String> {
            Ok(Incoming::new(
                200,
                outgoing.address().text().to_owned(),
                SystemTime::now(),
                Headers::default(),
                Box::new(Stopping(Arc::clone(&self.0))),
            ))
        }
    }

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(test: &str) -> Self {
            let folder =
                env::temp_dir().join(format!("sniffer-lists-{test}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&folder);
            Self(folder)
        }

        fn shelf(&self) -> Shelf {
            Shelf::open(
                &Folders::under(&self.0.join("Roaming"), &self.0.join("Local")),
                &FileName::new("lists").expect("a file name"),
            )
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn entry(key: &str) -> &'static CatalogueEntry<'static> {
        CATALOGUE
            .iter()
            .find(|entry| entry.key == key)
            .expect("a catalogue entry")
    }

    fn day(text: &str) -> Stamp {
        Stamp::Day(text.to_owned())
    }

    fn month(text: &str) -> Stamp {
        Stamp::Month(Month::parse(text).expect("a month"))
    }

    fn answer(status: u16, body: &[u8]) -> Answer {
        Answer {
            status,
            entity_tag: Some("\"seven\"".to_owned()),
            body: body.to_vec(),
        }
    }

    fn serving(answers: Vec<(&str, Answer)>) -> (Http, Arc<Mutex<Vec<Vec<Header>>>>) {
        let heard = Arc::default();
        let feed = Feed {
            answers: answers
                .into_iter()
                .map(|(fragment, answer)| (fragment.to_owned(), answer))
                .collect(),
            heard: Arc::clone(&heard),
        };
        (Http::new(Box::new(feed)), heard)
    }

    fn answering(status: u16, body: &[u8]) -> (Http, Arc<Mutex<Vec<Vec<Header>>>>) {
        serving(vec![("", answer(status, body))])
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "an order takes the system's digest, which can fail"
    )]
    fn digest(bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]> {
        let mut digest = [0; SHA_256_BYTES];
        for (index, byte) in bytes.iter().enumerate() {
            digest[index % SHA_256_BYTES] ^=
                byte.wrapping_add(u8::try_from(index % 251).expect("a small index"));
        }
        Some(digest)
    }

    fn refusing_digest(_bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]> {
        None
    }

    fn published(bytes: &[u8]) -> Vec<u8> {
        let hex = digest(bytes)
            .expect("a digest")
            .iter()
            .fold(String::new(), |mut hex, byte| {
                let _ = write!(hex, "{byte:02x}");
                hex
            });
        format!("{hex}  file.mmdb\n").into_bytes()
    }

    fn order<'order>(
        entry: &'order CatalogueEntry<'order>,
        held_records: usize,
        stop: &'order AtomicBool,
        validators: &'order Validators,
    ) -> Order<'order> {
        Order {
            entry,
            download: entry.downloadable().expect("a downloadable entry"),
            held: Existing {
                validators,
                records: held_records,
                built: 0,
                stamp: None,
            },
            stop,
            now: UNIX_EPOCH + Duration::from_secs(NOW),
            digest: &digest,
        }
    }

    fn refresh(order: &Order<'_>, http: &mut Http, shelf: &Shelf) -> Result<Refreshed, Failure> {
        Refresh::new(order, http, shelf).run()
    }

    #[test]
    fn admits_a_download_only_when_it_holds_enough_records_and_is_not_older() {
        let validators = Validators::default();
        let database = || parse(&ListKind::Networks, NETWORKS.to_vec()).expect("the fixture opens");
        let built = database().built();
        let held = |records, built| Existing {
            validators: &validators,
            records,
            built,
            stamp: None,
        };
        let blocks = |records: usize| {
            let ranges = (0..records)
                .map(|index| {
                    let address = u32::try_from(index).expect("a small index");
                    let address = address.saturating_mul(2);
                    IpRange::new(Ipv4Addr::from(address), Ipv4Addr::from(address)).expect("a range")
                })
                .collect();
            Index::Blocks(Blocks::new(ranges))
        };
        let cases = [
            (blocks(0), held(0, 0), Err(Failure::Empty)),
            (blocks(0), held(4, 0), Err(Failure::Empty)),
            (
                blocks(1),
                held(3, 0),
                Err(Failure::TooFew {
                    records: 1,
                    held: 3,
                }),
            ),
            (blocks(1), held(2, 0), Ok(())),
            (blocks(2), held(4, 0), Ok(())),
            (
                blocks(4),
                held(9, 0),
                Err(Failure::TooFew {
                    records: 4,
                    held: 9,
                }),
            ),
            (blocks(5), held(10, 0), Ok(())),
            (
                blocks(1),
                held(4, 1),
                Err(Failure::TooFew {
                    records: 1,
                    held: 4,
                }),
            ),
            (
                database(),
                held(0, built + 1),
                Err(Failure::Older {
                    built,
                    held: built + 1,
                }),
            ),
            (database(), held(0, built), Ok(())),
        ];
        for (index, held, expected) in cases {
            let records = index.records();
            assert_eq!(admit(&index, &held), expected, "{records} records");
        }
    }

    fn kept(refreshed: Result<Refreshed, Failure>) -> Option<(Option<Stamp>, Validators)> {
        match refreshed {
            Ok(Refreshed::Changed {
                stamp, validators, ..
            }) => Some((stamp, validators)),
            Ok(Refreshed::Unchanged) | Err(_) => None,
        }
    }

    fn changed(refreshed: Result<Refreshed, Failure>) -> Option<(Index, Validators)> {
        match refreshed {
            Ok(Refreshed::Changed {
                index, validators, ..
            }) => Some((index, validators)),
            Ok(Refreshed::Unchanged) | Err(_) => None,
        }
    }

    fn stored(shelf: &Shelf, key: &str) -> Option<Vec<u8>> {
        shelf
            .read(&FileName::new(key).expect("a file name"))
            .expect("the shelf reads")
    }

    #[test]
    fn keeps_a_good_download_and_reads_it_back_at_launch() {
        let scratch = Scratch::new("good");
        let shelf = scratch.shelf();
        let (mut http, _) = answering(200, CLOUDFLARE);
        let stop = AtomicBool::new(false);
        let validators = Validators::default();
        let refreshed = refresh(
            &order(entry("cloudflare"), 0, &stop, &validators),
            &mut http,
            &shelf,
        );
        let (index, validators) = changed(refreshed).expect("the list is kept");
        assert_eq!(index.records(), 4);
        assert_eq!(validators.entity_tag.as_deref(), Some("\"seven\""));
        assert_eq!(stored(&shelf, "cloudflare").as_deref(), Some(CLOUDFLARE));
        assert_eq!(
            load(entry("cloudflare"), &shelf, None)
                .expect("the cache reads")
                .map(|index| index.records()),
            Some(4)
        );
        assert_eq!(shelf.names().expect("the shelf lists").len(), 1);
    }

    #[test]
    fn says_when_a_saved_list_cannot_be_read() {
        let scratch = Scratch::new("broken");
        let shelf = scratch.shelf();
        let origin = entry("origin-asn");
        let name = FileName::new("origin-asn-20200101.mmdb").expect("a file name");
        let mut staged = shelf.stage(&name).expect("the shelf stages");
        io::Write::write_all(&mut staged, b"not a database").expect("the broken file writes");
        staged
            .written()
            .expect("the broken file syncs")
            .commit()
            .expect("the broken file commits");
        let problem = load(origin, &shelf, Some(&day("20200101")))
            .err()
            .expect("the broken file is named");
        assert!(
            problem.to_string().contains("saved origin-asn list"),
            "{problem}"
        );
        assert!(problem.to_string().contains("GeoIP database"), "{problem}");
        assert!(
            load(origin, &shelf, Some(&day("20200102")))
                .expect("a missing file is no problem")
                .is_none()
        );
        let empty = FileName::new("cloudflare").expect("a file name");
        let mut staged = shelf.stage(&empty).expect("the shelf stages");
        io::Write::write_all(&mut staged, b"# nothing\n").expect("the empty file writes");
        staged
            .written()
            .expect("the empty file syncs")
            .commit()
            .expect("the empty file commits");
        assert_eq!(
            load(entry("cloudflare"), &shelf, None).err(),
            Some(Failure::Saved {
                list: "cloudflare".to_owned(),
                reason: "it holds no records".to_owned(),
            })
        );
    }

    #[test]
    fn asks_whether_a_list_changed_and_keeps_it_when_it_did_not() {
        let scratch = Scratch::new("unchanged");
        let shelf = scratch.shelf();
        let stop = AtomicBool::new(false);
        let validators = Validators {
            entity_tag: Some("\"seven\"".to_owned()),
            last_modified: None,
        };
        let (mut http, heard) = answering(304, b"");
        let refreshed = refresh(
            &order(entry("mullvad"), 566, &stop, &validators),
            &mut http,
            &shelf,
        );
        assert!(matches!(&refreshed, Ok(Refreshed::Unchanged)));
        assert_eq!(
            heard.lock().expect("the log is readable").as_slice(),
            [vec![Header::IfNoneMatch("\"seven\"".to_owned())]]
        );
        assert_eq!(shelf.names().expect("the shelf lists"), []);
        assert!(kept(refreshed).is_none());
        assert!(
            changed(refresh(
                &order(entry("mullvad"), 566, &stop, &validators),
                &mut http,
                &shelf
            ))
            .is_none()
        );
    }

    #[test]
    fn leaves_the_last_good_copy_when_a_download_is_refused() {
        let scratch = Scratch::new("refused");
        let shelf = scratch.shelf();
        let validators = Validators::default();
        let calm = AtomicBool::new(false);
        let (mut http, _) = answering(200, CLOUDFLARE);
        assert!(
            refresh(
                &order(entry("cloudflare"), 0, &calm, &validators),
                &mut http,
                &shelf
            )
            .is_ok()
        );
        let stopped = AtomicBool::new(true);
        for (status, body, held, stop, failure) in [
            (
                200,
                b"<html>".as_slice(),
                4,
                &calm,
                Failure::Unparsed(ParseError::NoAddressBlock { line: 1 }),
            ),
            (200, b"# nothing\n".as_slice(), 0, &calm, Failure::Empty),
            (
                200,
                b"10.0.0.0/8\n".as_slice(),
                4,
                &calm,
                Failure::TooFew {
                    records: 1,
                    held: 4,
                },
            ),
            (
                503,
                b"".as_slice(),
                4,
                &calm,
                Failure::Fetch(FetchError::Status {
                    code: 503,
                    wait: None,
                }),
            ),
            (200, CLOUDFLARE, 4, &stopped, Failure::Stopped),
        ] {
            let (mut http, _) = answering(status, body);
            assert_eq!(
                refresh(
                    &order(entry("cloudflare"), held, stop, &validators),
                    &mut http,
                    &shelf
                )
                .err(),
                Some(failure)
            );
            assert_eq!(stored(&shelf, "cloudflare").as_deref(), Some(CLOUDFLARE));
            assert_eq!(shelf.names().expect("the shelf lists").len(), 1);
        }
    }

    #[test]
    fn stops_before_asking_and_before_keeping_once_a_capture_starts() {
        let scratch = Scratch::new("stopped");
        let shelf = scratch.shelf();
        let stopped = AtomicBool::new(true);
        let validators = Validators::default();
        let (mut http, heard) = answering(200, CLOUDFLARE);
        assert_eq!(
            refresh(
                &order(entry("cloudflare"), 0, &stopped, &validators),
                &mut http,
                &shelf
            )
            .err(),
            Some(Failure::Stopped)
        );
        assert!(heard.lock().expect("the log is readable").is_empty());
        let mut staged = shelf
            .stage(&FileName::new("cloudflare").expect("a file name"))
            .expect("the shelf stages");
        io::Write::write_all(&mut staged, CLOUDFLARE).expect("the stage writes");
        let written = staged.written().expect("the stage completes");
        let stopped_order = order(entry("cloudflare"), 0, &stopped, &validators);
        assert_eq!(
            Refresh::new(&stopped_order, &mut http, &shelf)
                .keep(
                    &FileName::new("cloudflare").expect("a file name"),
                    written,
                    CLOUDFLARE.to_vec()
                )
                .err(),
            Some(Failure::Stopped)
        );
        assert_eq!(shelf.names().expect("the shelf lists"), []);
        let midway = Arc::new(AtomicBool::new(false));
        let mut http = Http::new(Box::new(Midway(Arc::clone(&midway))));
        assert_eq!(
            refresh(
                &order(entry("cloudflare"), 0, &midway, &validators),
                &mut http,
                &shelf
            )
            .err(),
            Some(Failure::Stopped)
        );
        assert_eq!(shelf.names().expect("the shelf lists"), []);
    }

    #[test]
    fn keeps_ipverse_trimmed_to_its_hosting_and_isp_networks() {
        let scratch = Scratch::new("ipverse");
        let shelf = scratch.shelf();
        let networks = br#"[{"asn":1,"metadata":{"category":"isp","handle":"LVLT-1"}},{"asn":2,"metadata":{"category":"education_research"}}]"#;
        let (mut http, _) = answering(200, networks);
        let stop = AtomicBool::new(false);
        let validators = Validators::default();
        assert!(
            refresh(
                &order(entry("ipverse"), 0, &stop, &validators),
                &mut http,
                &shelf
            )
            .is_ok()
        );
        assert_eq!(
            stored(&shelf, "ipverse").as_deref(),
            Some(br#"[{"asn":1,"metadata":{"category":"isp"}}]"#.as_slice())
        );
        assert_eq!(
            load(entry("ipverse"), &shelf, None)
                .expect("the cache reads")
                .map(|index| index.records()),
            Some(1)
        );
    }

    #[test]
    fn opens_each_kind_of_database_and_refuses_another_kind() {
        let kinds = [
            (ListKind::Countries, COUNTRIES),
            (ListKind::Networks, NETWORKS),
            (ListKind::Cities, CITIES),
        ];
        for (kind, fixture) in &kinds {
            let index = parse(kind, fixture.to_vec()).expect("the fixture opens");
            assert_eq!(index.records(), 1);
            assert!(index.blocks().is_none());
            for (other, wrong) in &kinds {
                if !std::ptr::eq(fixture, wrong) {
                    assert!(parse(other, fixture.to_vec()).is_err());
                }
            }
        }
        assert!(parse(&ListKind::Cities, b"not a database".to_vec()).is_err());
        let registry = parse(
            &ListKind::Special,
            b"Address Block,Globally Reachable\n10.0.0.0/8,False\n".to_vec(),
        );
        assert_eq!(registry.map(|index| index.records()), Ok(1));
        assert!(parse(&ListKind::Special, b"Prefix\n10.0.0.0/8\n".to_vec()).is_err());
        for (kind, list) in [
            (
                ListKind::HostingNetworks,
                b"ASN,Entity\n1442,x\n".as_slice(),
            ),
            (ListKind::Shares, b"AS,% of Country\nAS1,0.50\n".as_slice()),
            (
                ListKind::Makers,
                b"Registry,Assignment,Organization Name\nMA-L,286FB9,Nokia\n".as_slice(),
            ),
        ] {
            assert_eq!(
                parse(&kind, list.to_vec()).map(|index| index.records()),
                Ok(1)
            );
        }
    }

    #[test]
    fn counts_the_networks_a_database_holds_not_its_tree_nodes() {
        let database = MaxMindDatabase::open(NETWORKS.to_vec(), MaxMindLayout::Networks)
            .expect("the fixture opens");
        assert_eq!(database.records(), 1);
        assert_eq!(database.nodes(), 24);
        let countries = MaxMindDatabase::open(COUNTRIES.to_vec(), MaxMindLayout::Countries)
            .expect("the fixture opens");
        assert_eq!(countries.records(), 1);
        let cities = Cities::open(CITIES.to_vec()).expect("the fixture opens");
        assert_eq!(cities.records(), 1);
        assert_eq!(cities.nodes(), 24);
    }

    #[test]
    fn refuses_a_database_older_than_the_one_in_use() {
        let scratch = Scratch::new("older");
        let shelf = scratch.shelf();
        let index = parse(&ListKind::Networks, NETWORKS.to_vec()).expect("the fixture opens");
        assert_eq!(index.built(), NOW);
        let cities = parse(&ListKind::Cities, CITIES.to_vec()).expect("the fixture opens");
        assert_eq!(cities.built(), 1_793_491_200);
        let iana = entry("iana");
        let stop = AtomicBool::new(false);
        let validators = Validators::default();
        let (mut http, _) = answering(200, b"Address Block,Globally Reachable\n10.0.0.0/8,False\n");
        let mut later = order(iana, 0, &stop, &validators);
        later.held.built = 1;
        assert_eq!(
            refresh(&later, &mut http, &shelf).err(),
            Some(Failure::Older { built: 0, held: 1 })
        );
        assert_eq!(
            load(iana, &shelf, None)
                .expect("the cache reads")
                .map(|index| index.records()),
            None
        );
    }

    #[test]
    fn takes_the_one_file_azures_page_names() {
        let scratch = Scratch::new("azure");
        let shelf = scratch.shelf();
        let stop = AtomicBool::new(false);
        let validators = Validators::default();
        let link = "https://download.microsoft.com/download/7/1/d/71d86715-5596-4529-9b13-da13a5de5b63/ServiceTags_Public_20261102.json";
        let page = format!(
            r#"{{"name":"ServiceTags_Public_20261102.json","url":"{link}","size":"4570790"}}<a href="{link}" download="" class="dlcd">"#
        );
        let tags = br#"{"values":[{"properties":{"addressPrefixes":["4.145.74.52/30"]}}]}"#;
        let (mut http, _) = serving(vec![
            ("details.aspx", answer(200, page.as_bytes())),
            ("ServiceTags", answer(200, tags)),
        ]);
        let refreshed = refresh(
            &order(entry("azure"), 0, &stop, &validators),
            &mut http,
            &shelf,
        );
        assert_eq!(
            changed(refreshed).map(|(index, _)| index.records()),
            Some(1)
        );
        assert_eq!(stored(&shelf, "azure").as_deref(), Some(tags.as_slice()));
        for page in [
            "<html>no file</html>".to_owned(),
            format!(
                "<a href=\"{link}\"></a><a href=\"https://download.microsoft.com/other.json\"></a>"
            ),
        ] {
            let (mut http, _) = serving(vec![
                ("details.aspx", answer(200, page.as_bytes())),
                ("ServiceTags", answer(200, tags)),
            ]);
            assert!(matches!(
                refresh(
                    &order(entry("azure"), 0, &stop, &validators),
                    &mut http,
                    &shelf
                ),
                Err(Failure::Unparsed(_))
            ));
        }
    }

    #[test]
    fn keeps_a_geoip_file_that_matches_its_published_checksum_under_a_dated_name() {
        let scratch = Scratch::new("checksum");
        let shelf = scratch.shelf();
        let stop = AtomicBool::new(false);
        let validators = Validators::default();
        let origin = entry("origin-asn");
        let (mut http, _) = serving(vec![
            ("sha256", answer(200, &published(NETWORKS))),
            ("latest/origin-asn", answer(200, NETWORKS)),
        ]);
        let mut held = order(origin, 0, &stop, &validators);
        let old = day("20261101");
        held.held.stamp = Some(&old);
        assert!(refresh(&held, &mut http, &shelf).is_ok());
        let mut newer = order(origin, 0, &stop, &validators);
        let held_stamp = day("20261106");
        newer.held.stamp = Some(&held_stamp);
        let (mut http, _) = serving(vec![
            ("sha256", answer(200, &published(NETWORKS))),
            ("latest/origin-asn", answer(200, NETWORKS)),
        ]);
        let refreshed = refresh(&newer, &mut http, &shelf);
        let (stamp, kept) = kept(refreshed).expect("the database is kept");
        assert_eq!(stamp, Some(day("20261107")));
        assert_eq!(kept.entity_tag.as_deref(), Some("\"seven\""));
        assert_eq!(
            load(origin, &shelf, Some(&day("20261107")))
                .expect("the cache reads")
                .map(|index| index.records()),
            Some(1)
        );
        assert_eq!(
            load(origin, &shelf, None)
                .expect("the cache reads")
                .map(|index| index.records()),
            None
        );
        assert_eq!(shelf.names().expect("the shelf lists").len(), 1);
        let (mut http, _) = serving(vec![
            ("sha256", answer(200, &published(b"another file"))),
            ("latest/origin-asn", answer(200, NETWORKS)),
        ]);
        assert_eq!(
            refresh(&newer, &mut http, &shelf).err(),
            Some(Failure::Checksum)
        );
        let (mut http, _) = serving(vec![("sha256", answer(304, b""))]);
        let mut conditional = order(origin, 1, &stop, &kept);
        let newest = day("20261107");
        conditional.held.stamp = Some(&newest);
        assert!(matches!(
            refresh(&conditional, &mut http, &shelf),
            Ok(Refreshed::Unchanged)
        ));
        assert_eq!(shelf.names().expect("the shelf lists").len(), 1);
    }

    #[test]
    fn says_when_the_download_cannot_be_hashed() {
        let scratch = Scratch::new("unhashed");
        let shelf = scratch.shelf();
        let stop = AtomicBool::new(false);
        let validators = Validators::default();
        let (mut http, _) = serving(vec![
            ("sha256", answer(200, &published(NETWORKS))),
            ("latest/origin-asn", answer(200, NETWORKS)),
        ]);
        let mut order = order(entry("origin-asn"), 0, &stop, &validators);
        order.digest = &refusing_digest;
        assert_eq!(
            refresh(&order, &mut http, &shelf).err(),
            Some(Failure::Unhashed)
        );
        assert_eq!(shelf.names().expect("the shelf lists"), []);
    }

    #[test]
    fn keeps_the_old_geoip_file_until_the_ledger_names_the_new_one() {
        let scratch = Scratch::new("swap");
        let shelf = scratch.shelf();
        let stop = AtomicBool::new(false);
        let validators = Validators::default();
        let origin = entry("origin-asn");
        let old = FileName::new("origin-asn-20200101.mmdb").expect("a file name");
        let mut staged = shelf.stage(&old).expect("the shelf stages");
        io::Write::write_all(&mut staged, NETWORKS).expect("the old file writes");
        staged
            .written()
            .expect("the old file syncs")
            .commit()
            .expect("the old file commits");
        let (mut http, _) = serving(vec![
            ("sha256", answer(200, &published(NETWORKS))),
            ("latest/origin-asn", answer(200, NETWORKS)),
        ]);
        let mut held = order(origin, 1, &stop, &validators);
        let old_stamp = day("20200101");
        held.held.stamp = Some(&old_stamp);
        assert!(kept(refresh(&held, &mut http, &shelf)).is_some());
        let names = shelf.names().expect("the shelf lists");
        assert!(names.contains(&old), "{names:?}");
        assert_eq!(names.len(), 2, "{names:?}");
    }

    #[test]
    fn asks_for_each_monthly_packed_file_without_a_validator() {
        let packed: Vec<Expected> = CATALOGUE
            .iter()
            .filter_map(|entry| match entry.source {
                ListSource::Monthly { packed, .. } => Some(packed),
                ListSource::BuiltIn
                | ListSource::Feed(_)
                | ListSource::Page { .. }
                | ListSource::Checksummed { .. } => None,
            })
            .collect();
        assert_eq!(packed.len(), 1);
        let address = HttpsAddress::parse_list(
            "https://download.db-ip.com/free/dbip-city-lite-2026-11.mmdb.gz",
        )
        .expect("an HTTPS address");
        let validators = Validators {
            entity_tag: Some("\"seven\"".to_owned()),
            last_modified: None,
        };
        for expected in packed {
            let request = request(&address, &validators, expected, None);
            assert_eq!(request.conditional, Conditional::Unconditional);
        }
    }

    #[test]
    fn keeps_last_months_city_file_until_this_months_is_published() {
        let scratch = Scratch::new("monthly");
        let shelf = scratch.shelf();
        let stop = AtomicBool::new(false);
        let validators = Validators::default();
        let cities = entry("dbip-city-lite");
        let mut packed = GzEncoder::new(Vec::new(), Compression::default());
        io::Write::write_all(&mut packed, CITIES).expect("the fixture packs");
        let packed = packed.finish().expect("the fixture packs");
        let (mut http, _) = serving(vec![
            ("2026-11", answer(404, b"")),
            ("2026-10", answer(200, &packed)),
        ]);
        let refreshed = refresh(&order(cities, 0, &stop, &validators), &mut http, &shelf);
        let (stamp, _) = kept(refreshed).expect("last month's file is kept");
        assert_eq!(stamp, Some(month("2026-10")));
        assert_eq!(
            load(cities, &shelf, Some(&month("2026-10")))
                .expect("the cache reads")
                .map(|index| index.records()),
            Some(1)
        );
        let mut held = order(cities, 1, &stop, &validators);
        let last = month("2026-10");
        held.held.stamp = Some(&last);
        let (mut http, _) = serving(vec![
            ("2026-11", answer(404, b"")),
            ("2026-10", answer(200, &packed)),
        ]);
        assert_eq!(
            refresh(&held, &mut http, &shelf).err(),
            Some(Failure::NotPublished("2026-11".to_owned()))
        );
        let mut older = order(cities, 1, &stop, &validators);
        let older_stamp = month("2026-09");
        older.held.stamp = Some(&older_stamp);
        let (mut http, _) = serving(vec![
            ("2026-11", answer(404, b"")),
            ("2026-10", answer(200, &packed)),
        ]);
        let (stamp, _) =
            kept(refresh(&older, &mut http, &shelf)).expect("last month's file is kept");
        assert_eq!(stamp, Some(month("2026-10")));
        let cut = packed.get(..packed.len() - 9).expect("a long file");
        let (mut http, _) = serving(vec![("2026-11", answer(200, cut))]);
        assert!(matches!(
            refresh(&held, &mut http, &shelf),
            Err(Failure::Unpacked(_))
        ));
        let mut countries = GzEncoder::new(Vec::new(), Compression::default());
        io::Write::write_all(&mut countries, COUNTRIES).expect("the fixture packs");
        let countries = countries.finish().expect("the fixture packs");
        let (mut http, _) = serving(vec![("2026-11", answer(200, &countries))]);
        assert!(matches!(
            refresh(&held, &mut http, &shelf),
            Err(Failure::Unparsed(_))
        ));
        assert_eq!(shelf.names().expect("the shelf lists").len(), 1);
    }

    #[test]
    fn keeps_a_city_file_that_arrived_already_unpacked() {
        let scratch = Scratch::new("monthly-unpacked");
        let shelf = scratch.shelf();
        let stop = AtomicBool::new(false);
        let validators = Validators::default();
        let cities = entry("dbip-city-lite");
        let (mut http, _) = serving(vec![("2026-11", answer(200, CITIES))]);
        let refreshed = refresh(&order(cities, 0, &stop, &validators), &mut http, &shelf);
        let (stamp, _) = kept(refreshed).expect("the unpacked file is kept");
        assert_eq!(stamp, Some(month("2026-11")));
        assert_eq!(
            load(cities, &shelf, Some(&month("2026-11")))
                .expect("the cache reads")
                .map(|index| index.records()),
            Some(1)
        );
    }

    #[test]
    fn stops_an_unpacked_file_at_its_ceiling() {
        let mut capped = Capped {
            inner: Vec::new(),
            left: 4,
        };
        assert_eq!(io::Write::write(&mut capped, b"1234").ok(), Some(4));
        assert!(io::Write::write(&mut capped, b"5").is_err());
        assert!(io::Write::flush(&mut capped).is_ok());
        assert_eq!(capped.inner, b"1234");
    }

    #[test]
    fn unpacks_a_city_file_that_arrives_one_byte_at_a_time() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        io::Write::write_all(&mut encoder, CITIES).expect("the fixture packs");
        let packed = encoder.finish().expect("the fixture packs");
        for body in [CITIES, packed.as_slice()] {
            let mut unpacking = Unpacking::new(Vec::new(), u64::MAX);
            for byte in body {
                io::Write::write_all(&mut unpacking, std::slice::from_ref(byte))
                    .expect("each byte writes");
            }
            assert_eq!(unpacking.finish().expect("the body unpacks"), CITIES);
        }
    }

    #[test]
    fn refuses_to_write_after_the_unpacking_hands_its_file_back() {
        let mut unpacking = Unpacking::new(Vec::new(), u64::MAX);
        io::Write::write_all(&mut unpacking, b"[]").expect("the body writes");
        unpacking.finish().expect("the body hands its file back");
        assert!(io::Write::write(&mut unpacking, b"x").is_err());
        assert!(io::Write::flush(&mut unpacking).is_ok());
    }

    #[test]
    fn leaves_everything_as_it_was_when_any_step_of_a_source_fails() {
        let scratch = Scratch::new("steps");
        let shelf = scratch.shelf();
        let stop = AtomicBool::new(false);
        let validators = Validators::default();
        let link = "https://download.microsoft.com/download/ServiceTags_Public_20261102.json";
        let page = format!("<a href=\"{link}\">");
        let busy = || {
            Failure::Fetch(FetchError::Status {
                code: 503,
                wait: None,
            })
        };
        for (key, answers) in [
            ("azure", vec![("details.aspx", answer(503, b""))]),
            (
                "azure",
                vec![
                    ("details.aspx", answer(200, page.as_bytes())),
                    ("ServiceTags", answer(503, b"")),
                ],
            ),
            ("origin-asn", vec![("sha256", answer(503, b""))]),
            (
                "origin-asn",
                vec![
                    ("sha256", answer(200, &published(NETWORKS))),
                    ("latest/origin-asn", answer(503, b"")),
                ],
            ),
            ("dbip-city-lite", vec![("2026-11", answer(503, b""))]),
        ] {
            let (mut http, _) = serving(answers);
            assert_eq!(
                refresh(&order(entry(key), 0, &stop, &validators), &mut http, &shelf).err(),
                Some(busy()),
                "{key}"
            );
        }
        assert_eq!(shelf.names().expect("the shelf lists"), []);
    }

    #[cfg(unix)]
    #[test]
    fn says_when_the_shelf_cannot_be_written() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new("unwritable");
        let local = scratch.0.join("Local");
        fs::create_dir_all(&local).expect("the folder is made");
        fs::set_permissions(&local, fs::Permissions::from_mode(0o500)).expect("the folder locks");
        let shelf = scratch.shelf();
        let stop = AtomicBool::new(false);
        let validators = Validators::default();
        let (mut http, _) = answering(200, CLOUDFLARE);
        let failure = refresh(
            &order(entry("cloudflare"), 0, &stop, &validators),
            &mut http,
            &shelf,
        )
        .err();
        fs::set_permissions(&local, fs::Permissions::from_mode(0o700)).expect("the folder unlocks");
        assert!(matches!(failure, Some(Failure::Unsaved(_))), "{failure:?}");
    }
}
