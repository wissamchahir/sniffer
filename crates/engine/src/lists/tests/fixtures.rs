use std::fmt::Write;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::capturing::Feed;
use crate::connectivity::Reach;
use crate::folders::{FolderError, Folders};
use crate::http::{Exchange, Header, HttpsAddress};
use crate::lists::catalogue::{CATALOGUE, CatalogueEntry};
use crate::lists::{
    Command as ListsCommand, Failure, ListStatus, Lists, ListsService, ListsSystem, SHA_256_BYTES,
    Settings, Sources, TrialAnswer,
};
use crate::network::Network;
use crate::service::{Changes, Handle, Reply, Sink, start};
use crate::special::Registry;
use crate::test_support::fixtures::{CLOUDFLARE, CLOUDFLARE_V6, COUNTRIES, NETWORKS};
use crate::test_support::{Page, Scratch, ServedPages, settle};

pub(super) const PATIENCE: Duration = crate::test_support::PATIENCE;

pub(super) fn entry(key: &str) -> &'static CatalogueEntry {
    CATALOGUE
        .iter()
        .find(|entry| entry.key == key)
        .expect("a catalogue entry")
}

pub(super) const IANA: &[u8] = b"Address Block,Globally Reachable\n10.0.0.0/8,False\n";
pub(super) const IANA_V6: &[u8] = b"Address Block,Globally Reachable\n2001:db8::/32,False\n";
pub(super) const MULLVAD: &[u8] = br#"[{"ipv4_addr_in":"45.142.26.2"}]"#;
pub(super) const TAG: &str = "\"seven\"";

#[derive(Clone, Copy)]
pub(super) enum Hashing {
    Hashes,
    Refuses,
}

impl Hashing {
    fn of(self, bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]> {
        match self {
            Self::Hashes => digest(bytes),
            Self::Refuses => None,
        }
    }
}

#[derive(Clone)]
pub(crate) struct Computer {
    pub(super) root: Scratch,
    pub(super) trickles: String,
    pub(super) slows: String,
    pub(super) panics_on: Option<String>,
    pub(super) pages: ServedPages,
    pub(super) reach: Arc<Mutex<Option<Sink<Reach>>>>,
    pub(super) reports: Option<Reach>,
    pub(super) has_no_watch: bool,
    pub(super) hashing: Hashing,
    pub(super) can_exchange: bool,
    pub(super) has_folders: bool,
    pub(super) folders_problem: Option<String>,
    pub(super) retry_after: Option<(String, String)>,
}

impl Computer {
    pub(crate) fn offline() -> Self {
        Self {
            can_exchange: false,
            ..Self::new()
        }
    }

    pub(crate) fn new() -> Self {
        Self {
            root: Scratch::new(),
            trickles: "nothing trickles".to_owned(),
            slows: "nothing slows".to_owned(),
            panics_on: None,
            pages: ServedPages::default(),
            reach: Arc::default(),
            reports: Some(Reach::Internet),
            has_no_watch: false,
            hashing: Hashing::Hashes,
            can_exchange: true,
            has_folders: true,
            folders_problem: None,
            retry_after: None,
        }
    }

    pub(super) fn asked(&self) -> Vec<(String, Vec<Header>)> {
        self.pages.asked()
    }

    pub(super) fn served_pages(&self) -> ServedPages {
        let pages = self.pages.clone();
        if let Some((key, wait)) = &self.retry_after {
            pages.serve_containing(key, Page::empty(429).with_retry_after(wait));
        }
        if let Some(fragment) = &self.panics_on {
            pages.panics_on(fragment);
        }
        pages.panics_on("example.com/panic");
        pages.serve_containing(&self.trickles, Page::empty(200).trickling());
        pages.serve_containing(&self.slows, Page::empty(200).slowing());
        pages.serve_containing("ips-v4", Page::answering(200, CLOUDFLARE));
        pages.serve_containing("ips-v6", Page::answering(200, CLOUDFLARE_V6));
        pages.serve_containing("example.com/one", Page::answering(200, b"10.0.0.0/8\n"));
        pages.serve_containing(
            "example.com/hostile",
            Page::answering(200, br#"[{"station":"1.2.3.4\nfake\u001b[31m"}]"#),
        );
        pages.serve_containing("example.com/none", Page::answering(200, b"# nothing\n"));
        pages.serve_containing("iana-ipv4-special", Page::answering(200, IANA));
        pages.serve_containing("iana-ipv6-special", Page::answering(200, IANA_V6));
        pages.serve_containing(
            "mullvad",
            Page::answering(200, MULLVAD).with_entity_tag(TAG),
        );
        pages.serve_containing(
            "checksum/user-country.mmdb.sha256",
            Page::answering(200, published(COUNTRIES)),
        );
        pages.serve_containing("latest/user-country", Page::answering(200, COUNTRIES));
        pages.serve_containing(
            "checksum/origin-asn.mmdb.sha256",
            Page::answering(200, published(NETWORKS)),
        );
        pages.serve_containing("latest/origin-asn", Page::answering(200, NETWORKS));
        pages
    }

    pub(super) fn has_rung(&self, reach: Reach) -> bool {
        self.reach
            .lock()
            .expect("the watch is readable")
            .as_ref()
            .is_some_and(|sink| sink.has_delivered(reach))
    }

    pub(super) fn shelf(&self) -> PathBuf {
        self.root.shelf_folder("lists")
    }

    pub(super) fn folders(&self) -> Result<Folders, FolderError> {
        if let Some(problem) = &self.folders_problem {
            return Err(FolderError::Windows(crate::message::Message::new(
                problem.clone(),
            )));
        }
        if self.has_folders {
            Ok(self.root.folders())
        } else {
            Err(FolderError::Windows(crate::message::Message::new(
                "Windows knows no local application data folder",
            )))
        }
    }
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "an order takes the system's digest, which can fail"
)]
pub(crate) fn digest(bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]> {
    let mut digest = [0; SHA_256_BYTES];
    for (index, byte) in bytes.iter().enumerate() {
        digest[index % SHA_256_BYTES] ^=
            byte.wrapping_add(u8::try_from(index % 251).expect("a small index"));
    }
    Some(digest)
}

pub(crate) fn published(bytes: &[u8]) -> Vec<u8> {
    let hex = digest(bytes)
        .expect("a digest")
        .iter()
        .fold(String::new(), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        });
    format!("{hex}  file.mmdb\n").into_bytes()
}

impl ListsSystem for Computer {
    fn sha256(&self, bytes: &[u8]) -> Option<[u8; SHA_256_BYTES]> {
        self.hashing.of(bytes)
    }
}

impl Network for Computer {
    fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
        if self.can_exchange {
            Ok(Box::new(self.served_pages()))
        } else {
            Err("WinHTTP didn't open".to_owned())
        }
    }

    fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
        if self.has_no_watch {
            return None;
        }
        *self.reach.lock().expect("the watch is writable") = Some(changes.clone());
        if let Some(reach) = self.reports {
            changes.has_delivered(reach);
        }
        Some(Box::new(()))
    }
}

pub(super) struct Refresher {
    pub(super) changes: Changes,
    pub(super) handle: Handle<ListsService>,
    pub(super) special: Arc<Registry>,
}

impl Refresher {
    pub(super) fn start(
        computer: &Computer,
        subscribe: Box<dyn FnOnce(Sink<Feed>) + Send>,
        stack: Option<usize>,
    ) -> Self {
        Self::start_with(computer, subscribe, stack, Duration::from_millis(20))
    }

    pub(super) fn start_with(
        computer: &Computer,
        subscribe: Box<dyn FnOnce(Sink<Feed>) + Send>,
        stack: Option<usize>,
        check_every: Duration,
    ) -> Self {
        let changes = Changes::default();
        let special = Arc::new(Registry::built_in());
        let installed = Arc::clone(&special);
        let system: Arc<dyn ListsSystem> = Arc::new(computer.clone());
        let network: Arc<dyn Network> = Arc::new(computer.clone());
        let folders = computer.folders();
        let handle = start(Lists::default(), &changes, move |publisher, mailbox| {
            ListsService::with(
                publisher,
                Sources {
                    system,
                    network,
                    folders,
                },
                mailbox,
                subscribe,
                Settings {
                    special,
                    check_every,
                    stack,
                },
            )
        })
        .expect("the refresher starts");
        Self {
            changes,
            handle,
            special: installed,
        }
    }

    pub(super) fn status(&self, key: &str) -> ListStatus {
        self.handle.read(|lists| {
            lists
                .statuses()
                .into_iter()
                .find(|status| status.key == key)
                .expect("a list")
        })
    }
}

pub(super) fn unsubscribed() -> Box<dyn FnOnce(Sink<Feed>) + Send> {
    Box::new(|_| {})
}

pub(super) fn shelf_files(computer: &Computer) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(computer.shelf())
        .expect("the shelf reads")
        .map(|entry| entry.expect("an entry"))
        .filter(|entry| entry.file_type().expect("a file type").is_file())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| !name.ends_with(".partial"))
        .collect();
    names.sort();
    names
}

pub(super) fn tried(refresher: &Refresher, key: &str, from: &str) -> Result<usize, Failure> {
    let (reply, _) = Reply::channel(TrialAnswer::Stopped);
    assert!(refresher.handle.has_sent(ListsCommand::Try {
        key: key.to_owned(),
        from: HttpsAddress::parse(from).expect("an HTTPS address"),
        reply,
    }));
    assert!(settle(&refresher.changes, &refresher.handle, |lists| {
        lists
            .trial()
            .is_some_and(|trial| trial.key == key && trial.from.text() == from)
    }));
    refresher
        .handle
        .read(|lists| lists.trial().map(|trial| trial.outcome.clone()))
        .expect("a trial")
}
