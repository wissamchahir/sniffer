use std::fs;
use std::sync::Arc;
use std::time::Duration;

use crate::capturing::Feed;
use crate::http::HttpsAddress;
use crate::lists::catalogue::{CATALOGUE, CatalogueEntry};
use crate::lists::{
    Command as ListsCommand, Failure, ListStatus, Lists, ListsService, ListsSystem, Settings,
    Sources, TrialAnswer,
};
use crate::network::{Network, ScriptedNetwork};
use crate::service::{Changes, Handle, Reply, Sink, start};
use crate::special::Registry;
use crate::test_support::settle;

pub(super) use crate::test_support::{Computer, MULLVAD, TAG};

pub(super) const PATIENCE: Duration = crate::test_support::PATIENCE;

pub(super) fn entry(key: &str) -> &'static CatalogueEntry {
    CATALOGUE
        .iter()
        .find(|entry| entry.key == key)
        .expect("a catalogue entry")
}

pub(super) struct Refresher {
    pub(super) changes: Changes,
    pub(super) handle: Handle<ListsService>,
    pub(super) special: Arc<Registry>,
    pub(super) network: ScriptedNetwork,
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
        let system: Arc<dyn ListsSystem> = Arc::new(computer.hashing);
        let scripted = computer.network();
        let network: Arc<dyn Network> = Arc::new(scripted.clone());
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
            network: scripted,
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
