use std::panic::{self, AssertUnwindSafe};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::thread;

use super::catalogue::{CatalogueEntry, Downloadable};
use super::failure::Failure;
use super::refresh::{self, Existing, Order, Refresh, Refreshed};
use super::schedule::{Happening, ListsService};
use super::state::{ListsProblem, Shelved, record, retiring};
use super::upkeep::Memory;
use super::{Command, Event, Trial, TrialAnswer};
use crate::StaticText;
use crate::cache::Shelf;
use crate::http::{Exchange, FetchError, Http};
use crate::message::Message;
use crate::service::{Moment, Reply};

pub(super) struct ListRun {
    pub(super) key: StaticText<'static>,
    pub(super) stop: Arc<AtomicBool>,
}

struct Task {
    entry: &'static CatalogueEntry<'static>,
    download: Downloadable<'static>,
    cache: Shelf,
    now: Moment,
    held: Shelved,
    stop: Arc<AtomicBool>,
    exchange: Box<dyn Exchange>,
}

impl ListsService {
    fn builder(&self, name: &str) -> thread::Builder {
        let builder = thread::Builder::new().name(name.to_owned());
        match self.stack {
            Some(size) => builder.stack_size(size),
            None => builder,
        }
    }

    fn task(
        &mut self,
        entry: &'static CatalogueEntry<'static>,
        download: Downloadable<'static>,
        cache: Shelf,
        now: Moment,
    ) -> Result<Task, Failure> {
        let exchange = self
            .network
            .exchange()
            .map_err(|reason| Failure::Fetch(FetchError::Stack(reason)))?;
        Ok(Task {
            entry,
            download,
            cache,
            now,
            held: self
                .lists
                .read(|lists| lists.row(entry.key).cloned())
                .unwrap_or_else(|| Shelved::new(entry)),
            stop: Arc::new(AtomicBool::new(false)),
            exchange,
        })
    }

    fn mark_running(&mut self, key: StaticText<'static>, stop: Arc<AtomicBool>) {
        self.running = Some(ListRun { key, stop });
        self.lists.update(|lists| {
            lists.is_idle = false;
            if let Some(shelved) = lists.row_mut(key) {
                shelved.upkeep_mut().is_fetching = true;
            }
        });
    }

    pub(super) fn start(
        &mut self,
        entry: &'static CatalogueEntry<'static>,
        download: Downloadable<'static>,
        cache: Shelf,
        now: Moment,
    ) {
        let task = match self.task(entry, download, cache, now) {
            Ok(task) => task,
            Err(failure) => return self.accept(entry.key, Err(failure), now),
        };
        let stop = Arc::clone(&task.stop);
        match self.spawn(task) {
            Ok(()) => self.mark_running(entry.key, stop),
            Err(error) => self.accept(
                entry.key,
                Err(Failure::Unstarted(Message::new(error.to_string()))),
                now,
            ),
        }
    }

    fn spawn(&self, task: Task) -> std::io::Result<()> {
        let Task {
            entry,
            download,
            cache,
            now,
            held,
            stop,
            exchange,
        } = task;
        let finished = self.mailbox.sink(move |result| {
            Event(Happening::Finished {
                key: entry.key,
                result,
            })
        });
        let system = Arc::clone(&self.system);
        self.builder("lists-download")
            .spawn(move || {
                let reply = Reply::new(finished, Err(Failure::Fetch(FetchError::Lost)));
                let mut http = Http::new(exchange);
                let digest = |bytes: &[u8]| system.sha256(bytes);
                let order = Order {
                    entry,
                    download,
                    held: Existing {
                        validators: held.memory().validators(),
                        records: held.records().unwrap_or(0),
                        built: held.built(),
                        stamp: held.memory().stamp(),
                    },
                    stop: &stop,
                    now: now.wall,
                    digest: &digest,
                };
                reply.send(Refresh::new(&order, &mut http, &cache).run());
            })
            .map(|_| ())
    }

    pub(super) fn accept(&mut self, key: &str, result: Result<Refreshed, Failure>, now: Moment) {
        self.running = self.running.take().filter(|running| running.key != key);
        let held = self
            .lists
            .read(|lists| lists.row(key)?.memory().stamp().cloned());
        let entry = self.lists.read(|lists| lists.row(key).map(Shelved::entry));
        let retiring = entry.and_then(|entry| retiring(entry, held.as_ref(), &result));
        let special = Arc::clone(&self.special);
        self.lists.update(|lists| {
            lists.is_idle = false;
            if let Some(shelved) = lists.row_mut(key) {
                record(shelved, result, &special, now.wall);
            }
        });
        if self.has_remembered()
            && let Some(place) = &self.place
            && let Some(old) = retiring
        {
            let _ = place.shelf.remove(&old);
        }
        self.pump(now);
    }

    fn has_remembered(&mut self) -> bool {
        let memories: Vec<(&str, Memory)> = self.lists.read(|lists| {
            lists
                .shelved
                .iter()
                .map(|shelved| (shelved.entry().key, shelved.memory().clone()))
                .collect()
        });
        let problem = self
            .place
            .as_mut()
            .and_then(|place| place.ledger.save(&place.shelf, &memories).err())
            .map(ListsProblem::Ledger);
        let is_saved = self.place.is_some() && problem.is_none();
        self.publish_problem(problem);
        is_saved
    }

    pub(super) fn try_list(&mut self, Command::Try { key, from, reply }: Command) {
        let tried = self
            .mailbox
            .sink(|(number, trial): (u64, Trial)| Event(Happening::Tried(number, trial)));
        let held = self.lists.read(|lists| {
            lists
                .row(&key)
                .map(|shelved| (shelved.entry(), shelved.clone()))
        });
        let exchange = self.network.exchange();
        let spawn_failure_key = key.clone();
        let spawn_failure_from = from.clone();
        self.next_trial = self.next_trial.saturating_add(1);
        let number = self.next_trial;
        self.trial_replies.insert(number, reply);
        let spawned = self.builder("lists-trial").spawn(move || {
            let outcome = panic::catch_unwind(AssertUnwindSafe(|| match (held, exchange) {
                (None, _) => Err(Failure::UnknownList(key.clone())),
                (Some(_), Err(reason)) => Err(Failure::Fetch(FetchError::Stack(reason))),
                (Some((entry, shelved)), Ok(exchange)) => {
                    let held = Existing {
                        validators: shelved.memory().validators(),
                        records: shelved.records().unwrap_or(0),
                        built: shelved.built(),
                        stamp: shelved.memory().stamp(),
                    };
                    refresh::trial(entry, &from, &held, &mut Http::new(exchange))
                }
            }))
            .unwrap_or(Err(Failure::ThreadStopped));
            tried.has_delivered((number, Trial { key, from, outcome }));
        });
        if let Some(error) = spawned.err() {
            let trial = Trial {
                key: spawn_failure_key,
                from: spawn_failure_from,
                outcome: Err(Failure::Unstarted(Message::new(error.to_string()))),
            };
            self.lists.update(|lists| lists.trial = Some(trial.clone()));
            if let Some(reply) = self.trial_replies.remove(&number) {
                reply.send(TrialAnswer::Tried(trial));
            }
        }
    }
}
