use std::sync::Arc;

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
use crate::service::{Moment, Worker};

pub(super) struct ListRun {
    pub(super) key: StaticText<'static>,
    pub(super) worker: Worker,
}

struct Task {
    entry: &'static CatalogueEntry,
    download: Downloadable,
    cache: Shelf,
    now: Moment,
    held: Shelved,
    exchange: Box<dyn Exchange>,
}

impl ListsService {
    fn task(
        &mut self,
        entry: &'static CatalogueEntry,
        download: Downloadable,
        cache: Shelf,
        now: Moment,
    ) -> Result<Task, Failure> {
        let exchange = self
            .network
            .exchange()
            .map_err(|reason| Failure::Fetch(FetchError::Stack(Message::new(reason))))?;
        Ok(Task {
            entry,
            download,
            cache,
            now,
            held: self
                .lists
                .read(|lists| lists.row(entry.key).cloned())
                .unwrap_or_else(|| Shelved::new(entry)),
            exchange,
        })
    }

    fn mark_running(&mut self, key: StaticText<'static>, worker: Worker) {
        self.running = Some(ListRun { key, worker });
        self.lists.update(|lists| {
            lists.is_idle = false;
            if let Some(shelved) = lists.row_mut(key) {
                shelved.upkeep_mut().is_fetching = true;
            }
        });
    }

    pub(super) fn start(
        &mut self,
        entry: &'static CatalogueEntry,
        download: Downloadable,
        cache: Shelf,
        now: Moment,
    ) {
        let task = match self.task(entry, download, cache, now) {
            Ok(task) => task,
            Err(failure) => return self.accept(entry.key, Err(failure), now),
        };
        match self.spawn(task) {
            Ok(worker) => self.mark_running(entry.key, worker),
            Err(error) => self.accept(
                entry.key,
                Err(Failure::Unstarted(Message::new(error.to_string()))),
                now,
            ),
        }
    }

    fn spawn(&self, task: Task) -> std::io::Result<Worker> {
        let Task {
            entry,
            download,
            cache,
            now,
            held,
            exchange,
        } = task;
        let system = Arc::clone(&self.system);
        self.mailbox.spawn(
            "lists-download",
            self.stack,
            move |result| {
                Event(Happening::Finished {
                    key: entry.key,
                    result,
                })
            },
            Err(Failure::Fetch(FetchError::Lost)),
            move |stop| {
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
                    stop: stop.flag(),
                    now: now.wall,
                    digest: &digest,
                };
                Refresh::new(&order, &mut http, &cache).run()
            },
        )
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
        let held = self.lists.read(|lists| {
            lists
                .row(&key)
                .map(|shelved| (shelved.entry(), shelved.clone()))
        });
        let exchange = self.network.exchange();
        self.next_trial = self.next_trial.saturating_add(1);
        let number = self.next_trial;
        self.trial_replies.insert(number, reply);
        let lost = Trial {
            key: key.clone(),
            from: from.clone(),
            outcome: Err(Failure::ThreadStopped),
        };
        let spawned = self.mailbox.spawn(
            "lists-trial",
            self.stack,
            |(number, trial): (u64, Trial)| Event(Happening::Tried(number, trial)),
            (number, lost.clone()),
            move |stop| {
                let outcome = match (held, exchange) {
                    (None, _) => Err(Failure::UnknownList(key.clone())),
                    (Some(_), Err(reason)) => {
                        Err(Failure::Fetch(FetchError::Stack(Message::new(reason))))
                    }
                    (Some((entry, shelved)), Ok(exchange)) => {
                        let held = Existing {
                            validators: shelved.memory().validators(),
                            records: shelved.records().unwrap_or(0),
                            built: shelved.built(),
                            stamp: shelved.memory().stamp(),
                        };
                        refresh::trial(entry, &from, &held, stop.flag(), &mut Http::new(exchange))
                    }
                };
                (number, Trial { key, from, outcome })
            },
        );
        match spawned {
            Ok(worker) => {
                self.trials.insert(number, worker);
            }
            Err(error) => {
                let trial = Trial {
                    outcome: Err(Failure::Unstarted(Message::new(error.to_string()))),
                    ..lost
                };
                self.lists.update(|lists| lists.trial = Some(trial.clone()));
                if let Some(reply) = self.trial_replies.remove(&number) {
                    reply.send(TrialAnswer::Tried(trial));
                }
            }
        }
    }
}
