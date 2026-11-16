use std::collections::HashMap;

use super::TrialAnswer;
use crate::service::{Reply, Worker};

#[derive(Debug, Default)]
pub(super) struct Trials {
    replies: HashMap<u64, Reply<TrialAnswer>>,
    workers: HashMap<u64, Worker>,
    next: u64,
}

impl Trials {
    pub(super) fn begin(&mut self, reply: Reply<TrialAnswer>) -> u64 {
        self.next = self.next.saturating_add(1);
        self.replies.insert(self.next, reply);
        self.next
    }

    pub(super) fn attach(&mut self, number: u64, worker: Worker) {
        self.workers.insert(number, worker);
    }

    pub(super) fn finish(&mut self, number: u64) -> Option<Reply<TrialAnswer>> {
        self.workers.remove(&number);
        self.replies.remove(&number)
    }

    pub(super) fn stop_all(&mut self) {
        self.workers.values().for_each(Worker::stop);
        self.workers.clear();
    }
}
