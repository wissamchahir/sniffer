use std::mem;
use std::net::IpAddr;

use crate::datagram::Syn;
use crate::service::Sink;

use super::run::{Feed, Run};
use super::service::Subscription;

pub(super) const HISTORY_BATCH: usize = 64;

#[derive(Default)]
pub(super) struct Subscribers {
    feed: Vec<Sink<Feed>>,
    runs: Vec<Sink<Feed>>,
    peers: Vec<Sink<IpAddr>>,
    syns: Vec<Sink<Syn>>,
    history: Option<Sink<Vec<Feed>>>,
    heard: Vec<Feed>,
}

impl Subscribers {
    pub(super) fn has_heard(&self) -> bool {
        !self.heard.is_empty()
    }

    pub(super) fn feed(&mut self, item: &Feed) {
        if self.history.is_some() {
            self.heard.push(item.clone());
            if item.is_run_letter() || self.heard.len() >= HISTORY_BATCH {
                self.send_heard();
            }
        }
        self.feed
            .retain(|subscriber| subscriber.has_delivered(item.clone()));
        if !matches!(item, Feed::Datagram(_)) {
            self.runs
                .retain(|subscriber| subscriber.has_delivered(item.clone()));
        }
    }

    pub(super) fn send_heard(&mut self) {
        if self.heard.is_empty() {
            return;
        }
        let capacity = self.heard.len();
        let heard = mem::replace(&mut self.heard, Vec::with_capacity(capacity));
        if self
            .history
            .as_ref()
            .is_some_and(|history| !history.has_delivered(heard))
        {
            self.history = None;
        }
    }

    pub(super) fn join(&mut self, subscription: Subscription, live_run: Option<Run>) {
        match subscription {
            Subscription::Feed(subscriber) => {
                if live_run.is_none_or(|run| subscriber.has_delivered(Feed::Resumed(run))) {
                    self.feed.push(subscriber);
                }
            }
            Subscription::Runs(subscriber) => {
                if live_run.is_none_or(|run| subscriber.has_delivered(Feed::Resumed(run))) {
                    self.runs.push(subscriber);
                }
            }
            Subscription::History(history) => {
                self.send_heard();
                if live_run.is_none_or(|run| history.has_delivered(vec![Feed::Resumed(run)])) {
                    self.history = Some(history);
                }
            }
            Subscription::Peers(subscriber) => self.peers.push(subscriber),
            Subscription::Syns(subscriber) => self.syns.push(subscriber),
        }
    }

    pub(super) fn announce(&mut self, address: IpAddr) {
        self.peers
            .retain(|subscriber| subscriber.has_delivered(address));
    }

    pub(super) fn retain_syns(&mut self, syn: Syn) {
        self.syns.retain(|subscriber| subscriber.has_delivered(syn));
    }
}
