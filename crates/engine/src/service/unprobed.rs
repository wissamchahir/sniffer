use std::sync::mpsc::SyncSender;

use super::Service;
use super::clock::Clock;
use super::mailbox::Letter;
use super::publisher::Doorbell;

pub(crate) struct OnThisThread;

#[derive(Clone, Debug)]
pub(super) struct Probe;

#[expect(
    clippy::unused_self,
    reason = "a release build probes nothing, so each hook does nothing"
)]
impl Probe {
    pub(super) fn new(_doorbell: &Doorbell) -> Self {
        Self
    }

    pub(super) fn follow<S: Service>(&self, _clock: &Clock, _letters: &SyncSender<Letter<S>>) {}

    pub(super) fn enter(&self) -> Visit {
        Visit
    }

    pub(super) fn has_no_errands(&self) -> bool {
        true
    }

    pub(super) fn waited_to_drain(&self) {}

    pub(super) fn errand<S: Service>(&self, _letters: &SyncSender<Letter<S>>) -> Errand {
        Errand
    }
}

pub(super) struct Visit;

#[expect(
    clippy::unused_self,
    reason = "a release build probes nothing, so each hook does nothing"
)]
impl Visit {
    pub(super) fn leave(self) {}
}

pub(super) struct Askers;

#[expect(
    clippy::unused_self,
    reason = "a release build probes nothing, so each hook does nothing"
)]
impl Askers {
    pub(super) fn new() -> Self {
        Self
    }

    pub(super) fn answer_idle(&mut self) {}

    pub(super) fn has_answered_flush<S: Service>(&mut self, _letter: Letter<S>) -> bool {
        false
    }
}

pub(crate) struct Errand;

#[expect(
    clippy::unused_self,
    reason = "a release build probes nothing, so each hook does nothing"
)]
impl Errand {
    #[must_use]
    pub(crate) fn on_this_thread(&self) -> OnThisThread {
        OnThisThread
    }
}
