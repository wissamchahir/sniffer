use super::Service;
use super::clock::Clock;
use super::mailbox::{Letter, Letters};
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

    pub(super) fn follow<S>(&self, _clock: &Clock, _letters: &Letters<S>)
    where
        S: Service,
    {
    }

    pub(super) fn enter(&self) -> Visit {
        Visit
    }

    pub(super) fn has_no_errands(&self) -> bool {
        true
    }

    pub(super) fn waited_to_drain(&self) {}

    pub(super) fn errand<S>(&self, _letters: &Letters<S>) -> Errand
    where
        S: Service,
    {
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

    pub(super) fn answer_idle(&self) {}

    pub(super) fn has_answered_flush<S>(&self, _letter: Letter<S>) -> bool
    where
        S: Service,
    {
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
