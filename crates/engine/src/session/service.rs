use std::net::IpAddr;
use std::time::{Instant, SystemTime};

use super::{Owner, Owners, Session};
use crate::capturing::Feed;
use crate::service::{Moment, Publisher, Service, Sink};
use crate::storage::Event as StorageEvent;

pub struct EveryAddressUnlisted;

impl Owners for EveryAddressUnlisted {
    fn owner(&self, _address: IpAddr) -> Owner {
        Owner::Unlisted
    }
}

pub struct SessionService {
    session: Publisher<Session>,
    owners: Box<dyn Owners>,
    history: Sink<StorageEvent>,
}

impl SessionService {
    #[must_use]
    pub fn new(
        session: Publisher<Session>,
        owners: Box<dyn Owners>,
        history: Sink<StorageEvent>,
    ) -> Self {
        Self {
            session,
            owners,
            history,
        }
    }

    fn moment(&self, now: Moment) -> Option<SystemTime> {
        self.session.read(|session| session.time_at(now.instant))
    }
}

impl Service for SessionService {
    type Command = !;
    type Event = Vec<Feed>;
    type State = Session;

    const THREAD: &str = "session";

    fn command(&mut self, command: !, _now: Moment) {
        match command {}
    }

    fn event(&mut self, feeds: Vec<Feed>, now: Moment) {
        for feed in feeds {
            self.hear(feed, now);
        }
    }

    fn due(&self, _now: Moment) -> Option<Instant> {
        self.session.read(Session::next_wake)
    }

    fn wake(&mut self, now: Moment) {
        let moment = self.moment(now);
        self.session
            .update(|session| moment.into_iter().for_each(|at| session.advance(at)));
    }
}

impl SessionService {
    fn hear(&mut self, feed: Feed, now: Moment) {
        let at = self.moment(now).unwrap_or(now.wall);
        if let Some(lifecycle) = feed.run_lifecycle() {
            self.session.update(|session| {
                session.apply(lifecycle, at, now.instant);
                session.saw_feed();
            });
        }
        match feed {
            Feed::Started(run) => {
                self.history
                    .has_delivered(StorageEvent::Feed(Feed::Started(run)));
            }
            Feed::Resumed(run) => {
                self.history
                    .has_delivered(StorageEvent::Feed(Feed::Resumed(run)));
            }
            Feed::Datagram(datagram) => {
                let owner = self.owners.owner(datagram.remote);
                let is_join_start = self.session.update(|session| {
                    let is_join_start = session.has_rejoined(datagram, owner, now.instant);
                    session.saw_feed();
                    is_join_start
                });
                self.history.has_delivered(StorageEvent::Datagram {
                    datagram,
                    is_join_start,
                });
            }
            Feed::Paused(run) => {
                self.history
                    .has_delivered(StorageEvent::Feed(Feed::Paused(run)));
            }
            Feed::Closed(run) => {
                self.history
                    .has_delivered(StorageEvent::Feed(Feed::Closed(run)));
            }
        }
    }
}

#[cfg(test)]
mod tests;
