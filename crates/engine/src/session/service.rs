use std::net::IpAddr;
use std::sync::Arc;
use std::time::SystemTime;

use super::{Owner, Owners, Session};
use crate::capturing::Feed;
use crate::service::{Moment, Publisher, Service, Sink};
use crate::storage::Event as StorageEvent;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EveryAddressUnlisted;

impl Owners for EveryAddressUnlisted {
    fn owner(&self, _address: IpAddr) -> Owner {
        Owner::Unlisted
    }
}

#[derive(Debug)]
pub struct SessionService {
    session: Publisher<Session>,
    owners: Arc<dyn Owners>,
    history: Sink<StorageEvent>,
}

impl SessionService {
    #[must_use]
    pub fn new(
        session: Publisher<Session>,
        owners: Arc<dyn Owners>,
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

    fn hear(&mut self, feed: Feed, now: Moment) {
        let at = self.moment(now).unwrap_or(now.wall);
        if let Some(lifecycle) = feed.run_lifecycle() {
            self.session.update(|session| {
                session.apply(lifecycle, at, now.instant);
                session.saw_feed();
            });
        }
        match feed {
            run @ (Feed::Started(_) | Feed::Resumed(_) | Feed::Paused(_) | Feed::Closed(_)) => {
                self.history.has_delivered(StorageEvent::Feed(run));
            }
            Feed::Datagram(datagram) => {
                let owner = self.owners.owner(datagram.remote);
                let stay = self.session.update(|session| {
                    let stay = session.hear(datagram, owner, now.instant);
                    session.saw_feed();
                    stay
                });
                self.history
                    .has_delivered(StorageEvent::Datagram { datagram, stay });
            }
        }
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
}

#[cfg(test)]
mod tests;
