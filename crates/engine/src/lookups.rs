mod bootstrap;
mod hostname;
mod kept;
mod registration;
mod registry;
mod service;
#[cfg(windows)]
mod windows;

use std::collections::HashMap;
use std::net::Ipv4Addr;

use crate::cache::Shelf;
use crate::connectivity::Reach;
use crate::http::{Exchange, Incoming, Outgoing};
use crate::json::Json;
use crate::service::Sink;

pub use bootstrap::Bootstrap;
pub use hostname::{Hostname, Question, Reply};
pub use registration::Registration;
pub use registry::{Fetch, Job, Wanted};
pub use service::{Asked, Command, Event, LookupService};
#[cfg(windows)]
pub use windows::WindowsLookups;

pub trait LookupSystem: Send + 'static {
    fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>>;

    fn resolve(&self, question: &Question, reply: Sink<Reply>);

    fn exchange(&self) -> Result<Box<dyn Exchange>, String>;

    fn parse(&self, bytes: &[u8]) -> Option<Json>;

    fn shelf(&self) -> Option<Shelf>;
}

const UNPLUGGED: &str = "Sniffer looks nothing up without a network";

pub struct Unplugged;

impl LookupSystem for Unplugged {
    fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
        changes.deliver(Reach::Offline);
        Some(Box::new(()))
    }

    fn resolve(&self, _question: &Question, reply: Sink<Reply>) {
        reply.deliver(Reply::Failed(UNPLUGGED.to_owned()));
    }

    fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
        Ok(Box::new(Self))
    }

    fn parse(&self, _bytes: &[u8]) -> Option<Json> {
        None
    }

    fn shelf(&self) -> Option<Shelf> {
        None
    }
}

impl Exchange for Unplugged {
    fn exchange(&mut self, _outgoing: &Outgoing<'_>) -> Result<Incoming<'_>, String> {
        Err(UNPLUGGED.to_owned())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup<T> {
    Waiting,
    Offline,
    Failed(String),
    Nothing,
    Found(T),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answers {
    pub registration: Lookup<Registration>,
    pub hostname: Lookup<Hostname>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lookups {
    found: HashMap<Ipv4Addr, Answers>,
    is_offline: bool,
}

impl Lookups {
    #[must_use]
    pub fn answers(&self, address: Ipv4Addr) -> Option<Answers> {
        let found = self.found.get(&address)?;
        Some(Answers {
            registration: self.shown(&found.registration),
            hostname: self.shown(&found.hostname),
        })
    }

    fn shown<T: Clone>(&self, lookup: &Lookup<T>) -> Lookup<T> {
        match lookup {
            Lookup::Waiting if self.is_offline => Lookup::Offline,
            other => other.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::mpsc;

    use super::{LookupSystem, Question, Reply, UNPLUGGED, Unplugged};
    use crate::connectivity::Reach;
    use crate::http::{HttpsAddress, Outgoing};
    use crate::service::Sink;

    #[test]
    fn an_unplugged_system_reports_offline_and_reaches_nothing() {
        let (sender, receiver) = mpsc::channel();
        let watch = Unplugged.watch_reach(Sink::new(move |reach| sender.send(reach).is_ok()));
        assert!(watch.is_some());
        assert_eq!(receiver.try_recv(), Ok(Reach::Offline));
        let (sender, receiver) = mpsc::channel();
        Unplugged.resolve(
            &Question::Pointer(Ipv4Addr::new(8, 8, 8, 8)),
            Sink::new(move |reply| sender.send(reply).is_ok()),
        );
        assert!(matches!(receiver.try_recv(), Ok(Reply::Failed(_))));
        let address =
            HttpsAddress::parse("https://rdap.arin.net/registry/").expect("an HTTPS base");
        let refused = LookupSystem::exchange(&Unplugged).map(|mut exchange| {
            exchange
                .exchange(&Outgoing {
                    address: &address,
                    headers: vec![],
                })
                .err()
        });
        assert_eq!(refused, Ok(Some(UNPLUGGED.to_owned())));
        assert_eq!(Unplugged.parse(b"{}"), None);
        assert!(Unplugged.shelf().is_none());
    }
}
