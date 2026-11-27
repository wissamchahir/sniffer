use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;

use super::Network;
use crate::connectivity::Reach;
use crate::http::Exchange;
use crate::lock::Recovered as _;
use crate::message::Message;
use crate::service::Sink;
use crate::testing::ServedPages;
use crate::{service, testing};

pub const NO_SERVER: &str = "the tests reach no server";

#[derive(Debug)]
pub struct Hold {
    entered: Sender<()>,
    release: Mutex<Receiver<()>>,
}

impl Hold {
    #[must_use]
    pub fn new() -> (Self, Receiver<()>, Sender<()>) {
        let (entered, has_entered) = mpsc::channel();
        let (release, released) = mpsc::channel();
        (
            Self {
                entered,
                release: Mutex::new(released),
            },
            has_entered,
            release,
        )
    }

    fn wait(&self) {
        self.entered.send(()).unwrap_or_default();
        service::waiting_outside(|| self.release.lock().recovered().recv()).unwrap_or_default();
    }
}

#[derive(Debug)]
enum Http {
    Serving,
    Refusing(String),
    Dying(String),
}

#[derive(Debug)]
enum Fault {
    Hold(Hold),
    Death(String),
}

#[derive(Debug)]
struct Outage {
    address: String,
    is_back_after_the_first: bool,
}

#[derive(Debug)]
struct Script {
    http: Http,
    reach: Option<Reach>,
    has_watch: bool,
    watchers: Vec<Sink<Reach>>,
    faults: Vec<(String, Arc<Fault>)>,
    outage: Option<Outage>,
}

#[derive(Clone, Debug)]
pub struct ScriptedNetwork {
    script: Arc<Mutex<Script>>,
    pages: ServedPages,
}

impl ScriptedNetwork {
    #[must_use]
    pub fn serving(pages: ServedPages) -> Self {
        Self::with(Http::Serving, Some(Reach::Internet), pages)
    }

    #[must_use]
    pub fn refusing(reason: &str) -> Self {
        Self::with(
            Http::Refusing(reason.to_owned()),
            Some(Reach::Internet),
            ServedPages::default(),
        )
    }

    #[must_use]
    pub fn offline() -> Self {
        Self::with(
            Http::Refusing(NO_SERVER.to_owned()),
            Some(Reach::Offline),
            ServedPages::default(),
        )
    }

    fn with(http: Http, reach: Option<Reach>, pages: ServedPages) -> Self {
        Self {
            script: Arc::new(Mutex::new(Script {
                http,
                reach,
                has_watch: true,
                watchers: Vec::new(),
                faults: Vec::new(),
                outage: None,
            })),
            pages,
        }
    }

    fn script(&self) -> MutexGuard<'_, Script> {
        self.script.lock().recovered()
    }

    #[must_use]
    pub fn reporting(self, reach: Option<Reach>) -> Self {
        self.script().reach = reach;
        self
    }

    #[must_use]
    pub fn without_watch(self) -> Self {
        self.script().has_watch = false;
        self
    }

    #[must_use]
    pub fn refusing_exchange(self, reason: &str) -> Self {
        self.script().http = Http::Refusing(reason.to_owned());
        self
    }

    #[must_use]
    pub fn dying_in_exchange(self, reason: &str) -> Self {
        self.script().http = Http::Dying(reason.to_owned());
        self
    }

    #[must_use]
    pub fn holding(self, thread: &str, hold: Hold) -> Self {
        self.script()
            .faults
            .push((thread.to_owned(), Arc::new(Fault::Hold(hold))));
        self
    }

    #[must_use]
    pub fn dying_in_watch(self, thread: &str, reason: &str) -> Self {
        self.script()
            .faults
            .push((thread.to_owned(), Arc::new(Fault::Death(reason.to_owned()))));
        self
    }

    #[must_use]
    pub fn going_offline_on(self, address: &str) -> Self {
        self.script().outage = Some(Outage {
            address: address.to_owned(),
            is_back_after_the_first: false,
        });
        self
    }

    #[must_use]
    pub fn blinking_offline_on(self, address: &str) -> Self {
        self.script().outage = Some(Outage {
            address: address.to_owned(),
            is_back_after_the_first: true,
        });
        self
    }

    #[must_use]
    pub fn pages(&self) -> &ServedPages {
        &self.pages
    }

    pub fn set_reach(&self, reach: Reach) {
        let _ignored = self.has_delivered(reach);
    }

    #[must_use]
    pub fn has_delivered(&self, reach: Reach) -> bool {
        let watchers = {
            let mut script = self.script();
            script.reach = Some(reach);
            script.watchers.clone()
        };
        !watchers.is_empty() && watchers.iter().all(|sink| sink.has_delivered(reach))
    }

    #[must_use]
    pub fn watch_count(&self) -> usize {
        self.script().watchers.len()
    }

    fn run_faults(&self) {
        let name = thread::current().name().map(str::to_owned);
        let faults: Vec<Arc<Fault>> = self
            .script()
            .faults
            .iter()
            .filter(|(thread, _)| name.as_deref() == Some(thread.as_str()))
            .map(|(_, fault)| Arc::clone(fault))
            .collect();
        let mut death = None;
        for fault in faults {
            match fault.as_ref() {
                Fault::Hold(hold) => hold.wait(),
                Fault::Death(reason) => {
                    death = Some(reason.clone());
                    break;
                }
            }
        }
        assert!(death.is_none(), "{}", death.unwrap_or_default());
    }

    fn observed(&self) -> ServedPages {
        let Some((address, is_back_after_the_first)) = self
            .script()
            .outage
            .as_ref()
            .map(|outage| (outage.address.clone(), outage.is_back_after_the_first))
        else {
            return self.pages.clone();
        };
        let network = Self {
            script: Arc::clone(&self.script),
            pages: ServedPages::default(),
        };
        let seen = self.pages.clone();
        self.pages.clone().on_request(move |asked, _headers| {
            if asked != address {
                return;
            }
            network.set_reach(Reach::Offline);
            let is_first = !seen.asked().iter().any(|(earlier, _)| *earlier == address);
            if is_back_after_the_first && is_first {
                network.set_reach(Reach::Internet);
            }
        })
    }
}

impl Network for ScriptedNetwork {
    fn exchange(&self) -> Result<Box<dyn Exchange>, Message> {
        let dying = match &self.script().http {
            Http::Serving => None,
            Http::Refusing(reason) => return Err(Message::new(reason.clone())),
            Http::Dying(reason) => Some(reason.clone()),
        };
        testing::gives_up_when(dying.is_some(), &dying.unwrap_or_default());
        Ok(Box::new(self.observed()))
    }

    fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
        self.run_faults();
        let reach = {
            let mut script = self.script();
            if !script.has_watch {
                return None;
            }
            script.watchers.push(changes.clone());
            script.reach
        };
        if let Some(current_reach) = reach {
            changes.has_delivered(current_reach);
        }
        Some(Box::new(()))
    }
}
