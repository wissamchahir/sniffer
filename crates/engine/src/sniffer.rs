use std::fmt;
use std::sync::{Arc, OnceLock};

use crate::capturing::{CaptureService, CaptureSystem, Capturing, Command, Subscription};
use crate::folders::{FolderError, Folders};
use crate::lists::{Lists, ListsService, ListsSystem, Sources};
use crate::lookups::{self, LookupService, LookupSystem, Lookups};
use crate::network::Network;
#[cfg(windows)]
use crate::network::WindowsNetwork;
use crate::recorder::{Recording, RecordingError};
use crate::service::Sink;
use crate::service::{Changes, Commands, Handle, Mailbox, Service, StartError, Stopped, start};
use crate::session::{Numbers, Owners, Session, SessionService};
use crate::special::Registry;
use crate::storage::{Event, Problem, StorageService, Stored};

#[derive(Default)]
struct Wiring(OnceLock<StartError>);

impl Wiring {
    fn join(&self, is_joined: bool, next: &str) {
        if !is_joined {
            let _ = self.0.set(StartError {
                thread: CaptureService::THREAD.to_owned(),
                reason: format!("it stopped before {next}"),
            });
        }
    }

    fn check(&self) -> Result<(), StartError> {
        self.0.get().map_or(Ok(()), |error| {
            Err(StartError {
                thread: error.thread.clone(),
                reason: error.reason.clone(),
            })
        })
    }
}

pub struct Parts {
    pub capture: Box<dyn CaptureSystem>,
    pub folders: Result<Folders, FolderError>,
    pub network: Arc<dyn Network>,
    pub lookups: Box<dyn LookupSystem>,
    pub lists: Arc<dyn ListsSystem>,
}

pub struct SessionParts {
    pub numbers: Numbers,
    pub owners: Box<dyn Owners>,
}

#[cfg(windows)]
impl Parts {
    #[must_use]
    pub fn windows() -> Self {
        Self {
            capture: Box::new(crate::capturing::WindowsCapture::default()),
            folders: Folders::locate(),
            network: Arc::new(WindowsNetwork::open()),
            lookups: Box::new(lookups::WindowsLookups),
            lists: Arc::new(crate::lists::WindowsLists),
        }
    }
}

pub struct Sniffer {
    pub changes: Changes,
    pub capture: Handle<CaptureService>,
    pub storage: Handle<StorageService>,
    pub lookups: Handle<LookupService>,
    pub lists: Handle<ListsService>,
    session: Option<Handle<SessionService>>,
}

fn start_session(
    parts: SessionParts,
    events: Option<Mailbox<StorageService>>,
    capture: Commands<CaptureService>,
    changes: &Changes,
    wiring: Arc<Wiring>,
) -> Result<Handle<SessionService>, StartError> {
    let SessionParts { numbers, owners } = parts;
    start(
        Session::new(numbers),
        &changes.doorbell(),
        move |publisher, mailbox| {
            let fallback = Sink::new(|_: Event| false);
            let history = events.map_or(fallback, |events| events.sink(|event: Event| event));
            wiring.join(
                capture.subscribe(Subscription::History(mailbox.sink(|feed| feed))),
                "the session feed joined it",
            );
            SessionService::new(publisher, owners, history)
        },
    )
}

fn start_lookups(
    changes: &Changes,
    capture: &Handle<CaptureService>,
    system: Box<dyn LookupSystem>,
    network: Arc<dyn Network>,
    folders: Result<Folders, FolderError>,
    special: Arc<Registry>,
    wiring: &Arc<Wiring>,
) -> Result<Handle<LookupService>, StartError> {
    let feeds = capture.commands();
    let wire = Arc::clone(wiring);
    start(
        Lookups::default(),
        &changes.doorbell(),
        move |publisher, mailbox| {
            wire.join(
                feeds.subscribe(Subscription::Peers(mailbox.sink(lookups::Event::Peer))),
                "the lookup peers joined it",
            );
            LookupService::new(publisher, system, network, folders, mailbox, special)
        },
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StopError {
    Save(Problem),
    Service(Stopped),
}

impl fmt::Display for StopError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Save(problem) => problem.fmt(formatter),
            Self::Service(stopped) => stopped.fmt(formatter),
        }
    }
}

fn start_capture(
    changes: &Changes,
    system: Box<dyn CaptureSystem>,
    special: Arc<Registry>,
) -> Result<Handle<CaptureService>, StartError> {
    start(
        Capturing::default(),
        &changes.doorbell(),
        move |publisher, mailbox| CaptureService::new(publisher, system, mailbox, special),
    )
}

fn start_storage(
    changes: &Changes,
    capture: &Handle<CaptureService>,
    folders: Result<Folders, FolderError>,
    wiring: &Arc<Wiring>,
) -> Result<(Handle<StorageService>, Option<Mailbox<StorageService>>), StartError> {
    let feed = capture.commands();
    let wire = Arc::clone(wiring);
    let mut events = None;
    let slot = &mut events;
    let storage = start(
        Stored::default(),
        &changes.doorbell(),
        move |publisher, mailbox| {
            let service = StorageService::new(publisher, folders);
            wire.join(
                feed.subscribe(Subscription::History(mailbox.sink(Event::Feed))),
                "the history feed joined it",
            );
            *slot = Some(mailbox);
            service
        },
    );
    let storage = storage?;
    wiring.join(
        capture.send(Command::Choose(
            storage.read(|stored| stored.choice().clone()),
        )),
        "the saved adapter choice was sent",
    );
    wiring.check()?;
    Ok((storage, events))
}

fn start_lists(
    changes: &Changes,
    capture: &Handle<CaptureService>,
    system: Arc<dyn ListsSystem>,
    network: Arc<dyn Network>,
    folders: Result<Folders, FolderError>,
    special: Arc<Registry>,
    wiring: &Arc<Wiring>,
) -> Result<Handle<ListsService>, StartError> {
    let commands = capture.commands();
    let wire = Arc::clone(wiring);
    let lists = start(
        Lists::default(),
        &changes.doorbell(),
        move |publisher, mailbox| {
            ListsService::new(
                publisher,
                Sources {
                    system,
                    network,
                    folders,
                },
                mailbox,
                Box::new(move |feed| {
                    wire.join(
                        commands.subscribe(Subscription::Feed(feed)),
                        "the list feed joined it",
                    );
                }),
                special,
            )
        },
    );
    let lists = lists?;
    wiring.check()?;
    Ok(lists)
}

impl Sniffer {
    pub fn assemble(parts: Parts, session: Option<SessionParts>) -> Result<Self, StartError> {
        let Parts {
            capture: capture_system,
            folders,
            network,
            lookups: lookup_system,
            lists: lists_system,
        } = parts;
        let changes = Changes::default();
        let wiring = Arc::new(Wiring::default());
        let special = Arc::new(Registry::built_in());
        let capture = start_capture(&changes, capture_system, Arc::clone(&special))?;
        let (storage, events) = start_storage(&changes, &capture, folders.clone(), &wiring)?;
        let lookups = start_lookups(
            &changes,
            &capture,
            lookup_system,
            Arc::clone(&network),
            folders.clone(),
            Arc::clone(&special),
            &wiring,
        );
        let lookups = lookups?;
        wiring.check()?;
        let lists = start_lists(
            &changes,
            &capture,
            lists_system,
            network,
            folders,
            Arc::clone(&special),
            &wiring,
        );
        let lists = lists?;
        let session = session
            .map(|session| {
                start_session(
                    session,
                    events,
                    capture.commands(),
                    &changes,
                    Arc::clone(&wiring),
                )
            })
            .transpose()?;
        wiring.check()?;
        Ok(Self {
            changes,
            capture,
            storage,
            lookups,
            lists,
            session,
        })
    }

    pub fn record(
        &self,
        path: &str,
        create: impl FnOnce(&str) -> std::io::Result<Box<dyn std::io::Write + Send>>,
    ) -> Result<Recording, RecordingError> {
        crate::recorder::start(self, path, create)
    }

    #[must_use]
    pub fn session(&self) -> Option<&Handle<SessionService>> {
        self.session.as_ref()
    }

    #[must_use]
    pub fn died(&self) -> Option<Stopped> {
        [
            self.capture.death(),
            self.storage.death(),
            self.lookups.death(),
            self.lists.death(),
            self.session.as_ref().and_then(Handle::death),
        ]
        .into_iter()
        .flatten()
        .min_by_key(|(order, _)| *order)
        .map(|(_, stopped)| stopped)
    }

    pub fn stop(mut self) -> Result<(), StopError> {
        let storage = self.storage.view();
        let mut outcomes = vec![self.capture.finish()];
        if let Some(session) = self.session.take() {
            outcomes.push(session.finish());
        }
        outcomes.push(self.lookups.finish());
        outcomes.push(self.lists.finish());
        outcomes.push(self.storage.finish());
        let saved = storage.read(|stored| stored.final_save.clone());
        let stopped = outcomes
            .into_iter()
            .filter_map(Result::err)
            .min_by_key(|stopped| stopped.order);
        stop_error(saved, stopped)
    }
}

fn stop_error(saved: Option<Problem>, outcome: Option<Stopped>) -> Result<(), StopError> {
    match (saved, outcome) {
        (Some(problem), _) => Err(StopError::Save(problem)),
        (None, Some(stopped)) => Err(StopError::Service(stopped)),
        (None, None) => Ok(()),
    }
}

pub struct StorageOnly {
    pub changes: Changes,
    pub storage: Handle<StorageService>,
}

impl StorageOnly {
    pub fn open(folders: Result<Folders, FolderError>) -> Result<Self, StartError> {
        let changes = Changes::default();
        let storage = start(
            Stored::default(),
            &changes.doorbell(),
            move |publisher, _mailbox| StorageService::new(publisher, folders),
        );
        let storage = storage?;
        Ok(Self { changes, storage })
    }

    pub fn stop(self) -> Result<(), StopError> {
        let saved = self.storage.view();
        let outcome = self.storage.finish().err();
        stop_error(saved.read(|stored| stored.final_save.clone()), outcome)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::{Duration, SystemTime};

    use super::{Parts, Sniffer, StopError, StorageOnly, Wiring};
    use crate::adapter::Choice;
    use crate::capture::CaptureEvent;
    use crate::capturing::{CaptureService, CaptureState, Capturing, Command};
    use crate::connectivity::Reach;
    use crate::database::tests::Scratch;
    use crate::datagram::{AddressReading, Datagram, Direction};
    use crate::folders::{FolderError, Folders};
    use crate::http::Exchange;
    use crate::lists::Lists;
    use crate::lists::hiding::{Approved, MemoryRules, Proposal, RuleBook, RuleId, Target};
    use crate::lists::ip_types::{Classification, IpType, Matched, Typing};
    use crate::lists::tests::Pc;
    use crate::location::{AsNumber, Locations};
    use crate::lookups::Command as LookupCommand;
    use crate::lookups::service::tests::{Fake, addresses, names};
    use crate::lookups::{LookUpAnswer, LookUpRefusal, Lookup, UnpluggedLookups};
    use crate::network::Network;
    use crate::peers::Traffic;
    use crate::service::Sink;
    use crate::service::tests::{settle_within, until};
    use crate::service::{Changes, StartError, start};
    use crate::special::Registry;
    use crate::storage::{Command as StorageCommand, Edit, ask};
    use crate::test_support::{GOOGLE, Opening, THIS_PC, TestCapture};

    const CLOUDFLARE: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

    fn datagram(remote: Ipv4Addr) -> Datagram {
        Datagram {
            ports: crate::datagram::Ports {
                local: 3074,
                remote: 3074,
            },
            remote: IpAddr::V4(remote),
            reading: AddressReading::Ipv4Header,
            local: THIS_PC.into(),
            hardware: None,
            direction: Direction::Sent,
            bytes: 100,
            time: SystemTime::UNIX_EPOCH,
        }
    }

    fn one_pc() -> TestCapture {
        TestCapture::with(
            vec![crate::test_support::wi_fi()],
            Opening::Delivers(vec![CaptureEvent::Datagram(datagram(GOOGLE))]),
        )
    }

    const PLAYER_V6: &str = "2606:4700:4700::1111";

    fn ipv6_datagram(remote: &str) -> Datagram {
        Datagram {
            remote: remote
                .parse::<std::net::Ipv6Addr>()
                .expect("an address")
                .into(),
            reading: AddressReading::Ipv6Header,
            ..datagram(GOOGLE)
        }
    }

    fn two_pcs() -> TestCapture {
        TestCapture::with(
            vec![crate::test_support::wi_fi()],
            Opening::Delivers(vec![
                CaptureEvent::Datagram(datagram(GOOGLE)),
                CaptureEvent::Datagram(datagram(CLOUDFLARE)),
                CaptureEvent::Datagram(ipv6_datagram(PLAYER_V6)),
            ]),
        )
    }

    fn panicking_pc() -> TestCapture {
        TestCapture {
            opening: Opening::Panics,
            ..TestCapture::opened()
        }
    }

    #[derive(Clone)]
    struct Watching {
        pc: Pc,
        sinks: Arc<Mutex<Vec<Sink<Reach>>>>,
    }

    impl Watching {
        fn new(pc: &Pc) -> Self {
            Self {
                pc: pc.clone(),
                sinks: Arc::default(),
            }
        }

        fn count(&self) -> usize {
            self.sinks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len()
        }

        fn ring(&self, reach: Reach) -> bool {
            self.sinks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .all(|sink| sink.deliver(reach))
        }
    }

    impl Network for Watching {
        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            self.pc.exchange()
        }

        fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            self.sinks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(changes);
            Some(Box::new(()))
        }
    }

    #[derive(Clone)]
    struct OneList(Pc);

    impl Network for OneList {
        fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
            self.0
                .exchange()
                .map(|inner| -> Box<dyn Exchange> { Box::new(OnlyCloudflare(inner)) })
        }

        fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
            self.0.watch_reach(changes)
        }
    }

    struct OnlyCloudflare(Box<dyn Exchange>);

    impl Exchange for OnlyCloudflare {
        fn exchange(
            &mut self,
            outgoing: &crate::http::Outgoing<'_>,
        ) -> Result<crate::http::Incoming<'_>, String> {
            if outgoing.address.text().contains("ips-v4") {
                self.0.exchange(outgoing)
            } else {
                Err("this test downloads only the Cloudflare list".to_owned())
            }
        }
    }

    fn settle(sniffer: &Sniffer, is_done: impl Fn(&Capturing) -> bool) -> bool {
        settle_within(
            &sniffer.changes,
            &sniffer.capture,
            Duration::from_secs(1),
            is_done,
        )
    }

    #[test]
    fn says_why_stopping_fell_short() {
        let save = StopError::Save(crate::storage::Problem::Failed("disk I/O error".to_owned()));
        let service = StopError::Service(crate::service::Stopped {
            thread: "storage".to_owned(),
            cause: "the disk gave up".to_owned(),
            order: 0,
        });
        assert_eq!(
            save.to_string(),
            "Sniffer couldn't use its storage: disk I/O error"
        );
        assert_eq!(
            service.to_string(),
            "Sniffer's storage service stopped: the disk gave up"
        );
    }

    #[test]
    fn starts_every_service_on_the_shared_doorbell() {
        let pc = Pc::offline("sniffer");
        let sniffer = Sniffer::assemble(
            Parts {
                network: Arc::new(crate::network::UnpluggedNetwork),
                capture: Box::new(two_pcs()),
                folders: Err(FolderError("no folders in this test".to_owned())),
                lookups: Box::new(UnpluggedLookups),
                lists: Arc::new(pc),
            },
            None,
        )
        .expect("the services start");
        assert!(settle(&sniffer, |capturing| capturing.npcap().is_some()));
        assert!(sniffer.capture.send(Command::start()));
        assert!(settle(&sniffer, |capturing| matches!(
            capturing.state(),
            CaptureState::Capturing { .. }
        )));
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer.lookups.read(|lookups| {
                [GOOGLE, CLOUDFLARE].into_iter().all(|address| {
                    lookups
                        .answers(address)
                        .is_some_and(|answers| answers.hostname == Lookup::Offline)
                })
            })
        }));
        assert!(until(&sniffer.changes, Duration::from_secs(10), || sniffer
            .lists
            .read(Lists::is_idle)));
    }

    #[test]
    fn says_which_service_died_first_and_why() {
        let pc = Pc::offline("sniffer-died");
        let sniffer = Sniffer::assemble(
            Parts {
                network: Arc::new(crate::network::UnpluggedNetwork),
                capture: Box::new(panicking_pc()),
                folders: Err(FolderError("no folders in this test".to_owned())),
                lookups: Box::new(UnpluggedLookups),
                lists: Arc::new(pc),
            },
            None,
        )
        .expect("the services start");
        assert!(settle(&sniffer, |capturing| capturing.npcap().is_some()));
        assert!(sniffer.capture.send(Command::start()));
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer.died().is_some()
        }));
        let died = sniffer.died().expect("the capture service died");
        assert_eq!(died.thread, "capturing");
        assert_eq!(died.cause, "the capture can't open");
        let stopped = sniffer.stop().expect_err("a service died");
        assert_eq!(
            stopped.to_string(),
            "Sniffer's capturing service stopped: the capture can't open"
        );
    }

    fn confirm(proposal: Proposal) -> Approved {
        match proposal {
            Proposal::Clear(approved) => approved,
            Proposal::Warn(warned) => warned.confirm(),
        }
    }

    #[test]
    fn one_sightings_read_joins_the_peer_with_its_capture_and_its_hiding_rule() {
        let pc = Pc::offline("sightings");
        let sniffer = Sniffer::assemble(
            Parts {
                network: Arc::new(crate::network::UnpluggedNetwork),
                capture: Box::new(one_pc()),
                folders: Err(FolderError("no folders in this test".to_owned())),
                lookups: Box::new(UnpluggedLookups),
                lists: Arc::new(pc),
            },
            None,
        )
        .expect("the services start");
        assert!(settle(&sniffer, |capturing| capturing.npcap().is_some()));
        assert!(sniffer.capture.send(Command::start()));
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer
                .capture
                .read(|capturing| capturing.peers().count() == 1)
        }));
        let book = RuleBook::open(Box::new(MemoryRules::default())).expect("a rule book");
        let sightings = sniffer.sightings(&book);
        assert_eq!(sightings.rows.len(), 1);
        let row = &sightings.rows[0];
        assert_eq!(row.address, GOOGLE);
        assert_eq!(
            row.traffic.map(|traffic| traffic.sent),
            Some(Traffic {
                packets: 1,
                bytes: 100
            })
        );
        assert!(row.hidden_by.is_none());
        assert!(!sightings.is_measured);
        assert!(matches!(
            sightings.problems.first(),
            Some(crate::storage::Problem::NoFolders(_))
        ));
        let mut book = book;
        let warned = confirm(RuleBook::propose(
            Target::Network(AsNumber(46_555)),
            &Locations::built_in(),
        ));
        book.add(warned).expect("the warned rule is added");
        let approved = confirm(RuleBook::propose(
            Target::Address(GOOGLE.into()),
            &Locations::built_in(),
        ));
        book.add(approved).expect("the rule is added");
        let sightings = sniffer.sightings(&book);
        assert_eq!(
            sightings
                .rows
                .iter()
                .map(|row| row.hidden_by.map(|rule| rule.id))
                .collect::<Vec<_>>(),
            [Some(RuleId(2))]
        );
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn a_sighting_holds_a_public_ipv6_peer_without_details_of_the_ipv4_lists() {
        let pc = Pc::offline("sightings-ipv6");
        let sniffer = Sniffer::assemble(
            Parts {
                network: Arc::new(crate::network::UnpluggedNetwork),
                capture: Box::new(two_pcs()),
                folders: Err(FolderError("no folders in this test".to_owned())),
                lookups: Box::new(UnpluggedLookups),
                lists: Arc::new(pc),
            },
            None,
        )
        .expect("the services start");
        assert!(settle(&sniffer, |capturing| capturing.npcap().is_some()));
        assert!(sniffer.capture.send(Command::start()));
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer
                .capture
                .read(|capturing| capturing.peers().count() == 3)
        }));
        let mut book = RuleBook::open(Box::new(MemoryRules::default())).expect("a rule book");
        let sightings = sniffer.sightings(&book);
        let player = IpAddr::V6(PLAYER_V6.parse().expect("an address"));
        let row = sightings
            .rows
            .iter()
            .find(|row| row.address == player)
            .expect("the IPv6 peer");
        assert_eq!(
            row.classification,
            Classification::Provisional(Typing {
                ip_type: IpType::Unknown,
                matched: Matched::Nothing,
                is_stale: false,
            })
        );
        assert!(row.place.is_none());
        assert!(row.hostname.is_none());
        assert!(row.label.is_none());
        assert!(row.session.is_none());
        assert_eq!(row.traffic.map(|traffic| traffic.sent.packets), Some(1));
        let approved = confirm(RuleBook::propose(
            Target::Address(player),
            &Locations::built_in(),
        ));
        book.add(approved).expect("the rule is added");
        let sightings = sniffer.sightings(&book);
        assert!(
            sightings
                .rows
                .iter()
                .find(|row| row.address == player)
                .is_some_and(|row| row.hidden_by.is_some())
        );
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn a_wiring_send_that_a_stopped_capture_refuses_names_it() {
        let changes = Changes::default();
        let capture = start(
            Capturing::default(),
            &changes.doorbell(),
            |publisher, mailbox| {
                CaptureService::new(
                    publisher,
                    Box::new(one_pc()),
                    mailbox,
                    Arc::new(Registry::built_in()),
                )
            },
        )
        .expect("the capture service starts");
        let commands = capture.commands();
        let wiring = Wiring::default();
        wiring.join(
            commands.send(Command::Choose(Choice::Automatic)),
            "the saved adapter choice was sent",
        );
        assert_eq!(wiring.check(), Ok(()));
        assert!(capture.stop().is_ok());
        wiring.join(
            commands.send(Command::Choose(Choice::Automatic)),
            "the saved adapter choice was sent",
        );
        assert_eq!(
            wiring.check(),
            Err(StartError {
                thread: "capturing".to_owned(),
                reason: "it stopped before the saved adapter choice was sent".to_owned(),
            })
        );
    }

    #[test]
    fn a_storage_only_start_saves_the_notebook_without_the_other_services() {
        let scratch = Scratch::new("sniffer-storage-only");
        let folders = Folders::under(
            &scratch.path().join("Roaming"),
            &scratch.path().join("Local"),
        );
        let friend = Ipv4Addr::new(203, 0, 113, 7);
        let label = |storage: &StorageOnly| {
            storage
                .storage
                .read(|stored| stored.label(friend.into()).map(|label| label.text.clone()))
        };
        let storage = StorageOnly::open(Ok(folders.clone())).expect("the storage starts");
        let edit = Edit::Label {
            peer: friend.into(),
            text: Some("Friend".to_owned()),
        };
        assert_eq!(
            ask(&storage.storage, |reply| StorageCommand::Edit(edit, reply)),
            Ok(())
        );
        assert_eq!(label(&storage), Some("Friend".to_owned()));
        assert!(storage.stop().is_ok());
        let again = StorageOnly::open(Ok(folders)).expect("the storage starts again");
        assert_eq!(label(&again), Some("Friend".to_owned()));
        assert!(again.stop().is_ok());
    }

    #[test]
    fn both_services_watch_the_one_network_parts_built() {
        let pc = Pc::new("sniffer-one-watch");
        let watching = Watching::new(&pc);
        let sniffer = Sniffer::assemble(
            Parts {
                capture: Box::new(one_pc()),
                folders: Err(FolderError("no folders in this test".to_owned())),
                network: Arc::new(watching.clone()),
                lookups: Box::new(Fake::default()),
                lists: Arc::new(pc),
            },
            None,
        )
        .expect("the services start");
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            watching.count() == 2
        }));
        let (reply, _) =
            crate::service::Reply::channel(LookUpAnswer::Refused(LookUpRefusal::Stopped));
        assert!(
            sniffer
                .lookups
                .send(LookupCommand::LookUp(GOOGLE.into(), reply))
        );
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer
                .lookups
                .read(|lookups| lookups.answers(GOOGLE).is_some())
        }));
        assert!(watching.ring(Reach::Offline));
        assert!(until(&sniffer.changes, Duration::from_secs(1), || {
            sniffer.lookups.read(|lookups| {
                lookups
                    .answers(GOOGLE)
                    .is_some_and(|answers| answers.hostname == Lookup::Offline)
            })
        }));
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn keeps_every_kind_of_data_in_the_one_scratch_root_across_a_restart() {
        let scratch = Scratch::new("sniffer-one-root");
        let root = scratch.path().to_path_buf();
        let folders = Folders::under(&root.join("Roaming"), &root.join("Local"));
        let pc = Pc::new("sniffer-one-root");
        let fake = Fake::answering(&[
            ("8.8.8.8.in-addr.arpa", names(&["dns.google"])),
            ("dns.google", addresses(&[GOOGLE.into()])),
        ]);
        let parts = || Parts {
            capture: Box::new(one_pc()),
            folders: Ok(folders.clone()),
            network: Arc::new(OneList(pc.clone())),
            lookups: Box::new(fake.clone()),
            lists: Arc::new(pc.clone()),
        };
        let friend = |sniffer: &Sniffer| {
            sniffer
                .storage
                .read(|stored| stored.label(GOOGLE.into()).map(|label| label.text.clone()))
        };
        let found = crate::lookups::Hostname::Verified("dns.google".to_owned());
        let sniffer = Sniffer::assemble(parts(), None).expect("the services start");
        let edit = Edit::Label {
            peer: GOOGLE.into(),
            text: Some("Friend".to_owned()),
        };
        assert_eq!(
            ask(&sniffer.storage, |reply| StorageCommand::Edit(edit, reply)),
            Ok(())
        );
        assert!(sniffer.capture.send(Command::start()));
        let (reply, _) =
            crate::service::Reply::channel(LookUpAnswer::Refused(LookUpRefusal::Stopped));
        assert!(
            sniffer
                .lookups
                .send(LookupCommand::LookUp(GOOGLE.into(), reply))
        );
        assert!(until(&sniffer.changes, Duration::from_secs(10), || {
            sniffer.lookups.read(|lookups| {
                lookups
                    .answers(GOOGLE)
                    .is_some_and(|answers| answers.hostname == Lookup::Found(found.clone()))
            })
        }));
        assert!(until(&sniffer.changes, Duration::from_secs(10), || sniffer
            .lists
            .read(Lists::is_idle)));
        assert!(sniffer.stop().is_ok());
        for file in [
            "Sniffer.sqlite",
            "History.sqlite",
            "Cache/lists/cloudflare",
            "Cache/lookups/hostname-8.8.8.8",
        ] {
            let path = root.join("Local").join("Sniffer").join(file);
            assert!(path.is_file(), "{}", path.display());
        }
        let asked = fake.asked().len();
        let again = Sniffer::assemble(parts(), None).expect("the services start again");
        assert_eq!(friend(&again), Some("Friend".to_owned()));
        let history = ask(&again.storage, |reply| {
            StorageCommand::History(crate::storage::Query::Peer(GOOGLE.into()), reply)
        })
        .expect("the history reads");
        assert!(
            history
                .iter()
                .any(|peer| peer.address == IpAddr::from(GOOGLE))
        );
        assert!(until(&again.changes, Duration::from_secs(10), || {
            again.lists.read(|lists| {
                lists
                    .statuses()
                    .iter()
                    .any(|status| status.key == "cloudflare" && status.records.is_some())
            })
        }));
        let (reply, _) =
            crate::service::Reply::channel(LookUpAnswer::Refused(LookUpRefusal::Stopped));
        assert!(
            again
                .lookups
                .send(LookupCommand::LookUp(GOOGLE.into(), reply))
        );
        assert!(until(&again.changes, Duration::from_secs(10), || {
            again.lookups.read(|lookups| {
                lookups
                    .answers(GOOGLE)
                    .is_some_and(|answers| answers.hostname == Lookup::Found(found.clone()))
            })
        }));
        assert_eq!(fake.asked().len(), asked);
        assert!(again.stop().is_ok());
    }
}
