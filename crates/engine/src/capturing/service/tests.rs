use crate::capture::NpcapError;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

#[cfg(windows)]
use crate::capturing::fixture::ready;
#[cfg(windows)]
use crate::peers::PEER_LIMIT;

use crate::VariantArray as _;
use crate::adapter::{Absence, Adapter};
use crate::capture::{CaptureEnd, CaptureEvent, CaptureFailure, Statistics, Unopened};
use crate::datagram::{Datagram, Direction, Syn};
use crate::lock::Recovered as _;
use crate::message::Message;
use crate::mirroring::Mirroring;
use crate::npcap::NpcapProblem;
use crate::service::{
    Cause, Changes, MAILBOX_CEILING, Mailbox, Moment, Reply, Service, Sink, start,
};
use crate::special::Registry;
use crate::test_support::{Opening, TestCapture, settle, until};
use crate::watching::DeviceChoice;

use super::{CaptureService, Command, PauseAnswer, Subscription};
use crate::capturing::fixture::{
    HOME, HOTSPOT, IDLE, OTHER_HOTSPOT, PATIENCE, PLAYER, SHARED, WIFI, computer_adapters,
    datagram, from, ipv6_datagram, named, npcap,
};
use crate::capturing::{
    CaptureState, Capturing, Closing, Feed, PauseReason, Run, RunNumber, Source,
};

const LISTINGS_AT_STARTUP: u32 = 2;

struct Bench {
    capture: TestCapture,
    changes: Changes,
    handle: crate::service::Handle<CaptureService>,
}

impl Bench {
    fn start(capture: TestCapture) -> Self {
        let changes = Changes::default();
        let capture = TestCapture {
            doorbell: Some(changes.doorbell()),
            ..capture
        };
        let system = capture.clone();
        let handle = start(Capturing::default(), &changes, move |publisher, mailbox| {
            CaptureService::new(
                publisher,
                Box::new(system),
                mailbox,
                Arc::new(Registry::built_in()),
            )
        })
        .expect("the capture service starts");
        let bench = Self {
            capture,
            changes,
            handle,
        };
        if bench.capture.is_watching && bench.capture.npcap.is_some_and(|npcap| npcap.is_ok()) {
            assert!(until(&bench.changes, || bench.capture.listing_count()
                >= LISTINGS_AT_STARTUP));
        }
        bench
    }

    fn has_settled(&self, is_done: impl Fn(&Capturing) -> bool) -> bool {
        settle(&self.changes, &self.handle, is_done)
    }

    fn until(&self, is_done: impl Fn(&TestCapture) -> bool) -> bool {
        until(&self.changes, || is_done(&self.capture))
    }

    fn has_opened(&self, count: usize) -> bool {
        self.until(|capture| capture.open_count() >= count)
    }

    fn has_captured(&self, index: usize, event: CaptureEvent) -> bool {
        self.capture.has_delivered(index, event)
    }

    fn change_addresses(&self, adapters: Vec<Adapter>) {
        self.capture.change_adapters(adapters);
    }
}

fn working(adapters: Vec<Adapter>) -> TestCapture {
    TestCapture {
        npcap: Some(Ok(npcap())),
        internet_address: Some(IpAddr::V4(Ipv4Addr::from(HOME))),
        ..TestCapture::with(adapters, Opening::Holds)
    }
}

fn without_npcap() -> TestCapture {
    TestCapture::with(Vec::new(), Opening::Holds).refusing(NpcapProblem::Missing)
}

#[test]
fn checks_npcap_follows_the_adapters_and_lists_them_at_once() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    assert!(bench.has_settled(|capturing| matches!(capturing.source(), Source::Found(_))));
    assert!(bench.handle.read(Capturing::is_following_adapters));
    assert_eq!(bench.handle.read(Capturing::npcap), Some(Ok(npcap())));
    assert!(bench.handle.has_sent(Command::CheckNpcap));
    assert!(bench.until(|capture| capture.listing_count() > LISTINGS_AT_STARTUP));
    assert_eq!(
        (bench.capture.listing_count(), bench.capture.watch_count()),
        (LISTINGS_AT_STARTUP + 1, 1)
    );
}

#[test]
fn shows_a_failed_address_watch_with_its_cause_and_keeps_capturing() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    assert!(bench.has_settled(|capturing| matches!(capturing.source(), Source::Found(_))));
    assert!(
        bench
            .handle
            .read(|capturing| capturing.address_watch_failure().is_none())
    );
    assert!(
        bench
            .capture
            .has_failed_watch(Cause::Said(Message::new("an address change panicked")))
    );
    assert!(bench.has_settled(|capturing| {
        capturing.address_watch_failure()
            == Some(&Cause::Said(Message::new("an address change panicked")))
    }));
    assert!(bench.handle.read(Capturing::is_following_adapters));
    assert_eq!(bench.handle.died(), None);
    let before = bench.capture.listing_count();
    bench.change_addresses(computer_adapters(HOME, SHARED, IDLE));
    assert!(bench.handle.has_flushed());
    assert!(bench.until(|capture| capture.listing_count() > before));
}

#[test]
fn lists_no_adapter_while_npcap_is_missing() {
    let bench = Bench::start(without_npcap());
    assert!(bench.has_settled(|capturing| {
        matches!(capturing.npcap(), Some(Err(NpcapProblem::Missing)))
    }));
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.handle.has_sent(Command::CheckNpcap));
    assert!(bench.handle.has_flushed());
    assert_eq!(
        (bench.capture.listing_count(), bench.capture.watch_count()),
        (0, 0)
    );
    assert_eq!(bench.handle.read(Capturing::source), Source::Unchecked);
    bench.capture.change_detection(Ok(npcap()));
    assert!(bench.handle.has_sent(Command::CheckNpcap));
    assert!(
        bench.has_settled(|capturing| { capturing.source() == Source::Absent(Absence::NoAdapter) })
    );
}

#[test]
fn says_whether_the_adapters_were_listed_and_one_was_found() {
    let missing = Bench::start(without_npcap());
    assert!(missing.has_settled(|capturing| {
        matches!(capturing.npcap(), Some(Err(NpcapProblem::Missing)))
    }));
    let unchecked = missing.handle.read(Capturing::source);
    assert!(!unchecked.is_listed());
    assert!(!unchecked.is_found());
    missing.capture.change_detection(Ok(npcap()));
    assert!(missing.handle.has_sent(Command::CheckNpcap));
    assert!(
        missing
            .has_settled(|capturing| { capturing.source() == Source::Absent(Absence::NoAdapter) })
    );
    let absent = missing.handle.read(Capturing::source);
    assert!(absent.is_listed());
    assert!(!absent.is_found());

    let listed = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    assert!(listed.has_settled(|capturing| matches!(capturing.source(), Source::Found(_))));
    let found = listed.handle.read(Capturing::source);
    assert!(found.is_listed());
    assert!(found.is_found());
}

#[test]
fn says_when_windows_refuses_to_report_address_changes() {
    let bench = Bench::start(TestCapture {
        is_watching: false,
        ..working(computer_adapters(HOME, SHARED, IDLE))
    });
    assert!(bench.has_settled(|capturing| matches!(capturing.source(), Source::Found(_))));
    assert!(!bench.handle.read(Capturing::is_following_adapters));
}

#[test]
fn opens_a_capture_once_however_much_it_delivers() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_opened(1));
    assert!(bench.has_captured(0, datagram(Direction::Sent)));
    assert!(bench.has_captured(
        0,
        CaptureEvent::Statistics(Statistics {
            received: 1,
            dropped: 0,
        })
    ));
    assert!(bench.has_settled(|capturing| matches!(
        capturing.state(),
        CaptureState::Capturing {
            statistics: Some(_),
            ..
        }
    ) && capturing.peers().count() == 1));
    assert_eq!(bench.capture.open_count(), 1);
}

#[test]
fn records_what_the_open_capture_sends_and_feeds_its_subscribers() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    let heard = subscribed(&bench);
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_opened(1));
    assert!(bench.has_captured(0, datagram(Direction::Sent)));
    assert!(bench.has_captured(0, CaptureEvent::Idle));
    assert!(bench.has_settled(|capturing| capturing.peers().count() == 1));
    let opened = heard.recv_timeout(PATIENCE).expect("a run opens");
    assert!(matches!(
        opened,
        Feed::Started(Run {
            number: RunNumber(1),
            ..
        })
    ));
    assert!(matches!(
        heard.recv_timeout(PATIENCE),
        Ok(Feed::Datagram(Datagram { bytes: 48, .. }))
    ));
    assert_eq!(
        bench
            .capture
            .opened_adapters()
            .first()
            .map(|adapter| adapter.name.clone()),
        Some(HOTSPOT.to_owned())
    );
}

#[test]
fn opens_the_adapter_promiscuously_only_when_mirroring_is_on() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_opened(1));
    assert!(
        bench
            .handle
            .has_sent(Command::ChooseMirroring(Mirroring::On))
    );
    assert!(bench.handle.has_sent(Command::Stop));
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_opened(2));
    assert_eq!(
        bench.capture.opened_mirroring(),
        Mirroring::VARIANTS.to_vec()
    );
    assert!(
        bench
            .capture
            .opened_mirroring()
            .iter()
            .map(|mirroring| mirroring.is_promiscuous())
            .eq([false, true])
    );
}

#[test]
fn feeds_no_datagram_from_an_address_the_console_never_answered() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    let heard = subscribed(&bench);
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_opened(1));
    assert!(bench.has_captured(0, datagram(Direction::Received)));
    assert!(bench.has_captured(0, datagram(Direction::Sent)));
    assert!(bench.has_settled(|capturing| capturing.peers().count() == 1));
    assert!(matches!(heard.recv_timeout(PATIENCE), Ok(Feed::Started(_))));
    assert!(matches!(
        heard.recv_timeout(PATIENCE),
        Ok(Feed::Datagram(Datagram {
            direction: Direction::Sent,
            ..
        }))
    ));
    assert_eq!(
        bench
            .handle
            .read(|capturing| capturing.packets_before_console_sent().packets()),
        1
    );
}

fn from_device(remote: Ipv4Addr, local_hardware: [u8; 6], direction: Direction) -> CaptureEvent {
    CaptureEvent::Datagram(Datagram {
        sender_hardware: Some([2, 0, 0, 0, 0, 1]),
        local_hardware: Some(local_hardware),
        direction,
        bytes: 48,
        ..Datagram::sample(remote.into())
    })
}

#[test]
fn feeds_no_datagram_from_another_device_when_one_is_chosen() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    let heard = subscribed(&bench);
    let sony = [0x28, 0x6f, 0xb9, 0x01, 0x02, 0x03];
    let random = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let other = Ipv4Addr::new(203, 0, 113, 9);
    assert!(
        bench
            .handle
            .has_sent(Command::ChooseDevice(DeviceChoice::Device(sony)))
    );
    assert!(bench.has_settled(|capturing| capturing.device_choice() == DeviceChoice::Device(sony)));
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_opened(1));
    assert!(bench.has_captured(
        0,
        from_device(Ipv4Addr::from(PLAYER), sony, Direction::Sent)
    ));
    assert!(bench.has_captured(0, from_device(other, random, Direction::Sent)));
    assert!(bench.has_settled(|capturing| {
        capturing.peers().count() == 1 && capturing.other_devices() == 1
    }));
    assert!(bench.has_captured(
        0,
        from_device(Ipv4Addr::from(PLAYER), sony, Direction::Received)
    ));
    assert!(bench.has_settled(|capturing| {
        capturing
            .peers()
            .get(IpAddr::V4(Ipv4Addr::from(PLAYER)))
            .is_some_and(|peer| peer.flow.received.packets == 1)
    }));
    assert!(matches!(heard.recv_timeout(PATIENCE), Ok(Feed::Started(_))));
    assert!(matches!(
        heard.recv_timeout(PATIENCE),
        Ok(Feed::Datagram(Datagram {
            direction: Direction::Sent,
            ..
        }))
    ));
    assert!(matches!(
        heard.recv_timeout(PATIENCE),
        Ok(Feed::Datagram(Datagram {
            direction: Direction::Received,
            ..
        }))
    ));
    assert_eq!(heard.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty));
    assert!(
        bench
            .handle
            .read(|capturing| capturing.peers().get(other.into()).is_none())
    );
}

#[test]
fn delivers_a_syn_to_its_subscribers_only_from_a_peer_the_console_sent_to() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    let (sender, heard) = std::sync::mpsc::channel();
    assert!(
        bench
            .handle
            .has_subscribed(Subscription::Syns(Sink::new(move |syn| {
                sender.send(syn).is_ok()
            })))
    );
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_opened(1));
    let syn = |remote: Ipv4Addr| Syn {
        local: Ipv4Addr::new(192, 168, 137, 23).into(),
        ..Syn::sample(remote.into())
    };
    let peer = Ipv4Addr::from(PLAYER);
    assert!(bench.has_captured(0, CaptureEvent::Syn(syn(peer))));
    assert!(bench.has_captured(0, datagram(Direction::Sent)));
    assert!(bench.has_captured(0, CaptureEvent::Syn(syn(peer))));
    assert!(bench.has_captured(0, CaptureEvent::Syn(syn(Ipv4Addr::new(203, 0, 113, 9)))));
    assert!(bench.handle.has_gone_idle());
    assert_eq!(heard.try_iter().collect::<Vec<_>>(), [syn(peer)]);
    assert_eq!(bench.handle.read(Capturing::feeds_sent), 2);
}

#[test]
fn announces_each_new_peer_once_however_many_packets_it_sends() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    let (peers, announced) = std::sync::mpsc::channel();
    assert!(
        bench
            .handle
            .has_subscribed(Subscription::Peers(Sink::new(move |address| {
                peers.send(address).is_ok()
            })))
    );
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_opened(1));
    for _ in 0_i32..3_i32 {
        assert!(bench.has_captured(0, datagram(Direction::Sent)));
    }
    let other = Ipv4Addr::new(203, 0, 113, 9);
    assert!(bench.has_captured(0, from(other, Direction::Sent)));
    let player = "2606:4700:4700::1111"
        .parse::<std::net::Ipv6Addr>()
        .expect("an address");
    assert!(bench.has_captured(0, ipv6_datagram(Direction::Sent)));
    assert!(bench.has_settled(|capturing| capturing.peers().count() == 3));
    assert_eq!(
        announced.recv_timeout(PATIENCE),
        Ok(IpAddr::V4(Ipv4Addr::from(PLAYER)))
    );
    assert_eq!(announced.recv_timeout(PATIENCE), Ok(IpAddr::V4(other)));
    assert_eq!(announced.recv_timeout(PATIENCE), Ok(IpAddr::V6(player)));
    assert_eq!(
        announced.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Empty)
    );
}

#[test]
fn a_pause_by_you_cancels_the_capture_and_only_your_resume_opens_another() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    let heard = subscribed(&bench);
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_opened(1));
    assert!(bench.handle.has_sent(Command::pause()));
    assert!(bench.has_settled(|capturing| matches!(
        capturing.state(),
        CaptureState::Paused {
            reason: PauseReason::You,
            ..
        }
    )));
    assert!(matches!(heard.recv_timeout(PATIENCE), Ok(Feed::Started(_))));
    assert_eq!(
        heard.recv_timeout(PATIENCE),
        Ok(Feed::Paused(Closing {
            run: RunNumber(1),
            statistics: None
        }))
    );
    assert!(!bench.has_captured(0, datagram(Direction::Sent)));
    bench.change_addresses(computer_adapters(HOME, SHARED, IDLE));
    assert!(bench.has_settled(|capturing| matches!(
        capturing.state(),
        CaptureState::Paused {
            reason: PauseReason::You,
            ..
        }
    )));
    assert!(bench.handle.has_gone_idle());
    assert_eq!(bench.capture.open_count(), 1);
    assert!(bench.handle.has_sent(Command::resume()));
    assert!(bench.has_opened(2));
    assert!(
        bench.has_settled(|capturing| {
            matches!(capturing.state(), CaptureState::Capturing { .. })
        })
    );
    let mut delivered = Vec::new();
    while let Ok(item) = heard.recv_timeout(PATIENCE) {
        let is_resumed = matches!(
            item,
            Feed::Resumed(Run {
                number: RunNumber(2),
                ..
            })
        );
        delivered.push(item);
        if is_resumed {
            break;
        }
    }
    assert!(
        delivered.iter().any(|item| matches!(
            item,
            Feed::Resumed(Run {
                number: RunNumber(2),
                ..
            })
        )),
        "{delivered:?}"
    );
}

#[test]
fn a_pause_cancels_the_old_capture_and_a_resume_opens_a_new_one() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    let heard = subscribed(&bench);
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_opened(1));
    bench.change_addresses(computer_adapters(HOME, IDLE, IDLE));
    assert!(
        bench.has_settled(|capturing| matches!(capturing.state(), CaptureState::Paused { .. }))
    );
    assert!(matches!(heard.recv_timeout(PATIENCE), Ok(Feed::Started(_))));
    assert_eq!(
        heard.recv_timeout(PATIENCE),
        Ok(Feed::Paused(Closing {
            run: RunNumber(1),
            statistics: None
        }))
    );
    assert!(!bench.has_captured(0, datagram(Direction::Sent)));
    bench.change_addresses(computer_adapters(HOME, IDLE, SHARED));
    assert!(bench.has_opened(2));
    assert!(bench.has_captured(1, datagram(Direction::Sent)));
    assert!(bench.has_settled(|capturing| capturing.peers().count() == 1));
    let delivered: Vec<Feed> = heard.try_iter().collect();
    assert!(
        delivered.iter().any(|item| matches!(item, Feed::Resumed(Run { number: RunNumber(2), adapter }) if adapter.name == OTHER_HOTSPOT)),
        "{delivered:?}"
    );
}

#[test]
fn a_capture_that_can_not_open_fails_with_the_reason_and_stop_closes_it() {
    let bench = Bench::start({
        let capture = working(computer_adapters(HOME, SHARED, IDLE));
        capture.refuse_opens(Some(Unopened::Thread(Message::new("no thread"))));
        capture
    });
    let heard = subscribed(&bench);
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_settled(|capturing| matches!(
        capturing.state(),
        CaptureState::Failed { reason, .. } if *reason == CaptureFailure::Unopened(Unopened::Thread(Message::new("no thread")))
    )));
    bench.capture.refuse_opens(None);
    assert!(bench.handle.has_sent(Command::start()));
    assert!(
        bench.has_settled(|capturing| {
            matches!(capturing.state(), CaptureState::Capturing { .. })
        })
    );
    assert!(bench.handle.has_sent(Command::Stop));
    assert!(bench.has_settled(|capturing| capturing.state() == &CaptureState::Stopped));
    let delivered: Vec<Feed> = (0_i32..4_i32)
        .filter_map(|_| heard.recv_timeout(PATIENCE).ok())
        .collect();
    assert!(
        matches!(
            delivered.as_slice(),
            [
                Feed::Started(Run {
                    number: RunNumber(1),
                    ..
                }),
                Feed::Closed(Closing {
                    run: RunNumber(1),
                    statistics: None
                }),
                Feed::Started(Run {
                    number: RunNumber(2),
                    ..
                }),
                Feed::Closed(Closing {
                    run: RunNumber(2),
                    statistics: None
                })
            ]
        ),
        "{delivered:?}"
    );
}

#[test]
fn a_failed_capture_lists_again_and_pauses_if_its_adapter_is_gone() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_opened(1));
    bench
        .capture
        .set_adapters(computer_adapters(HOME, IDLE, IDLE));
    let listings = bench.capture.listing_count();
    assert!(bench.has_captured(
        0,
        CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap(NpcapError::Said(
            Message::new("read error")
        ))))
    ));
    assert!(
        bench.has_settled(|capturing| matches!(capturing.state(), CaptureState::Paused { .. }))
    );
    assert_eq!(bench.capture.listing_count(), listings + 1);
}

#[test]
fn a_reader_never_sees_a_failure_that_listing_again_turns_into_a_pause() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_opened(1));
    let reader = bench.handle.view();
    let read = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&read);
    bench
        .capture
        .set_adapters(computer_adapters(HOME, IDLE, IDLE));
    bench.capture.probe_listings(move || {
        let state = reader.read(|capturing| capturing.state().clone());
        seen.lock().recovered().push(state);
    });
    assert!(bench.has_captured(
        0,
        CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap(NpcapError::Said(
            Message::new("read error")
        ))))
    ));
    assert!(
        bench.has_settled(|capturing| matches!(capturing.state(), CaptureState::Paused { .. }))
    );
    let read = read.lock().recovered().clone();
    assert!(
        matches!(read.as_slice(), [CaptureState::Capturing { .. }]),
        "{read:?}"
    );
}

fn subscribed(bench: &Bench) -> std::sync::mpsc::Receiver<Feed> {
    let (feed, heard) = std::sync::mpsc::channel();
    assert!(
        bench
            .handle
            .has_subscribed(Subscription::Feed(Sink::new(move |item| {
                feed.send(item).is_ok()
            })))
    );
    heard
}

#[test]
fn the_same_hotspot_loss_announces_the_same_in_either_order() {
    let mut feeds = Vec::new();
    for is_failure_first in [false, true] {
        let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
        let heard = subscribed(&bench);
        assert!(bench.handle.has_sent(Command::start()));
        assert!(bench.has_opened(1));
        if is_failure_first {
            assert!(bench.has_captured(
                0,
                CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap(NpcapError::Said(
                    Message::new("read error")
                ))))
            ));
            assert!(
                bench.has_settled(|capturing| matches!(
                    capturing.state(),
                    CaptureState::Failed { .. }
                ))
            );
            bench.change_addresses(computer_adapters(HOME, IDLE, IDLE));
        } else {
            bench.change_addresses(computer_adapters(HOME, IDLE, IDLE));
        }
        assert!(
            bench.has_settled(|capturing| matches!(capturing.state(), CaptureState::Paused { .. }))
        );
        feeds.push(
            (0_i32..2_i32)
                .filter_map(|_| heard.recv_timeout(PATIENCE).ok())
                .collect::<Vec<_>>(),
        );
    }
    assert_eq!(feeds.first(), feeds.last());
    assert!(
        matches!(
            feeds.first().map(Vec::as_slice),
            Some([
                Feed::Started(_),
                Feed::Paused(Closing {
                    run: RunNumber(1),
                    statistics: None
                })
            ])
        ),
        "{feeds:?}"
    );
}

#[test]
fn a_failure_that_moves_to_another_adapter_announces_paused_then_resumed_in_either_order() {
    let statistics = Statistics {
        received: 5,
        dropped: 1,
    };
    let mut feeds = Vec::new();
    for is_failure_first in [false, true] {
        let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
        let heard = subscribed(&bench);
        assert!(bench.handle.has_sent(Command::start()));
        assert!(bench.has_opened(1));
        assert!(bench.has_captured(0, CaptureEvent::Statistics(statistics)));
        assert!(bench.has_settled(|capturing| matches!(
            capturing.state(),
            CaptureState::Capturing {
                statistics: Some(latest),
                ..
            } if *latest == statistics
        )));
        if is_failure_first {
            assert!(bench.has_captured(
                0,
                CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap(NpcapError::Said(
                    Message::new("read error")
                ))))
            ));
            assert!(
                bench.has_settled(|capturing| matches!(
                    capturing.state(),
                    CaptureState::Failed { .. }
                ))
            );
            bench.change_addresses(computer_adapters(HOME, IDLE, SHARED));
        } else {
            bench
                .capture
                .set_adapters(computer_adapters(HOME, IDLE, SHARED));
            assert!(bench.has_captured(
                0,
                CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap(NpcapError::Said(
                    Message::new("read error")
                ))))
            ));
        }
        assert!(bench.has_opened(2));
        assert!(bench.has_settled(|capturing| {
            matches!(capturing.state(), CaptureState::Capturing { .. })
        }));
        feeds.push(
            (0_i32..3_i32)
                .filter_map(|_| heard.recv_timeout(PATIENCE).ok())
                .collect::<Vec<_>>(),
        );
    }
    assert_eq!(feeds.first(), feeds.last());
    assert!(
        matches!(
            feeds.first().map(Vec::as_slice),
            Some([
                Feed::Started(Run {
                    number: RunNumber(1),
                    ..
                }),
                Feed::Paused(Closing {
                    run: RunNumber(1),
                    statistics: Some(latest)
                }),
                Feed::Resumed(Run {
                    number: RunNumber(2),
                    ..
                })
            ]) if *latest == statistics
        ),
        "{feeds:?}"
    );
}

#[test]
fn a_broken_npcap_hides_the_adapters_found_before() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    assert!(bench.has_settled(|capturing| matches!(capturing.source(), Source::Found(_))));
    bench.capture.change_detection(Err(NpcapProblem::Broken));
    assert!(bench.handle.has_sent(Command::CheckNpcap));
    assert!(bench.has_settled(|capturing| capturing.npcap() == Some(Err(NpcapProblem::Broken))));
    assert_eq!(bench.handle.read(Capturing::source), Source::Unchecked);
    assert!(
        bench
            .handle
            .read(|capturing| capturing.adapters().is_empty())
    );
}

#[test]
fn a_subscriber_that_joins_mid_run_hears_which_run_it_joined() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_opened(1));
    let heard = subscribed(&bench);
    assert!(matches!(
        heard.recv_timeout(PATIENCE),
        Ok(Feed::Resumed(Run {
            number: RunNumber(1),
            ..
        }))
    ));
}

#[test]
fn stops_listing_adapters_once_npcap_breaks() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_opened(1));
    bench.capture.change_detection(Err(NpcapProblem::Broken));
    assert!(bench.handle.has_sent(Command::CheckNpcap));
    assert!(bench.has_settled(|capturing| capturing.npcap() == Some(Err(NpcapProblem::Broken))));
    let listings = bench.capture.listing_count();
    bench.change_addresses(computer_adapters(HOME, IDLE, IDLE));
    assert!(bench.has_captured(
        0,
        CaptureEvent::Ended(CaptureEnd::Failed(CaptureFailure::Npcap(NpcapError::Said(
            Message::new("read error")
        ))))
    ));
    assert!(
        bench.has_settled(|capturing| matches!(capturing.state(), CaptureState::Failed { .. }))
    );
    assert_eq!(bench.capture.listing_count(), listings);
}

#[test]
fn opens_the_adapter_you_choose() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    assert!(bench.handle.has_sent(Command::Choose(named(WIFI))));
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_opened(1));
    assert_eq!(
        bench
            .capture
            .opened_adapters()
            .first()
            .map(|adapter| adapter.name.clone()),
        Some(WIFI.to_owned())
    );
}

#[test]
fn a_later_history_sink_takes_the_feed_from_the_one_before() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    let (first_feed, first) = std::sync::mpsc::channel();
    assert!(bench.handle.has_subscribed(Subscription::History(Sink::new(
        move |items: Vec<Feed>| { items.into_iter().all(|item| first_feed.send(item).is_ok()) }
    ))));
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_opened(1));
    assert!(bench.has_captured(0, datagram(Direction::Sent)));
    assert!(bench.has_settled(|capturing| capturing.peers().count() == 1));
    assert!(matches!(first.recv_timeout(PATIENCE), Ok(Feed::Started(_))));
    assert!(matches!(
        first.recv_timeout(PATIENCE),
        Ok(Feed::Datagram(Datagram { .. }))
    ));
    let (second_feed, second) = std::sync::mpsc::channel();
    assert!(bench.handle.has_subscribed(Subscription::History(Sink::new(
        move |items: Vec<Feed>| { items.into_iter().all(|item| second_feed.send(item).is_ok()) }
    ))));
    assert!(matches!(
        second.recv_timeout(PATIENCE),
        Ok(Feed::Resumed(Run {
            number: RunNumber(1),
            ..
        }))
    ));
    assert!(bench.has_captured(0, datagram(Direction::Received)));
    assert!(matches!(
        second.recv_timeout(PATIENCE),
        Ok(Feed::Datagram(Datagram { .. }))
    ));
    assert_eq!(
        first.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Disconnected)
    );
}

#[test]
fn datagrams_that_wait_together_reach_the_history_in_one_letter() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    let (letters, heard) = std::sync::mpsc::channel();
    assert!(bench.handle.has_subscribed(Subscription::History(Sink::new(
        move |feeds: Vec<Feed>| { letters.send(feeds).is_ok() }
    ))));
    let (entered, entering) = std::sync::mpsc::channel();
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    let is_holding = std::sync::atomic::AtomicBool::new(true);
    assert!(
        bench
            .handle
            .has_subscribed(Subscription::Feed(Sink::new(move |feed| {
                if matches!(feed, Feed::Datagram(_))
                    && is_holding.swap(false, std::sync::atomic::Ordering::AcqRel)
                {
                    entered.send(()).unwrap_or_default();
                    gate.lock()
                        .recovered()
                        .recv_timeout(PATIENCE)
                        .unwrap_or_default();
                }
                true
            })))
    );
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_opened(1));
    assert!(matches!(
        heard.recv_timeout(PATIENCE).as_deref(),
        Ok([Feed::Started(_)])
    ));
    assert!(bench.has_captured(0, datagram(Direction::Sent)));
    assert_eq!(entering.recv_timeout(PATIENCE), Ok(()));
    for _ in 0..super::HISTORY_BATCH {
        assert!(bench.has_captured(0, datagram(Direction::Received)));
    }
    assert_eq!(release.send(()), Ok(()));
    let delivered_letters: Vec<Vec<Feed>> = (0_i32..2_i32)
        .map_while(|_| heard.recv_timeout(PATIENCE).ok())
        .collect();
    assert_eq!(
        delivered_letters.iter().map(Vec::len).collect::<Vec<_>>(),
        vec![super::HISTORY_BATCH, 1]
    );
    assert!(
        delivered_letters
            .iter()
            .flatten()
            .all(|feed| matches!(feed, Feed::Datagram(_)))
    );
    assert_eq!(heard.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty));
}

#[test]
fn a_run_sink_hears_each_run_but_no_datagram() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    let (feed, heard) = std::sync::mpsc::channel();
    assert!(
        bench
            .handle
            .has_subscribed(Subscription::Runs(Sink::new(move |item| {
                feed.send(item).is_ok()
            })))
    );
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_opened(1));
    assert!(matches!(heard.recv_timeout(PATIENCE), Ok(Feed::Started(_))));
    assert!(bench.has_captured(0, datagram(Direction::Sent)));
    assert!(bench.has_settled(|capturing| capturing.peers().count() == 1));
    assert_eq!(heard.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty));
    assert!(bench.handle.has_sent(Command::Stop));
    assert!(matches!(heard.recv_timeout(PATIENCE), Ok(Feed::Closed(_))));
    assert_eq!(heard.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty));
}

struct Held {
    heard: std::sync::mpsc::Sender<Feed>,
    gate: std::sync::mpsc::Receiver<()>,
    is_blocked: bool,
}

impl Service for Held {
    type Command = ();
    type Event = Feed;
    type State = ();

    const THREAD: &str = "held";

    fn command(&mut self, (): (), _now: Moment) {}

    fn event(&mut self, feed: Feed, _now: Moment) {
        if self.is_blocked {
            self.is_blocked = false;
            self.gate.recv_timeout(PATIENCE).unwrap_or_default();
        }
        drop(self.heard.send(feed));
    }
}

fn feed_datagram() -> Feed {
    match datagram(Direction::Sent) {
        CaptureEvent::Datagram(packet) => Feed::Datagram(packet),
        CaptureEvent::Unread(_)
        | CaptureEvent::Arp(_)
        | CaptureEvent::Syn(_)
        | CaptureEvent::Statistics(_)
        | CaptureEvent::Idle
        | CaptureEvent::Ended(_) => panic!("the fixture gives a datagram"),
    }
}

#[test]
fn a_full_feed_queue_still_hears_a_pause() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    let (sink_sender, sink_receiver) = std::sync::mpsc::channel();
    let (feeds, heard) = std::sync::mpsc::channel();
    let (release, gate) = std::sync::mpsc::channel();
    let held_changes = Changes::default();
    let held = start((), &held_changes, move |_, mailbox: Mailbox<Held>| {
        let sink = mailbox.sink_reserving_room(|feed| feed, Feed::is_run_letter);
        drop(sink_sender.send(sink));
        Held {
            heard: feeds,
            gate,
            is_blocked: true,
        }
    })
    .expect("the held service starts");
    let sink = sink_receiver.recv_timeout(PATIENCE).expect("the feed sink");
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_opened(1));
    assert!(
        bench
            .handle
            .has_subscribed(Subscription::Feed(sink.clone()))
    );
    let ceiling = u32::try_from(MAILBOX_CEILING).expect("the ceiling fits a u32");
    for _ in 0..=ceiling {
        if held.left_behind() > 0 {
            break;
        }
        assert!(sink.has_delivered(feed_datagram()));
    }
    assert!(held.left_behind() > 0, "the datagrams fill the queue");
    let left_behind = held.left_behind();
    let (reply, answers) = Reply::channel(PauseAnswer::Stopped);
    assert!(bench.handle.has_sent(Command::Pause(reply)));
    assert_eq!(
        answers.recv_timeout(PATIENCE),
        Ok(PauseAnswer::Paused(RunNumber(1)))
    );
    assert_eq!(release.send(()), Ok(()));
    let mut has_heard_pause = false;
    while let Ok(feed) = heard.recv_timeout(PATIENCE) {
        if matches!(
            feed,
            Feed::Paused(Closing {
                run: RunNumber(1),
                statistics: None
            })
        ) {
            has_heard_pause = true;
            break;
        }
    }
    assert_eq!(
        held.left_behind(),
        left_behind,
        "the pause is not left behind"
    );
    assert!(
        has_heard_pause,
        "the pause arrives after the held service drains"
    );
}

#[test]
fn a_dead_feed_sink_stops_hearing_the_feed() {
    let bench = Bench::start(working(computer_adapters(HOME, SHARED, IDLE)));
    let live = subscribed(&bench);
    let visits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = Arc::clone(&visits);
    assert!(
        bench
            .handle
            .has_subscribed(Subscription::Feed(Sink::new(move |_| {
                counter.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                false
            })))
    );
    assert!(bench.handle.has_sent(Command::start()));
    assert!(bench.has_opened(1));
    assert!(matches!(
        live.recv_timeout(PATIENCE),
        Ok(Feed::Started(Run {
            number: RunNumber(1),
            ..
        }))
    ));
    assert!(bench.handle.has_flushed());
    assert_eq!(visits.load(std::sync::atomic::Ordering::Acquire), 1);
    assert!(bench.has_captured(0, datagram(Direction::Sent)));
    assert!(matches!(
        live.recv_timeout(PATIENCE),
        Ok(Feed::Datagram(Datagram { .. }))
    ));
    assert_eq!(visits.load(std::sync::atomic::Ordering::Acquire), 1);
}

#[cfg(windows)]
mod snapshot_benchmark {
    use std::hint::black_box;
    use std::marker::PhantomData;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    use super::{
        Capturing, Direction, HOME, IDLE, PATIENCE, PEER_LIMIT, RunNumber, SHARED,
        computer_adapters, from, ready,
    };
    use crate::peers::Admission;
    use crate::service::{Changes, Moment, Publisher, Service, View, start};

    struct Quiet<T>(PhantomData<T>);

    impl<T: Clone + Send + Sync + 'static> Service for Quiet<T> {
        type Command = ();
        type Event = ();
        type State = T;

        const THREAD: &str = "quiet";

        fn command(&mut self, (): (), _: Moment) {}

        fn event(&mut self, (): (), _: Moment) {}
    }

    fn publishing(initial: Capturing) -> (Publisher<Capturing>, View<Capturing>) {
        let changes = Changes::default();
        let (sender, receiver) = mpsc::channel();
        let handle = start(initial, &changes, move |publisher, _mailbox| {
            drop(sender.send(publisher));
            Quiet(PhantomData)
        })
        .expect("the quiet service starts");
        let publisher = receiver
            .recv_timeout(PATIENCE)
            .expect("the publisher arrives");
        let view = handle.view();
        handle.stop().expect("the quiet service stops");
        (publisher, view)
    }

    #[test]
    #[ignore = "a measurement of a snapshot read over a full peer table, run by hand on Windows with --ignored --nocapture"]
    #[expect(clippy::print_stdout, reason = "the test reports by printing")]
    fn measures_a_snapshot_read_while_packets_arrive() {
        const UPDATES: usize = 200_000;
        let player = Ipv4Addr::from(0x5100_0000_u32);
        let mut capturing = ready(computer_adapters(HOME, SHARED, IDLE));
        capturing.start();
        for host in 0..PEER_LIMIT {
            let address = Ipv4Addr::from(
                0x5100_0000_u32 + u32::try_from(host).expect("the limit fits an address"),
            );
            assert!(matches!(
                capturing.captured(RunNumber(1), &from(address, Direction::Sent)),
                Some(Admission::Kept { .. })
            ));
        }
        assert_eq!(capturing.peers().count(), PEER_LIMIT);

        let copy_started = Instant::now();
        let copy = capturing.clone();
        let copy_time = copy_started.elapsed();
        black_box(&copy);
        drop(copy);

        let (mut publisher, view) = publishing(capturing);
        let read_started = Instant::now();
        let read_peers = view.read(|state| state.peers().iter().count());
        let read_time = read_started.elapsed();
        black_box(read_peers);
        let alone_started = Instant::now();
        for _ in 0..UPDATES {
            publisher.update(|state| {
                let _ignored = state.captured(RunNumber(1), &from(player, Direction::Sent));
            });
        }
        let alone = alone_started.elapsed();

        let is_done = Arc::new(AtomicBool::new(false));
        let finished = Arc::clone(&is_done);
        let (begins, is_beginning) = mpsc::channel();
        let reader = thread::spawn(move || {
            let mut reads = 0usize;
            let mut copied = 0usize;
            let mut announced = false;
            while !finished.load(Ordering::Acquire) {
                copied += view.read(|state| {
                    if !announced {
                        announced = true;
                        begins.send(()).unwrap_or_default();
                    }
                    state.peers().iter().count()
                });
                reads += 1;
            }
            (reads, copied)
        });
        is_beginning
            .recv_timeout(PATIENCE)
            .expect("the reader holds the table");
        let shared_started = Instant::now();
        for _ in 0..UPDATES {
            publisher.update(|state| {
                let _ignored = state.captured(RunNumber(1), &from(player, Direction::Sent));
            });
        }
        let shared = shared_started.elapsed();
        is_done.store(true, Ordering::Release);
        let (reads, copied) = reader.join().expect("the reader ends");

        let updates = u32::try_from(UPDATES).expect("the count fits");
        let milliseconds = |duration: Duration| duration.as_secs_f64() * 1_000.0_f64;
        println!(
            "snapshot benchmark: {PEER_LIMIT} peers, one copy {:.4} ms, one snapshot read {:.4} ms, {UPDATES} updates alone {:.4} ms ({:.4} ms each), {UPDATES} updates with a reader taking {reads} snapshots {:.4} ms ({:.4} ms each), {copied} peers copied",
            milliseconds(copy_time),
            milliseconds(read_time),
            milliseconds(alone),
            milliseconds(alone / updates),
            milliseconds(shared),
            milliseconds(shared / updates)
        );
        assert_eq!(reads * PEER_LIMIT, copied);
        assert_eq!(
            publisher.read(|state| state
                .peers()
                .get(player.into())
                .map(|peer| peer.flow.sent.packets)),
            Some(1 + 2 * u64::try_from(UPDATES).expect("the count fits"))
        );
        assert_eq!(publisher.read(|state| state.peers().count()), PEER_LIMIT);
    }
}
