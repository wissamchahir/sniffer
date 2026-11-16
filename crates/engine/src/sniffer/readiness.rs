#[cfg(any(test, feature = "testing"))]
use std::cell::RefCell;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::adapter::Choice;
use crate::http::HttpsAddress;
use crate::lookups::{Answers, Lookups};
use crate::service::{Cause, Handle, Service, Stopped};
use crate::storage::Problem;

pub const CAPTURE_PATIENCE: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Need {
    Started(Option<Choice>),
    Settled(Option<Choice>),
    Failed,
    Notebook,
    Lists,
    Refreshed,
    Tried { key: String, from: HttpsAddress },
    Addresses(Vec<IpAddr>),
}

impl Need {
    pub(super) fn rank(&self) -> u8 {
        match self {
            Self::Started(_) => 0,
            Self::Settled(_) => 1,
            Self::Failed => 2,
            Self::Notebook => 3,
            Self::Lists => 4,
            Self::Refreshed => 5,
            Self::Tried { .. } => 6,
            Self::Addresses(_) => 7,
        }
    }

    pub(super) fn is_capture(&self) -> bool {
        matches!(self, Self::Started(_) | Self::Settled(_))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Why {
    Service(Stopped),
    Notebook(Problem),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Readiness {
    Ready,
    Stopped(Why),
    Late(Need),
    Interrupted,
}

pub(super) enum Check {
    Met,
    Waiting,
    Stopped(Why),
}

#[cfg(any(test, feature = "testing"))]
thread_local! {
    static WAITING_FOR: RefCell<Option<Need>> = const { RefCell::new(None) };
}

#[cfg(any(test, feature = "testing"))]
pub(super) struct Waiting(Option<Need>);

#[cfg(any(test, feature = "testing"))]
impl Waiting {
    pub(super) fn on(need: &Need) -> Self {
        Self(WAITING_FOR.with(|waiting| waiting.replace(Some(need.clone()))))
    }
}

#[cfg(any(test, feature = "testing"))]
impl Drop for Waiting {
    fn drop(&mut self) {
        let earlier = self.0.take();
        WAITING_FOR.with(|waiting| waiting.replace(earlier));
    }
}

#[cfg(not(any(test, feature = "testing")))]
pub(super) struct Waiting;

#[cfg(not(any(test, feature = "testing")))]
impl Waiting {
    pub(super) fn on(_need: &Need) -> Self {
        Self
    }
}

pub(super) struct Wait<'need> {
    pub(super) need: &'need Need,
    pub(super) deadline: Option<Instant>,
    pub(super) is_interrupted: &'need dyn Fn() -> bool,
}

#[cfg(any(test, feature = "testing"))]
#[must_use]
pub fn waiting_for() -> Option<Need> {
    WAITING_FOR.with(|waiting| waiting.borrow().clone())
}

pub(super) fn has_caught_up<S>(
    service: &Handle<S>,
    seen: impl Fn(&S::State) -> u64,
    sent: u64,
) -> bool
where
    S: Service,
{
    service.read(seen).saturating_add(service.left_behind()) >= sent
}

pub(super) fn check_of<S>(service: &Handle<S>, is_met: impl FnOnce(&S::State) -> bool) -> Check
where
    S: Service,
{
    ended(service).unwrap_or_else(|| met(service.read(is_met)))
}

pub(super) fn met(is_met: bool) -> Check {
    if is_met { Check::Met } else { Check::Waiting }
}

pub(super) fn ended<S>(service: &Handle<S>) -> Option<Check>
where
    S: Service,
{
    (!service.is_running()).then(|| {
        let unsaid = Stopped {
            thread: S::THREAD.to_owned(),
            cause: Cause::Unsaid,
            order: u64::MAX,
        };
        Check::Stopped(Why::Service(service.died().unwrap_or(unsaid)))
    })
}

pub(super) fn is_looked_up(lookups: &Lookups, addresses: &[IpAddr]) -> bool {
    addresses.iter().all(|address| {
        lookups
            .answers(*address)
            .as_ref()
            .is_some_and(Answers::is_settled)
    })
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::slice;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::{self, Receiver};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::{CAPTURE_PATIENCE, Need, Readiness, Why, waiting_for};
    use crate::adapter::{AdapterId, Choice};
    use crate::capture::Observation;
    use crate::capturing::{CaptureState, Capturing, Command, Source};
    use crate::datagram::Datagram;
    use crate::folders::FolderError;
    use crate::line::{Pinger, Reply};
    use crate::lock::Recovered as _;
    use crate::message::Message;
    use crate::service::Cause;
    use crate::session::numbers::tests::REPORT;
    use crate::session::{EveryAddressUnlisted, Numbers, Session};
    use crate::sniffer::Sniffer;
    use crate::storage::Problem;
    use crate::test_support;
    use crate::test_support::{
        GOOGLE, ManualClock, Opening, TestCapture, TestEngine, reply_after, wi_fi,
    };

    const STEADY_DELAY: Duration = Duration::from_millis(14);

    #[derive(Debug)]
    struct HeldPinger(Mutex<Receiver<()>>);

    impl Pinger for HeldPinger {
        fn echo(&self, target: IpAddr, _timeout: Duration, _hop_limit: Option<u8>) -> Reply {
            self.0.lock().recovered().recv().unwrap_or_default();
            reply_after(target, Some(STEADY_DELAY))
        }
    }

    fn is_never_interrupted() -> bool {
        false
    }

    fn one_pc() -> TestCapture {
        TestCapture::with(
            vec![wi_fi()],
            Opening::Delivers(vec![Observation::Datagram(Datagram::sample(GOOGLE.into()))]),
        )
    }

    fn gated_pc() -> (mpsc::Sender<()>, TestCapture) {
        let (release, gate) = mpsc::channel();
        let computer = TestCapture {
            gate: Some(Arc::new(Mutex::new(gate))),
            ..one_pc()
        };
        (release, computer)
    }

    fn engine(capture: TestCapture) -> Sniffer {
        stepped(capture, &ManualClock::default())
    }

    fn stepped(capture: TestCapture, clock: &ManualClock) -> Sniffer {
        TestEngine::default()
            .capturing(capture)
            .on(clock)
            .build()
            .expect("the services start")
    }

    #[test]
    fn meets_a_need_already_met_without_waiting_for_a_ring() {
        let clock = ManualClock::default();
        let sniffer = stepped(one_pc(), &clock);
        let is_interrupted = || true;
        assert_eq!(
            sniffer.ready(&[Need::Addresses(Vec::new())], None, &is_interrupted),
            Readiness::Ready
        );
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn answers_late_with_the_first_need_in_its_own_order_whatever_order_it_is_named_in() {
        let clock = ManualClock::default();
        let (release, computer) = gated_pc();
        let sniffer = stepped(computer, &clock);
        let deadline = clock.now().instant;
        assert_eq!(
            sniffer.ready(
                &[
                    Need::Addresses(Vec::new()),
                    Need::Lists,
                    Need::Settled(None)
                ],
                Some(deadline),
                &is_never_interrupted
            ),
            Readiness::Late(Need::Settled(None))
        );
        release.send(()).unwrap_or_default();
        drop(release);
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn gives_a_capture_need_the_capture_patience_when_no_deadline_is_named() {
        let clock = ManualClock::default();
        let (release, computer) = gated_pc();
        let sniffer = stepped(computer, &clock);
        let looks = AtomicUsize::new(0);
        let step = || match looks.fetch_add(1, Ordering::SeqCst) {
            0 => {
                clock.advance(
                    CAPTURE_PATIENCE
                        .checked_sub(Duration::from_nanos(1))
                        .unwrap(),
                );
                false
            }
            1 => {
                clock.advance(Duration::from_nanos(1));
                false
            }
            _ => true,
        };
        assert_eq!(
            sniffer.ready(&[Need::Settled(None)], None, &step),
            Readiness::Late(Need::Settled(None))
        );
        assert_eq!(looks.load(Ordering::SeqCst), 2);
        release.send(()).unwrap_or_default();
        drop(release);
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn waits_for_the_line_to_echo_the_run_before_the_capture_counts_as_settled() {
        let (release, held) = mpsc::channel();
        let sniffer = TestEngine::default()
            .capturing(one_pc())
            .pinging(HeldPinger(Mutex::new(held)))
            .build()
            .expect("the services start");
        assert_eq!(
            sniffer.ready(
                &[Need::Started(Some(Choice::Automatic))],
                None,
                &is_never_interrupted
            ),
            Readiness::Ready
        );
        assert!(test_support::until(&sniffer.changes, || sniffer
            .capture
            .read(Capturing::is_settled)));
        assert_eq!(
            sniffer.ready(
                &[Need::Settled(None)],
                Some(sniffer.changes.now().instant),
                &is_never_interrupted
            ),
            Readiness::Late(Need::Settled(None)),
            "the capture counted as settled before the line echoed its run"
        );
        drop(release);
        assert_eq!(
            sniffer.ready(&[Need::Settled(None)], None, &is_never_interrupted),
            Readiness::Ready
        );
        assert_eq!(
            sniffer
                .line
                .read(|line| (line.sent, line.delay.map(|delay| delay.last))),
            (1, Some(STEADY_DELAY))
        );
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn waits_for_the_session_to_see_every_feed_the_capture_sent() {
        let numbers = Numbers::read(REPORT).expect("the report reads");
        let sniffer = TestEngine::default()
            .capturing(one_pc())
            .with_session(numbers, EveryAddressUnlisted)
            .build()
            .expect("the services start");
        assert_eq!(
            sniffer.ready(
                &[Need::Started(None), Need::Settled(None)],
                None,
                &is_never_interrupted
            ),
            Readiness::Ready
        );
        assert!(test_support::until(&sniffer.changes, || {
            sniffer.capture().peer_count == 1
        }));
        assert_eq!(
            sniffer.ready(&[Need::Settled(None)], None, &is_never_interrupted),
            Readiness::Ready
        );
        let sent = sniffer.capture.read(Capturing::feeds_sent);
        assert_eq!(sent, 2);
        let session = sniffer.session.as_ref().expect("a session");
        assert_eq!(
            session
                .read(Session::feeds_seen)
                .saturating_add(session.left_behind()),
            sent
        );
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn answers_with_why_when_the_service_a_need_waits_on_stops() {
        let sniffer = engine(TestCapture::with(vec![wi_fi()], Opening::Panics));
        let readiness = sniffer.ready(
            &[Need::Started(Some(Choice::Automatic))],
            None,
            &is_never_interrupted,
        );
        assert!(
            matches!(
                &readiness,
                Readiness::Stopped(Why::Service(stopped))
                    if stopped.thread == "capturing"
                        && stopped.cause == Cause::Said(Message::new("the capture can't open"))
            ),
            "{readiness:?}"
        );
        assert_eq!(
            sniffer.ready(&[Need::Settled(None)], None, &is_never_interrupted),
            readiness,
            "a need on a service that already stopped answers the same"
        );
        drop(sniffer.stop());
    }

    #[test]
    fn answers_with_the_notebook_problem_when_the_notebook_cannot_be_read() {
        let sniffer = TestEngine::default()
            .capturing(one_pc())
            .with_folders(Err(FolderError::Windows(Message::new(
                "Windows named no folder",
            ))))
            .build()
            .expect("the services start");
        assert_eq!(
            sniffer.ready(&[Need::Notebook], None, &is_never_interrupted),
            Readiness::Stopped(Why::Notebook(Problem::NoFolders(FolderError::Windows(
                Message::new("Windows named no folder")
            ))))
        );
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn stops_when_the_caller_is_interrupted_after_it_began() {
        let (release, computer) = gated_pc();
        let sniffer = engine(computer);
        sniffer.doorbell().ring();
        let calls = AtomicUsize::new(0);
        let is_interrupted = || calls.fetch_add(1, Ordering::Relaxed) > 0;
        assert_eq!(
            sniffer.ready(&[Need::Settled(None)], None, &is_interrupted),
            Readiness::Interrupted
        );
        release.send(()).unwrap_or_default();
        drop(release);
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn names_the_need_it_waits_for_to_an_interrupt_check_on_its_thread() {
        let (release, computer) = gated_pc();
        let sniffer = engine(computer);
        let seen = Mutex::new(Vec::new());
        let is_interrupted = || {
            seen.lock().recovered().push(waiting_for());
            true
        };
        assert_eq!(waiting_for(), None);
        assert_eq!(
            sniffer.ready(
                &[Need::Notebook, Need::Settled(None)],
                None,
                &is_interrupted
            ),
            Readiness::Interrupted
        );
        assert_eq!(*seen.lock().recovered(), vec![Some(Need::Settled(None))]);
        assert_eq!(waiting_for(), None);
        release.send(()).unwrap_or_default();
        drop(release);
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn waits_for_the_capture_it_asked_for_before_it_answers() {
        let (release, gate) = mpsc::channel();
        let sniffer = stepped(
            TestCapture {
                gate: Some(Arc::new(Mutex::new(gate))),
                ..TestCapture::with(vec![wi_fi()], Opening::Delivers(Vec::new()))
            },
            &ManualClock::stepped_by_waits(),
        );
        let missing = Choice::Chosen(AdapterId::of("{00000000-0000-0000-0000-000000000000}"));
        assert!(sniffer.capture.has_sent(Command::Choose(missing.clone())));
        assert!(sniffer.capture.has_sent(Command::CheckNpcap));
        release.send(()).expect("the first Npcap check continues");
        assert!(test_support::until(&sniffer, || {
            let capture = sniffer.capture();
            capture.choice == missing && !matches!(capture.source, Source::Unchecked)
        }));
        sniffer.doorbell().ring();
        let asked = Need::Started(Some(Choice::Automatic));
        let release_slot = Mutex::new(Some(release));
        let released_when_waiting = || {
            if waiting_for().as_ref() == Some(&asked)
                && let Some(taken_release) = release_slot.lock().expect("the release").take()
            {
                taken_release
                    .send(())
                    .expect("the second Npcap check continues");
            }
            false
        };
        assert_eq!(
            sniffer.ready(slice::from_ref(&asked), None, &released_when_waiting),
            Readiness::Ready
        );
        assert_eq!(
            release_slot.lock().expect("the release").as_ref().map(drop),
            None,
            "the start was waiting when the second Npcap check was released"
        );
        assert!(matches!(
            sniffer.capture().state,
            CaptureState::Capturing { .. }
        ));
        assert_eq!(sniffer.stop(), Ok(()));
    }
}
