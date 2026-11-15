#[cfg(any(test, feature = "test-support"))]
use std::cell::RefCell;
use std::net::IpAddr;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use super::{Sniffer, wait_for_answer};
use crate::adapter::Choice;
use crate::capture::STATISTICS_INTERVAL;
use crate::capturing::{Capturing, Command, StartAnswer, StartRefusal};
use crate::http::HttpsAddress;
use crate::lists::{Lists, TrialAnswer};
use crate::lookups::{self, Answers, LookUpAnswer, LookUpRefusal, Lookups};
use crate::service::{Cause, Handle, Reply, Service, Stopped, Waited};
use crate::session::Session;
use crate::storage::{Problem, Stored};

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
    fn rank(&self) -> u8 {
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

    fn is_capture(&self) -> bool {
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

enum Check {
    Met,
    Waiting,
    Stopped(Why),
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static WAITING_FOR: RefCell<Option<Need>> = const { RefCell::new(None) };
}

#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn waiting_for() -> Option<Need> {
    WAITING_FOR.with(|waiting| waiting.borrow().clone())
}

#[cfg(any(test, feature = "test-support"))]
struct Waiting(Option<Need>);

#[cfg(any(test, feature = "test-support"))]
impl Waiting {
    fn on(need: &Need) -> Self {
        Self(WAITING_FOR.with(|waiting| waiting.replace(Some(need.clone()))))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for Waiting {
    fn drop(&mut self) {
        let earlier = self.0.take();
        WAITING_FOR.with(|waiting| waiting.replace(earlier));
    }
}

#[cfg(not(any(test, feature = "test-support")))]
struct Waiting;

#[cfg(not(any(test, feature = "test-support")))]
impl Waiting {
    fn on(_need: &Need) -> Self {
        Self
    }
}

struct Wait<'a> {
    need: &'a Need,
    deadline: Option<Instant>,
    is_interrupted: &'a dyn Fn() -> bool,
}

impl Sniffer {
    #[must_use]
    pub fn ready(
        &self,
        needs: &[Need],
        deadline: Option<Instant>,
        is_interrupted: &dyn Fn() -> bool,
    ) -> Readiness {
        let mut ordered: Vec<&Need> = needs.iter().collect();
        ordered.sort_by_key(|need| need.rank());
        ordered
            .into_iter()
            .map(|need| {
                let _waiting = Waiting::on(need);
                self.meet(&Wait {
                    need,
                    deadline: self.bound(need, deadline),
                    is_interrupted,
                })
            })
            .find(|readiness| *readiness != Readiness::Ready)
            .unwrap_or(Readiness::Ready)
    }

    fn bound(&self, need: &Need, deadline: Option<Instant>) -> Option<Instant> {
        if !need.is_capture() {
            return deadline;
        }
        let patience = self
            .changes
            .clock()
            .now()
            .instant
            .checked_add(CAPTURE_PATIENCE);
        match (deadline, patience) {
            (Some(deadline), Some(patience)) => Some(deadline.min(patience)),
            (deadline, patience) => deadline.or(patience),
        }
    }

    fn meet(&self, wait: &Wait<'_>) -> Readiness {
        match wait.need {
            Need::Started(choice) => self.start(choice.as_ref(), wait),
            Need::Settled(choice) => self.until(wait, || self.settled(choice.as_ref())),
            Need::Failed => self.until(wait, || {
                ended(&self.capture).unwrap_or_else(|| {
                    met(self
                        .capture
                        .read(|capturing| capturing.state().failure().is_some()))
                })
            }),
            Need::Notebook => self.storage.read(Stored::readable).map_or_else(
                |problem| Readiness::Stopped(Why::Notebook(problem)),
                |()| Readiness::Ready,
            ),
            Need::Lists => self.until(wait, || self.lists_are(Lists::is_loaded)),
            Need::Refreshed => self.until(wait, || self.lists_are(Lists::is_idle)),
            Need::Tried { key, from } => self.try_list(key, from, wait),
            Need::Addresses(addresses) => self.look_up(addresses, wait),
        }
    }

    fn start(&self, choice: Option<&Choice>, wait: &Wait<'_>) -> Readiness {
        if let Some(choice) = choice {
            self.capture.has_sent(Command::Choose(choice.clone()));
        }
        let (reply, answer) = Reply::channel(StartAnswer::Refused(StartRefusal::Stopped));
        self.capture.has_sent(Command::Start(reply));
        self.answer(&self.capture, &answer, wait, |answer| {
            matches!(answer, StartAnswer::Refused(StartRefusal::Stopped))
        })
        .map_or_else(|readiness| readiness, |_| Readiness::Ready)
    }

    fn try_list(&self, key: &str, from: &HttpsAddress, wait: &Wait<'_>) -> Readiness {
        let (reply, answer) = Reply::channel(TrialAnswer::Stopped);
        self.lists.has_sent(crate::lists::Command::Try {
            key: key.to_owned(),
            from: from.clone(),
            reply,
        });
        self.answer(&self.lists, &answer, wait, |answer| {
            matches!(answer, TrialAnswer::Stopped)
        })
        .map_or_else(|readiness| readiness, |_| Readiness::Ready)
    }

    fn look_up(&self, addresses: &[IpAddr], wait: &Wait<'_>) -> Readiness {
        let mut waiting = Vec::new();
        for address in addresses {
            let (reply, answer) = Reply::channel(LookUpAnswer::Refused(LookUpRefusal::Stopped));
            self.lookups
                .has_sent(lookups::Command::LookUp(*address, reply));
            let answered = self.answer(&self.lookups, &answer, wait, |answer| {
                matches!(answer, LookUpAnswer::Refused(LookUpRefusal::Stopped))
            });
            match answered {
                Ok(LookUpAnswer::Refused(LookUpRefusal::NotPublic)) => {}
                Ok(_) => waiting.push(*address),
                Err(readiness) => return readiness,
            }
        }
        self.until(wait, || {
            ended(&self.lookups).unwrap_or_else(|| {
                met(self.lookups.read(|lookups| is_looked_up(lookups, &waiting)))
            })
        })
    }

    fn answer<S: Service, T>(
        &self,
        service: &Handle<S>,
        answer: &Receiver<T>,
        wait: &Wait<'_>,
        is_stopped: impl Fn(&T) -> bool,
    ) -> Result<T, Readiness> {
        match wait_for_answer(
            answer,
            &self.changes.clock(),
            wait.deadline,
            wait.is_interrupted,
        ) {
            Waited::Ready(answer) if !is_stopped(&answer) => Ok(answer),
            Waited::Ready(_) | Waited::Stopped(_) => {
                Err(self.until(wait, || ended(service).unwrap_or(Check::Waiting)))
            }
            Waited::Late => Err(Readiness::Late(wait.need.clone())),
            Waited::Interrupted => Err(Readiness::Interrupted),
        }
    }

    fn settled(&self, choice: Option<&Choice>) -> Check {
        if let Some(stopped) = ended(&self.capture)
            .or_else(|| self.session.as_ref().and_then(ended))
            .or_else(|| ended(&self.line))
        {
            return stopped;
        }
        let (is_settled, feeds, runs) = self.capture.read(|capturing: &Capturing| {
            (
                capturing.is_settled() && choice.is_none_or(|choice| capturing.choice() == choice),
                capturing.feeds_sent(),
                capturing.runs_sent(),
            )
        });
        let has_session_drained = self.session.as_ref().is_none_or(|session| {
            session
                .read(Session::feeds_seen)
                .saturating_add(session.left_behind())
                >= feeds
        });
        let has_line_drained = self
            .line
            .read(super::super::line::LineState::runs_seen)
            .saturating_add(self.line.left_behind())
            >= runs;
        met(is_settled && has_session_drained && has_line_drained)
    }

    fn lists_are(&self, is_ready: impl Fn(&Lists) -> bool) -> Check {
        ended(&self.lists).unwrap_or_else(|| met(self.lists.read(is_ready)))
    }

    fn until(&self, wait: &Wait<'_>, check: impl Fn() -> Check) -> Readiness {
        loop {
            let check = check();
            if matches!(check, Check::Met) {
                return Readiness::Ready;
            }
            if (wait.is_interrupted)() {
                return Readiness::Interrupted;
            }
            if let Check::Stopped(why) = check {
                return Readiness::Stopped(why);
            }
            let now = self.changes.clock().now().instant;
            if wait.deadline.is_some_and(|deadline| now >= deadline) {
                return Readiness::Late(wait.need.clone());
            }
            match wait.deadline {
                Some(deadline) => self.changes.wait(
                    deadline
                        .saturating_duration_since(now)
                        .min(STATISTICS_INTERVAL),
                ),
                None => {
                    let _ = self.changes.has_woken_within(STATISTICS_INTERVAL);
                }
            }
        }
    }
}

fn met(is_met: bool) -> Check {
    if is_met { Check::Met } else { Check::Waiting }
}

fn ended<S: Service>(service: &Handle<S>) -> Option<Check> {
    (!service.is_running()).then(|| {
        let unsaid = Stopped {
            thread: S::THREAD.to_owned(),
            cause: Cause::Unsaid,
            order: u64::MAX,
        };
        Check::Stopped(Why::Service(service.died().unwrap_or(unsaid)))
    })
}

fn is_looked_up(lookups: &Lookups, addresses: &[IpAddr]) -> bool {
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
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::{self, Receiver};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::{Duration, Instant};

    use super::{CAPTURE_PATIENCE, Need, Readiness, Why, waiting_for};
    use crate::adapter::{AdapterId, Choice};
    use crate::capture::{CaptureEvent, STATISTICS_INTERVAL};
    use crate::capturing::{CaptureState, Capturing, Command, Source};
    use crate::datagram::Datagram;
    use crate::folders::FolderError;
    use crate::line::{Pinger, Reply};
    use crate::message::Message;
    use crate::service::Cause;
    use crate::session::{EveryAddressUnlisted, Numbers};
    use crate::sniffer::Sniffer;
    use crate::storage::Problem;
    use crate::test_support::{
        GOOGLE, ManualClock, Opening, TestCapture, TestEngine, reply_after, wi_fi,
    };

    const STEADY_DELAY: Duration = Duration::from_millis(14);

    fn is_never_interrupted() -> bool {
        false
    }

    fn one_pc() -> TestCapture {
        TestCapture::with(
            vec![wi_fi()],
            Opening::Delivers(vec![CaptureEvent::Datagram(Datagram::sample(
                GOOGLE.into(),
            ))]),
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

    struct HeldPinger(Mutex<Receiver<()>>);

    impl Pinger for HeldPinger {
        fn echo(&self, target: IpAddr, _timeout: Duration, _hop_limit: Option<u8>) -> Reply {
            let _ = self.0.lock().unwrap_or_else(PoisonError::into_inner).recv();
            reply_after(target, Some(STEADY_DELAY))
        }
    }

    #[test]
    fn meets_a_need_already_met_without_waiting_for_a_ring() {
        let clock = ManualClock::default();
        let sniffer = stepped(one_pc(), &clock);
        let started = Instant::now();
        assert_eq!(
            sniffer.ready(&[Need::Addresses(Vec::new())], None, &is_never_interrupted),
            Readiness::Ready
        );
        let waited = started.elapsed();
        assert!(waited < STATISTICS_INTERVAL / 2, "{waited:?}");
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
        let _ = release.send(());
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
        let _ = release.send(());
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
        assert!(crate::test_support::until(&sniffer.changes, || sniffer
            .capture
            .read(Capturing::is_settled)));
        assert_eq!(
            sniffer.ready(
                &[Need::Settled(None)],
                Some(sniffer.changes.clock().now().instant),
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
        let numbers =
            Numbers::read(crate::session::numbers::tests::REPORT).expect("the report reads");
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
        assert!(crate::test_support::until(&sniffer.changes, || {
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
                .read(crate::session::Session::feeds_seen)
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
        let _ = sniffer.stop();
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
        let _ = release.send(());
        drop(release);
        assert_eq!(sniffer.stop(), Ok(()));
    }

    #[test]
    fn names_the_need_it_waits_for_to_an_interrupt_check_on_its_thread() {
        let (release, computer) = gated_pc();
        let sniffer = engine(computer);
        let seen = Mutex::new(Vec::new());
        let is_interrupted = || {
            seen.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(waiting_for());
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
        assert_eq!(
            *seen.lock().unwrap_or_else(PoisonError::into_inner),
            vec![Some(Need::Settled(None))]
        );
        assert_eq!(waiting_for(), None);
        let _ = release.send(());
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
        assert!(crate::test_support::until(&sniffer, || {
            let capture = sniffer.capture();
            capture.choice == missing && !matches!(capture.source, Source::Unchecked)
        }));
        sniffer.doorbell().ring();
        let asked = Need::Started(Some(Choice::Automatic));
        let release = Mutex::new(Some(release));
        let released_when_waiting = || {
            if waiting_for().as_ref() == Some(&asked)
                && let Some(release) = release.lock().expect("the release").take()
            {
                release.send(()).expect("the second Npcap check continues");
            }
            false
        };
        assert_eq!(
            sniffer.ready(std::slice::from_ref(&asked), None, &released_when_waiting),
            Readiness::Ready
        );
        assert_eq!(
            release.lock().expect("the release").as_ref().map(drop),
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
