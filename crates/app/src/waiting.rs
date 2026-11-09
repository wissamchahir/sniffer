use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Instant;

use sniffer_engine::capture::STATISTICS_INTERVAL;
use sniffer_engine::service::{Changes, Handle, Service, Stopped};

use crate::command::CommandFailure;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Waited<T> {
    Ready(T),
    Stopped(Option<Stopped>),
    Late,
    Interrupted,
}

impl<T> Waited<T> {
    pub(crate) fn ready(self, stopped: &str) -> Result<T, CommandFailure> {
        match self {
            Self::Ready(found) => Ok(found),
            Self::Stopped(Some(stopped)) => Err(CommandFailure::Unable(
                crate::wording::stopped_text(&stopped),
            )),
            Self::Stopped(None) | Self::Late => Err(CommandFailure::Unable(stopped.to_owned())),
            Self::Interrupted => Err(CommandFailure::Reported),
        }
    }
}

pub(crate) fn until<S: Service, T>(
    changes: &Changes,
    service: &Handle<S>,
    deadline: Option<Instant>,
    is_interrupted: &dyn Fn() -> bool,
    look: impl Fn(&S::State) -> Option<T>,
) -> Waited<T> {
    loop {
        changes.wait(STATISTICS_INTERVAL);
        if is_interrupted() {
            return Waited::Interrupted;
        }
        if let Some(found) = service.read(&look) {
            return Waited::Ready(found);
        }
        if !service.is_running() {
            return Waited::Stopped(service.died());
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Waited::Late;
        }
    }
}

pub(crate) fn answer<T>(
    answers: &Receiver<T>,
    deadline: Option<Instant>,
    is_interrupted: &dyn Fn() -> bool,
) -> Waited<T> {
    loop {
        if is_interrupted() {
            return Waited::Interrupted;
        }
        let wait = deadline.map_or(STATISTICS_INTERVAL, |deadline| {
            deadline
                .saturating_duration_since(Instant::now())
                .min(STATISTICS_INTERVAL)
        });
        match answers.recv_timeout(wait) {
            Ok(answer) => break Waited::Ready(answer),
            Err(RecvTimeoutError::Timeout) => {
                if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                    break Waited::Late;
                }
            }
            Err(RecvTimeoutError::Disconnected) => break Waited::Stopped(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use sniffer_engine::message::Message;
    use sniffer_engine::service::Cause;
    use sniffer_engine::sniffer::Sniffer;

    use super::{Waited, answer, until};
    use crate::capture::tests::{IntoParts, Opening, TestCapture, wi_fi};
    use crate::command::CommandFailure;

    fn is_never_interrupted() -> bool {
        false
    }

    fn is_always_interrupted() -> bool {
        true
    }

    fn sniffer(computer: TestCapture) -> Sniffer {
        Sniffer::assemble(computer.parts(), None).expect("the Sniffer starts")
    }

    #[test]
    fn answers_what_it_waited_for_once_the_service_has_it() {
        let sniffer = sniffer(TestCapture::with(vec![wi_fi()], Opening::Panics));
        let waited = until(
            &sniffer.changes,
            &sniffer.capture,
            None,
            &is_never_interrupted,
            |capturing| {
                capturing
                    .source()
                    .is_found()
                    .then(|| capturing.adapters().len())
            },
        );
        assert_eq!(waited, Waited::Ready(1));
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn says_when_the_service_stopped_before_it_had_the_answer() {
        let (release, gate) = mpsc::channel();
        let sniffer = sniffer(TestCapture {
            npcap: None,
            should_panic_on_detection: true,
            gate: Some(std::sync::Arc::new(std::sync::Mutex::new(gate))),
            ..TestCapture::with(vec![wi_fi()], Opening::Panics)
        });
        drop(release);
        let waited = until(
            &sniffer.changes,
            &sniffer.capture,
            None,
            &is_never_interrupted,
            |_| None::<()>,
        );
        assert!(
            matches!(
                &waited,
                Waited::Stopped(Some(stopped))
                    if stopped.thread == "capturing"
                        && stopped.cause == Cause::Said(Message::new("this PC's Npcap check fails"))
            ),
            "{waited:?}"
        );
    }

    #[test]
    fn gives_up_at_its_deadline() {
        let sniffer = sniffer(TestCapture::with(vec![wi_fi()], Opening::Panics));
        let waited = until(
            &sniffer.changes,
            &sniffer.capture,
            Some(Instant::now()),
            &is_never_interrupted,
            |_| None::<()>,
        );
        assert_eq!(waited, Waited::Late);
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn a_wait_that_ran_late_reports_its_fallback_sentence() {
        assert_eq!(
            Waited::<()>::Late.ready("the service stopped"),
            Err(CommandFailure::Unable("the service stopped".to_owned()))
        );
    }

    #[test]
    fn an_interrupt_ends_the_wait() {
        let sniffer = sniffer(TestCapture::with(vec![wi_fi()], Opening::Panics));
        sniffer.changes.doorbell().ring();
        let waited = until(
            &sniffer.changes,
            &sniffer.capture,
            None,
            &is_always_interrupted,
            |_| None::<()>,
        );
        assert_eq!(waited, Waited::Interrupted);
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn an_interrupt_ends_the_wait_without_a_message() {
        assert_eq!(
            Waited::<()>::Interrupted.ready("the service stopped"),
            Err(CommandFailure::Reported)
        );
    }

    #[test]
    fn answers_with_the_reply_that_arrived_or_says_why_it_cannot() {
        let (sender, answers) = mpsc::channel();
        sender.send(7).expect("the answer is queued");
        assert_eq!(
            answer(&answers, None, &is_never_interrupted),
            Waited::Ready(7)
        );

        let (sender, answers) = mpsc::channel::<u32>();
        drop(sender);
        assert_eq!(
            answer(&answers, None, &is_never_interrupted),
            Waited::Stopped(None)
        );

        let (_sender, answers) = mpsc::channel::<u32>();
        assert_eq!(
            answer(&answers, Some(Instant::now()), &is_never_interrupted),
            Waited::Late
        );

        let (_sender, answers) = mpsc::channel::<u32>();
        assert_eq!(
            answer(
                &answers,
                Some(Instant::now() + Duration::from_millis(1_500)),
                &is_never_interrupted
            ),
            Waited::Late
        );

        let (_sender, answers) = mpsc::channel::<u32>();
        assert_eq!(
            answer(&answers, None, &is_always_interrupted),
            Waited::Interrupted
        );
    }
}
