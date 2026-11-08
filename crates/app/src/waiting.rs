use std::time::Instant;

use sniffer_engine::capture::STATISTICS_INTERVAL;
use sniffer_engine::service::{Changes, Handle, Service, Stopped};

use crate::command::Failure;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Waited<T> {
    Ready(T),
    Stopped(Option<Stopped>),
    Late,
    Interrupted,
}

impl<T> Waited<T> {
    pub(crate) fn ready(self, stopped: &str) -> Result<T, Failure> {
        match self {
            Self::Ready(found) => Ok(found),
            Self::Stopped(Some(stopped)) => Err(Failure::Unable(stopped.to_string())),
            Self::Stopped(None) | Self::Late => Err(Failure::Unable(stopped.to_owned())),
            Self::Interrupted => Err(Failure::Reported),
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
        let _ = changes.wait(STATISTICS_INTERVAL);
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

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use sniffer_engine::capturing::Source;
    use sniffer_engine::sniffer::Sniffer;

    use super::{Waited, until};
    use crate::capture::tests::{Opening, Pc, wi_fi};
    use crate::command::Failure;

    fn is_never_interrupted() -> bool {
        false
    }

    fn is_always_interrupted() -> bool {
        true
    }

    fn sniffer(pc: Pc) -> Sniffer {
        Sniffer::assemble(pc.parts(), None).expect("the Sniffer starts")
    }

    #[test]
    fn answers_what_it_waited_for_once_the_service_has_it() {
        let sniffer = sniffer(Pc::with(vec![wi_fi()], Opening::Panics));
        let waited = until(
            &sniffer.changes,
            &sniffer.capture,
            None,
            &is_never_interrupted,
            |capturing| {
                matches!(capturing.source(), Source::Found(_)).then(|| capturing.adapters().len())
            },
        );
        assert_eq!(waited, Waited::Ready(1));
        assert!(sniffer.stop().is_ok());
    }

    #[test]
    fn says_when_the_service_stopped_before_it_had_the_answer() {
        let (release, gate) = std::sync::mpsc::channel();
        let sniffer = sniffer(Pc {
            npcap: None,
            gate: Some(std::sync::Mutex::new(gate)),
            ..Pc::with(vec![wi_fi()], Opening::Panics)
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
                        && stopped.cause == "this PC's Npcap check fails"
            ),
            "{waited:?}"
        );
    }

    #[test]
    fn gives_up_at_its_deadline() {
        let sniffer = sniffer(Pc::with(vec![wi_fi()], Opening::Panics));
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
            Err(Failure::Unable("the service stopped".to_owned()))
        );
    }

    #[test]
    fn an_interrupt_ends_the_wait() {
        let sniffer = sniffer(Pc::with(vec![wi_fi()], Opening::Panics));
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
            Err(Failure::Reported)
        );
    }
}
