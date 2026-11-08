use std::time::Instant;

use sniffer_engine::capture::STATISTICS_INTERVAL;
use sniffer_engine::service::{Changes, Handle, Service};

use crate::command::Failure;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Waited<T> {
    Ready(T),
    Stopped,
    Late,
}

impl<T> Waited<T> {
    pub(crate) fn ready(self, stopped: &str) -> Result<T, Failure> {
        match self {
            Self::Ready(found) => Ok(found),
            Self::Stopped | Self::Late => Err(Failure::Unable(stopped.to_owned())),
        }
    }
}

pub(crate) fn until<S: Service, T>(
    changes: &Changes,
    service: &Handle<S>,
    deadline: Option<Instant>,
    look: impl Fn(&S::State) -> Option<T>,
) -> Waited<T> {
    loop {
        let _ = changes.wait(STATISTICS_INTERVAL);
        if let Some(found) = service.read(&look) {
            return Waited::Ready(found);
        }
        if !service.is_running() {
            return Waited::Stopped;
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

    fn sniffer(pc: Pc) -> Sniffer {
        Sniffer::assemble(pc.parts()).expect("the Sniffer starts")
    }

    #[test]
    fn answers_what_it_waited_for_once_the_service_has_it() {
        let sniffer = sniffer(Pc::with(vec![wi_fi()], Opening::Panics));
        let waited = until(&sniffer.changes, &sniffer.capture, None, |capturing| {
            matches!(capturing.source(), Source::Found(_)).then(|| capturing.adapters().len())
        });
        assert_eq!(waited, Waited::Ready(1));
        assert!(sniffer.stop());
    }

    #[test]
    fn says_when_the_service_stopped_before_it_had_the_answer() {
        let sniffer = sniffer(Pc {
            npcap: None,
            ..Pc::with(vec![wi_fi()], Opening::Panics)
        });
        let waited = until(&sniffer.changes, &sniffer.capture, None, |_| None::<()>);
        assert_eq!(waited, Waited::Stopped);
    }

    #[test]
    fn gives_up_at_its_deadline() {
        let sniffer = sniffer(Pc::with(vec![wi_fi()], Opening::Panics));
        let waited = until(
            &sniffer.changes,
            &sniffer.capture,
            Some(Instant::now()),
            |_| None::<()>,
        );
        assert_eq!(waited, Waited::Late);
        assert!(sniffer.stop());
    }
}
