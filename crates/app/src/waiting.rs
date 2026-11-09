pub(crate) use sniffer_engine::service::Waited;

use crate::command::CommandFailure;

pub(crate) fn ready<T>(waited: Waited<T>, stopped: &str) -> Result<T, CommandFailure> {
    match waited {
        Waited::Ready(found) => Ok(found),
        Waited::Stopped(Some(stopped)) => Err(CommandFailure::Unable(
            crate::wording::stopped_text(&stopped),
        )),
        Waited::Stopped(None) | Waited::Late => Err(CommandFailure::Unable(stopped.to_owned())),
        Waited::Interrupted => Err(CommandFailure::Reported),
    }
}

#[cfg(test)]
mod tests {
    use sniffer_engine::service::Waited;

    use super::ready;
    use crate::command::CommandFailure;

    #[test]
    fn a_wait_that_ran_late_reports_its_fallback_sentence() {
        assert_eq!(
            ready(Waited::<()>::Late, "the service stopped"),
            Err(CommandFailure::Unable("the service stopped".to_owned()))
        );
    }

    #[test]
    fn an_interrupt_ends_the_wait_without_a_message() {
        assert_eq!(
            ready(Waited::<()>::Interrupted, "the service stopped"),
            Err(CommandFailure::Reported)
        );
    }

    #[test]
    fn a_wait_with_no_service_death_reports_the_fallback_sentence() {
        assert_eq!(
            ready(Waited::<()>::Stopped(None), "the service stopped"),
            Err(CommandFailure::Unable("the service stopped".to_owned()))
        );
    }

    #[test]
    fn a_ready_wait_gives_what_it_waited_for() {
        assert_eq!(ready(Waited::Ready(7), "the service stopped"), Ok(7));
    }
}
