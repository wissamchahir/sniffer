use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Instant;

use crate::capture::STATISTICS_INTERVAL;
use crate::service::{Clock, Waited};

pub(super) fn wait_for_answer<T>(
    answers: &Receiver<T>,
    clock: &Clock,
    deadline: Option<Instant>,
    is_interrupted: &dyn Fn() -> bool,
) -> Waited<T> {
    loop {
        if is_interrupted() {
            return Waited::Interrupted;
        }
        let wait = deadline.map_or(STATISTICS_INTERVAL, |deadline| {
            deadline
                .saturating_duration_since(clock.now().instant)
                .min(STATISTICS_INTERVAL)
        });
        let answered = match deadline {
            Some(_) => clock.receive(answers, wait),
            None => answers.recv_timeout(wait),
        };
        match answered {
            Ok(answer) => break Waited::Ready(answer),
            Err(RecvTimeoutError::Timeout) => {
                if deadline.is_some_and(|deadline| clock.now().instant >= deadline) {
                    break Waited::Late;
                }
            }
            Err(RecvTimeoutError::Disconnected) => break Waited::Stopped(None),
        }
    }
}
