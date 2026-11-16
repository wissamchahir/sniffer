use std::process::ExitCode;
use std::sync::{Condvar, Mutex};
use std::{env, io};

use sniffer_bindings::{
    BOOL, CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, SetConsoleCtrlHandler,
};
use sniffer_engine::lock::Recovered as _;
use sniffer_engine::sniffer::Parts;

use crate::command::{self, Host};
use crate::{interrupt, recording, toast};

struct Finish {
    state: Mutex<Finishing>,
    changed: Condvar,
}

struct Finishing {
    is_finished: bool,
    #[cfg(test)]
    waiting: u32,
}

impl Finish {
    const fn new() -> Self {
        Self {
            state: Mutex::new(Finishing {
                is_finished: false,
                #[cfg(test)]
                waiting: 0,
            }),
            changed: Condvar::new(),
        }
    }

    fn signal(&self) {
        let mut state = self.state.lock().recovered();
        state.is_finished = true;
        self.changed.notify_all();
    }

    fn wait(&self) {
        let mut state = self.state.lock().recovered();
        #[cfg(test)]
        {
            state.waiting = state.waiting.saturating_add(1);
            self.changed.notify_all();
        }
        while !state.is_finished {
            state = self.changed.wait(state).recovered();
        }
        #[cfg(test)]
        {
            state.waiting = state.waiting.saturating_sub(1);
        }
    }
}

static FINISH: Finish = Finish::new();

pub(crate) fn main() -> ExitCode {
    interrupt::reset();
    install();
    let outcome = command::main(
        env::args_os().skip(1),
        &mut io::stdout(),
        &mut io::stderr(),
        &Host {
            parts: &Parts::windows,
            typed: &Mutex::new(Some(Box::new(io::BufReader::new(io::stdin())))),
            create: &recording::create,
            is_interrupted: &interrupt::is_requested,
            notify: &toast::show,
            listener: &interrupt::ConsoleListener,
            pending_stop: Mutex::new(None),
        },
    );
    FINISH.signal();
    ExitCode::from(outcome)
}

fn install() {
    let _ignored = unsafe { SetConsoleCtrlHandler(Some(handler), true) };
}

unsafe extern "system" fn handler(event: u32) -> BOOL {
    let signed_event = event.cast_signed();
    if should_stop_on(signed_event) {
        interrupt::request();
        if signed_event == CTRL_CLOSE_EVENT {
            FINISH.wait();
        }
        BOOL(1)
    } else {
        BOOL(0)
    }
}

fn should_stop_on(event: i32) -> bool {
    event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT || event == CTRL_CLOSE_EVENT
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{self, TryRecvError};
    use std::thread;

    use sniffer_engine::test_support::PATIENCE;

    use sniffer_bindings::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
    };

    use super::{FINISH, handler, should_stop_on};
    use crate::interrupt;

    #[test]
    fn stops_on_ctrl_c_ctrl_break_and_ctrl_close() {
        assert!(should_stop_on(CTRL_C_EVENT));
        assert!(should_stop_on(CTRL_BREAK_EVENT));
        assert!(should_stop_on(CTRL_CLOSE_EVENT));
        assert!(!should_stop_on(CTRL_LOGOFF_EVENT));
        assert!(!should_stop_on(CTRL_SHUTDOWN_EVENT));
    }

    #[test]
    fn the_close_handler_waits_until_the_command_finishes() {
        let _keep_apart = interrupt::serialize_interrupt_tests();
        interrupt::reset();
        FINISH.state.lock().expect("the finish state").is_finished = false;
        let (sender, receiver) = mpsc::channel();
        let (started_sender, started) = mpsc::channel();
        let handler_thread = thread::spawn(move || {
            started_sender.send(()).unwrap_or_default();
            let answer = unsafe { handler(CTRL_CLOSE_EVENT.cast_unsigned()) };
            sender.send(answer.as_bool()).unwrap_or_default();
        });
        started
            .recv_timeout(PATIENCE)
            .expect("the handler thread starts");
        let state = FINISH.state.lock().expect("the finish state");
        let (waited_state, waited) = FINISH
            .changed
            .wait_timeout_while(state, PATIENCE, |guarded_state| guarded_state.waiting == 0)
            .expect("the finish state");
        assert!(!waited.timed_out(), "the close handler never waited");
        drop(waited_state);
        assert_eq!(
            receiver.try_recv(),
            Err(TryRecvError::Empty),
            "the close handler returned before the command finished"
        );
        FINISH.signal();
        assert_eq!(
            receiver.recv_timeout(PATIENCE),
            Ok(true),
            "the close handler did not return true after the command finished"
        );
        handler_thread.join().expect("the handler thread finishes");
        interrupt::reset();
    }
}
