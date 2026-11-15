use std::io;
use std::process::ExitCode;
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::SystemTime;

use sniffer_bindings::BOOL;
use sniffer_bindings::{CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, SetConsoleCtrlHandler};
use sniffer_engine::sniffer::Parts;

use crate::command::{self, Host};
use crate::interrupt;
use crate::recording;

struct Finish {
    is_finished: Mutex<bool>,
    finished: Condvar,
}

impl Finish {
    const fn new() -> Self {
        Self {
            is_finished: Mutex::new(false),
            finished: Condvar::new(),
        }
    }

    fn signal(&self) {
        let mut is_finished = self
            .is_finished
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *is_finished = true;
        self.finished.notify_all();
    }

    fn wait(&self) {
        let mut is_finished = self
            .is_finished
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while !*is_finished {
            is_finished = self
                .finished
                .wait(is_finished)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

static FINISH: Finish = Finish::new();

pub(crate) fn main() -> ExitCode {
    interrupt::reset();
    install();
    let outcome = command::main(
        std::env::args_os().skip(1),
        &mut io::stdout(),
        &mut io::stderr(),
        &Host {
            parts: &Parts::windows,
            clock: &SystemTime::now,
            pacer: &command::REAL_PACER,
            typed: &Mutex::new(Some(Box::new(io::BufReader::new(io::stdin())))),
            create: &recording::create,
            link: &crate::recording::link,
            is_interrupted: &interrupt::is_requested,
            pending_stop: Mutex::new(None),
        },
    );
    FINISH.signal();
    ExitCode::from(outcome)
}

fn install() {
    let _ = unsafe { SetConsoleCtrlHandler(Some(handler), true) };
}

unsafe extern "system" fn handler(event: u32) -> BOOL {
    let event = event.cast_signed();
    if should_stop_on(event) {
        interrupt::request();
        if event == CTRL_CLOSE_EVENT {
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
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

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
        *FINISH.is_finished.lock().expect("the finish state") = false;
        let (sender, receiver) = mpsc::channel();
        let (started_sender, started) = mpsc::channel();
        let handler_thread = thread::spawn(move || {
            let _ = started_sender.send(());
            let answer = unsafe { handler(CTRL_CLOSE_EVENT.cast_unsigned()) };
            let _ = sender.send(answer.as_bool());
        });
        started
            .recv_timeout(Duration::from_secs(5))
            .expect("the handler thread starts");
        assert!(
            receiver.recv_timeout(Duration::from_millis(250)).is_err(),
            "the close handler returned before the command finished"
        );
        FINISH.signal();
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(5)),
            Ok(true),
            "the close handler did not return true after the command finished"
        );
        handler_thread.join().expect("the handler thread finishes");
        interrupt::reset();
    }
}
