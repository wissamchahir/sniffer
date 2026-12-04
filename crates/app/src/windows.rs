mod terminal;
#[cfg(test)]
mod tests;

use std::process::ExitCode;
use std::sync::{Condvar, Mutex};
use std::{env, io};

use sniffer_bindings::{
    BOOL, CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, SetConsoleCtrlHandler,
};
use sniffer_engine::lock::Recovered as _;
use sniffer_engine::sniffer::Parts;
use sniffer_engine::storage::SavedFile;
use sniffer_engine::toast;

use self::terminal::Terminal;
use crate::command::{self, Host};
use crate::{interrupt, recording};

static FINISH: Finish = Finish::new();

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

pub(crate) fn main() -> ExitCode {
    interrupt::reset();
    install();
    let terminal = Terminal::default();
    let outcome = command::main(
        env::args_os().skip(1),
        &mut io::stdout(),
        &mut io::stderr(),
        &Host {
            parts: &Parts::windows,
            typed: &|| Box::new(io::BufReader::new(io::stdin())),
            create: &recording::create,
            save: &SavedFile::save,
            is_interrupted: &interrupt::is_requested,
            notify: &toast::show,
            terminal: &|| terminal.width(),
            listener: &interrupt::ConsoleListener,
            pending_stop: Mutex::new(None),
            unstopped: Mutex::new(None),
        },
    );
    terminal.restore();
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
