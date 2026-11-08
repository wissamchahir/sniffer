use std::io;
use std::process::ExitCode;
use std::sync::Mutex;
use std::time::SystemTime;

use sniffer_engine::sniffer::Parts;
use windows::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows::core::BOOL;

use crate::command::{self, Host};
use crate::interrupt;
use crate::recording;

pub(crate) fn main() -> ExitCode {
    interrupt::reset();
    install();
    let arguments: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    ExitCode::from(command::run(
        &arguments,
        &mut io::stdout(),
        &mut io::stderr(),
        &Host {
            parts: &Parts::windows,
            clock: &SystemTime::now,
            typed: &Mutex::new(Some(Box::new(io::BufReader::new(io::stdin())))),
            create: &recording::create,
            is_interrupted: &interrupt::is_requested,
        },
    ))
}

fn install() {
    let _ = unsafe { SetConsoleCtrlHandler(Some(handler), true) };
}

unsafe extern "system" fn handler(event: u32) -> BOOL {
    if stops_on(event) {
        interrupt::request();
        BOOL(1)
    } else {
        BOOL(0)
    }
}

fn stops_on(event: u32) -> bool {
    event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT
}

#[cfg(test)]
mod tests {
    use windows::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
    };

    use super::stops_on;

    #[test]
    fn stops_on_ctrl_c_and_ctrl_break_only() {
        assert!(stops_on(CTRL_C_EVENT));
        assert!(stops_on(CTRL_BREAK_EVENT));
        assert!(!stops_on(CTRL_CLOSE_EVENT));
        assert!(!stops_on(CTRL_LOGOFF_EVENT));
        assert!(!stops_on(CTRL_SHUTDOWN_EVENT));
    }
}
