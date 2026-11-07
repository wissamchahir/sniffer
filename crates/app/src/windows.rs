use std::io;
use std::process::ExitCode;
use std::sync::Mutex;
use std::time::SystemTime;

use sniffer_engine::sniffer::Parts;

use crate::command::{self, Host};
use crate::recording;

pub(crate) fn main() -> ExitCode {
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
        },
    ))
}
