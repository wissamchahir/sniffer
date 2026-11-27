#[cfg(test)]
mod tests;

use std::error::Error;
use std::ffi::OsString;
use std::fmt;
use std::io;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use super::arguments::Tool;

pub(crate) const USAGE: &str = "usage: sniffer-rivals [--sniffer PATH] [--tshark PATH] [--session-sniffer PATH] [--adapter GUID] TOOL SCENARIO ADDRESS [RATE [SECOND_ADDRESS]]\ntools: sniffer, tshark, session\nscenarios: idle, rate, long, start, newpeer";

#[derive(Debug)]
pub(crate) enum RivalsFailure {
    Usage,
    NotText(OsString),
    UnknownFlag(String),
    MissingValue(String),
    UnknownTool(String),
    UnknownScenario(String),
    BadAddress(String),
    BadRate(String),
    MissingProgram(Tool),
    MissingAdapter(Tool),
    MissingSecondAddress,
    RateRequired,
    SameAddress(Ipv4Addr),
    #[cfg(not(windows))]
    WindowsOnly,
    Launch {
        program: PathBuf,
        source: io::Error,
    },
    Bind(io::Error),
    NoLocalAppData,
    ThreadPanicked(&'static str),
}

impl fmt::Display for RivalsFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage => write!(formatter, "{USAGE}"),
            Self::NotText(argument) => write!(
                formatter,
                "the argument {} is not text",
                argument.to_string_lossy()
            ),
            Self::UnknownFlag(flag) => write!(formatter, "{flag} is not a flag\n{USAGE}"),
            Self::MissingValue(flag) => write!(formatter, "{flag} needs a value\n{USAGE}"),
            Self::UnknownTool(name) => write!(formatter, "{name} is not a tool\n{USAGE}"),
            Self::UnknownScenario(name) => write!(formatter, "{name} is not a scenario\n{USAGE}"),
            Self::BadAddress(text) => write!(formatter, "{text} is not an IPv4 address\n{USAGE}"),
            Self::BadRate(text) => write!(
                formatter,
                "{text} is not a rate in datagrams a second\n{USAGE}"
            ),
            Self::MissingProgram(tool) => write!(
                formatter,
                "the {} tool needs its program, given with --{}",
                tool.name(),
                tool.flag()
            ),
            Self::MissingAdapter(tool) => write!(
                formatter,
                "the {} tool captures one adapter, given with --adapter",
                tool.name()
            ),
            Self::MissingSecondAddress => {
                write!(formatter, "the newpeer scenario needs a second address")
            }
            Self::RateRequired => write!(formatter, "the rate and long scenarios need a rate"),
            Self::SameAddress(address) => write!(
                formatter,
                "the newpeer scenario needs two addresses, and both are {address}"
            ),
            #[cfg(not(windows))]
            Self::WindowsOnly => write!(formatter, "sniffer-rivals runs on Windows only"),
            Self::Launch { program, source } => write!(
                formatter,
                "{} did not start: {source}",
                program.to_string_lossy()
            ),
            Self::Bind(source) => write!(formatter, "the sender has no socket: {source}"),
            Self::NoLocalAppData => write!(formatter, "LOCALAPPDATA is not set"),
            Self::ThreadPanicked(name) => write!(formatter, "the {name} thread panicked"),
        }
    }
}

impl Error for RivalsFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Launch { source, .. } | Self::Bind(source) => Some(source),
            #[cfg(not(windows))]
            Self::WindowsOnly => None,
            Self::Usage
            | Self::NotText(_)
            | Self::UnknownFlag(_)
            | Self::MissingValue(_)
            | Self::UnknownTool(_)
            | Self::UnknownScenario(_)
            | Self::BadAddress(_)
            | Self::BadRate(_)
            | Self::MissingProgram(_)
            | Self::MissingAdapter(_)
            | Self::MissingSecondAddress
            | Self::RateRequired
            | Self::SameAddress(_)
            | Self::NoLocalAppData
            | Self::ThreadPanicked(_) => None,
        }
    }
}
