#[cfg(windows)]
mod windows;

#[cfg(windows)]
pub use windows::WindowsProcesses;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use crate::message::Message;

const PROGRAM_ENDING: &str = ".exe";

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ProcessName(Arc<str>);

impl ProcessName {
    #[must_use]
    pub fn new(name: &str) -> Option<Self> {
        let name = name.trim();
        (!name.is_empty()).then(|| Self(Arc::from(name)))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn is_named(&self, wanted: &Self) -> bool {
        let name = self.as_str();
        let wanted = wanted.as_str();
        name.eq_ignore_ascii_case(wanted)
            || name
                .len()
                .checked_sub(PROGRAM_ENDING.len())
                .and_then(|end| name.split_at_checked(end))
                .is_some_and(|(stem, ending)| {
                    ending.eq_ignore_ascii_case(PROGRAM_ENDING) && stem.eq_ignore_ascii_case(wanted)
                })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Process {
    pub id: u32,
    pub name: ProcessName,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub address: IpAddr,
    pub port: u16,
    pub process: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reading {
    pub processes: Vec<Process>,
    pub endpoints: Vec<Endpoint>,
}

pub trait Processes: Send + 'static {
    fn read(&self) -> Result<Reading, Message>;
}

pub struct NoProcesses;

impl Processes for NoProcesses {
    fn read(&self) -> Result<Reading, Message> {
        Ok(Reading::default())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PortOwners {
    names: HashMap<u32, ProcessName>,
    ports: HashMap<u16, Vec<(IpAddr, u32)>>,
}

impl PortOwners {
    pub(crate) fn of(reading: Reading) -> Self {
        let names = reading
            .processes
            .into_iter()
            .map(|process| (process.id, process.name))
            .collect();
        let mut ports: HashMap<u16, Vec<(IpAddr, u32)>> = HashMap::new();
        for endpoint in reading.endpoints {
            ports
                .entry(endpoint.port)
                .or_default()
                .push((endpoint.address, endpoint.process));
        }
        Self { names, ports }
    }

    pub(crate) fn owner(&self, local: IpAddr, port: u16) -> Option<&ProcessName> {
        let bound = self.ports.get(&port)?;
        let exact = bound.iter().find(|(address, _)| *address == local);
        let same_family = || {
            bound.iter().find(|(address, _)| {
                address.is_unspecified() && address.is_ipv4() == local.is_ipv4()
            })
        };
        let dual_stack = || {
            bound
                .iter()
                .find(|(address, _)| address.is_unspecified() && address.is_ipv6())
        };
        let (_, process) = exact.or_else(same_family).or_else(dual_stack)?;
        self.names.get(process)
    }

    pub(crate) fn is_running(&self, wanted: &ProcessName) -> bool {
        self.names.values().any(|name| name.is_named(wanted))
    }
}

#[cfg(test)]
mod tests;
