#[cfg(test)]
mod tests;

use std::io::Read;
use std::net::IpAddr;

use super::files::FileFailure;
use super::notebook_file::{LONGEST_FILE, MOST_ADDRESSES, ReadProblem, read_bounded};

const LONGEST_ADDRESS_LINE: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressList {
    addresses: Vec<IpAddr>,
    refused_lines: Vec<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressListFailure {
    TooBig { longest: usize },
    Unreadable(FileFailure),
    NotText,
    Line { number: usize },
    TooMany { most: usize },
}

impl AddressList {
    pub fn read(reader: impl Read) -> Result<Self, AddressListFailure> {
        Self::scan(reader, false)
    }

    pub fn check(reader: impl Read) -> Result<Self, AddressListFailure> {
        Self::scan(reader, true)
    }

    fn scan(reader: impl Read, is_checking: bool) -> Result<Self, AddressListFailure> {
        let bytes = read_bounded(reader).map_err(|problem| match problem {
            ReadProblem::TooBig => AddressListFailure::TooBig {
                longest: LONGEST_FILE,
            },
            ReadProblem::Unreadable(error) => AddressListFailure::Unreadable(error),
        })?;
        let text = String::from_utf8(bytes)
            .ok()
            .ok_or(AddressListFailure::NotText)?;
        let unmarked_text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let mut addresses = Vec::new();
        let mut refused_lines = Vec::new();
        for (position, line) in unmarked_text.lines().enumerate() {
            let number = position.saturating_add(1);
            let trimmed_line = line.trim();
            if trimmed_line.is_empty() {
                continue;
            }
            let Some(peer) = (trimmed_line.len() <= LONGEST_ADDRESS_LINE)
                .then(|| trimmed_line.parse().ok())
                .flatten()
            else {
                if is_checking {
                    refused_lines.push(number);
                    continue;
                }
                return Err(AddressListFailure::Line { number });
            };
            if addresses.len() >= MOST_ADDRESSES {
                return Err(AddressListFailure::TooMany {
                    most: MOST_ADDRESSES,
                });
            }
            addresses.push(peer);
        }
        Ok(Self {
            addresses,
            refused_lines,
        })
    }

    #[must_use]
    pub fn addresses(&self) -> &[IpAddr] {
        &self.addresses
    }

    #[must_use]
    pub fn refused_lines(&self) -> &[usize] {
        &self.refused_lines
    }
}
