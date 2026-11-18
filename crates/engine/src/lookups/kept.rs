use std::fmt::Display;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use super::registry::ANSWER_CEILING;
use super::{LookupProblem, Registration, ResolvedHostname, Settled, SettledAnswer};
use crate::VariantArray;
use crate::cache::{Durability, FileName, Shelf};
use crate::http::CHECK_EVERY;
use crate::message::Message;
use crate::time;

const REGISTRATION_LIFETIME: Duration = CHECK_EVERY;
const HOSTNAME_CEILING: Duration = Duration::from_hours(24);
const UNTIL: &str = "until ";
const KEPT: &str = "kept ";

#[derive(Clone, Copy)]
enum Kind {
    Hostname,
    Registration,
}

impl Kind {
    const fn word<'word>(self) -> &'word str {
        match self {
            Self::Hostname => "hostname",
            Self::Registration => "registration",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
enum Key {
    First,
    Last,
    Name,
    Organization,
    Country,
    Abuse,
    Remark,
}

impl Key {
    const fn word<'word>(self) -> &'word str {
        match self {
            Self::First => "first",
            Self::Last => "last",
            Self::Name => "name",
            Self::Organization => "organization",
            Self::Country => "country",
            Self::Abuse => "abuse",
            Self::Remark => "remark",
        }
    }

    fn named(word: &str) -> Option<Self> {
        Self::VARIANTS
            .iter()
            .copied()
            .find(|key| key.word() == word)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
enum KeptAnswer {
    Nothing,
    Verified,
    Unverified,
}

impl KeptAnswer {
    const fn word<'word>(self) -> &'word str {
        match self {
            Self::Nothing => "nothing",
            Self::Verified => "verified",
            Self::Unverified => "unverified",
        }
    }

    const fn of(is_verified: bool) -> Self {
        if is_verified {
            Self::Verified
        } else {
            Self::Unverified
        }
    }

    fn named(word: &str) -> Option<Self> {
        Self::VARIANTS
            .iter()
            .copied()
            .find(|answer| answer.word() == word)
    }
}

#[derive(Debug)]
pub(crate) struct Kept {
    shelf: Shelf,
    problem: Option<LookupProblem>,
}

impl Kept {
    pub(crate) fn new(shelf: Shelf, now: SystemTime) -> Self {
        let mut kept = Self {
            shelf,
            problem: None,
        };
        kept.sweep(now);
        kept
    }

    pub(crate) fn problem(&self) -> Option<&LookupProblem> {
        self.problem.as_ref()
    }

    pub(crate) fn hostname(
        &mut self,
        address: IpAddr,
        now: SystemTime,
    ) -> Option<SettledAnswer<ResolvedHostname>> {
        let loaded = self.load(&name(Kind::Hostname, address)?, HOSTNAME_CEILING, now)?;
        let at = loaded.kept?;
        let lines = lines(&loaded.text);
        let [(word, saved)] = lines.as_slice() else {
            return None;
        };
        let answer = match (KeptAnswer::named(word)?, *saved) {
            (KeptAnswer::Nothing, "") => Settled::Nothing,
            (KeptAnswer::Verified, name) => {
                Settled::Found(ResolvedHostname::Verified(name.to_owned()))
            }
            (KeptAnswer::Unverified, name) => {
                Settled::Found(ResolvedHostname::Unverified(name.to_owned()))
            }
            (KeptAnswer::Nothing, _) => return None,
        };
        Some(SettledAnswer { answer, at })
    }

    pub(crate) fn registration(
        &mut self,
        address: IpAddr,
        now: SystemTime,
    ) -> Option<SettledAnswer<Registration>> {
        let loaded = self.load(
            &name(Kind::Registration, address)?,
            REGISTRATION_LIFETIME,
            now,
        )?;
        let at = loaded
            .kept
            .or_else(|| loaded.until.checked_sub(REGISTRATION_LIFETIME))?;
        let answer = read_registration(&loaded.text, address)?;
        Some(SettledAnswer { answer, at })
    }

    #[cfg(test)]
    pub(crate) fn registration_answer(
        &mut self,
        address: IpAddr,
        now: SystemTime,
    ) -> Option<Settled<Registration>> {
        self.registration(address, now).map(|found| found.answer)
    }

    #[cfg(test)]
    pub(crate) fn hostname_answer(
        &mut self,
        address: IpAddr,
        now: SystemTime,
    ) -> Option<Settled<ResolvedHostname>> {
        self.hostname(address, now).map(|found| found.answer)
    }

    pub(crate) fn keep_hostname(
        &mut self,
        address: IpAddr,
        hostname: &Settled<ResolvedHostname>,
        lifetime: Duration,
        now: SystemTime,
    ) {
        let line = match hostname {
            Settled::Found(found) => line(KeptAnswer::of(found.is_verified()).word(), found.name()),
            Settled::Nothing => KeptAnswer::Nothing.word().to_owned(),
        };
        if !lifetime.is_zero()
            && let Some(name) = name(Kind::Hostname, address)
        {
            self.store(
                &name,
                &[line],
                now.checked_add(lifetime.min(HOSTNAME_CEILING)),
                now,
            );
        }
    }

    pub(crate) fn keep_registration(
        &mut self,
        address: IpAddr,
        registration: &Settled<Registration>,
        now: SystemTime,
    ) {
        let until = now.checked_add(REGISTRATION_LIFETIME);
        let lines = match registration {
            Settled::Found(found) => found_lines(found),
            Settled::Nothing => vec![KeptAnswer::Nothing.word().to_owned()],
        };
        if let Some(name) = name(Kind::Registration, address) {
            self.store(&name, &lines, until, now);
        }
    }

    fn sweep(&mut self, now: SystemTime) {
        self.shelf.sweep();
        for name in self.names() {
            let is_expired = self
                .text(&name)
                .and_then(|text| expiry(&text))
                .is_some_and(|until| until <= now);
            if is_expired {
                self.remove(&name);
            }
        }
    }

    fn names(&mut self) -> Vec<FileName> {
        match self.shelf.names() {
            Ok(names) => names,
            Err(error) => {
                self.problem = Some(LookupProblem::KeptListing(Message::new(error.to_string())));
                Vec::new()
            }
        }
    }

    fn text(&mut self, name: &FileName) -> Option<String> {
        let bytes = match self.shelf.read(name, ANSWER_CEILING.0) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return None,
            Err(error) => {
                self.problem = Some(LookupProblem::KeptReading(Message::new(error.to_string())));
                return None;
            }
        };
        match String::from_utf8(bytes) {
            Ok(text) => Some(text),
            Err(error) => {
                self.problem = Some(LookupProblem::KeptText(Message::new(error.to_string())));
                None
            }
        }
    }

    fn load(&mut self, name: &FileName, longest: Duration, now: SystemTime) -> Option<Loaded> {
        let file_text = self.text(name)?;
        let until = expiry(&file_text)?;
        let (_, rest) = file_text.split_once('\n')?;
        if until <= now
            || now
                .checked_add(longest)
                .is_some_and(|latest| until > latest)
        {
            self.remove(name);
            return None;
        }
        let (kept, text) = match rest.strip_prefix(KEPT) {
            Some(line) => {
                let (seconds, text) = line.split_once('\n')?;
                let kept = time::parse_seconds_since_epoch(seconds)?;
                (Some(kept), text.to_owned())
            }
            None => (None, rest.to_owned()),
        };
        Some(Loaded { text, until, kept })
    }

    fn remove(&mut self, name: &FileName) {
        if let Some(error) = self.shelf.remove(name).err() {
            self.problem = Some(LookupProblem::KeptRemoving(Message::new(error.to_string())));
        }
    }

    fn store(
        &mut self,
        name: &FileName,
        lines: &[String],
        until: Option<SystemTime>,
        now: SystemTime,
    ) {
        let Some(until_seconds) = until.and_then(time::seconds_since_epoch) else {
            return;
        };
        let Some(kept) = time::seconds_since_epoch(now) else {
            return;
        };
        let text = format!(
            "{UNTIL}{until_seconds}\n{KEPT}{kept}\n{}\n",
            lines.join("\n")
        );
        match self.shelf.put(name, text.as_bytes(), Durability::Unsynced) {
            Ok(()) => self.problem = None,
            Err(error) => {
                self.problem = Some(LookupProblem::KeptSaving(Message::new(error.to_string())));
            }
        }
    }
}

struct Loaded {
    text: String,
    until: SystemTime,
    kept: Option<SystemTime>,
}

fn expiry(text: &str) -> Option<SystemTime> {
    time::parse_seconds_since_epoch(text.split_once('\n')?.0.strip_prefix(UNTIL)?)
}

fn read_registration(text: &str, address: IpAddr) -> Option<Settled<Registration>> {
    let lines = lines(text);
    if lines == [(KeptAnswer::Nothing.word(), "")] {
        return Some(Settled::Nothing);
    }
    let mut first = None;
    let mut last = None;
    let mut name = None;
    let mut organization = None;
    let mut country = None;
    let mut abuse = None;
    let mut remarks = Vec::new();
    for (word, value) in lines {
        match Key::named(word)? {
            Key::First => first = Some(value.parse().ok()?),
            Key::Last => last = Some(value.parse().ok()?),
            Key::Name => name = Some(value.to_owned()),
            Key::Organization => organization = Some(value.to_owned()),
            Key::Country => country = Some(value.to_owned()),
            Key::Abuse => abuse = Some(value.to_owned()),
            Key::Remark => remarks.push(value.to_owned()),
        }
    }
    let found = Registration {
        first_address: first?,
        last_address: last?,
        name,
        organization,
        country,
        abuse,
        remarks,
    };
    found.has_address(address).then_some(Settled::Found(found))
}

fn found_lines(found: &Registration) -> Vec<String> {
    [
        Some(line(Key::First.word(), found.first_address)),
        Some(line(Key::Last.word(), found.last_address)),
        found.name.as_ref().map(|text| line(Key::Name.word(), text)),
        found
            .organization
            .as_ref()
            .map(|text| line(Key::Organization.word(), text)),
        found
            .country
            .as_ref()
            .map(|text| line(Key::Country.word(), text)),
        found
            .abuse
            .as_ref()
            .map(|text| line(Key::Abuse.word(), text)),
    ]
    .into_iter()
    .flatten()
    .chain(
        found
            .remarks
            .iter()
            .map(|remark| line(Key::Remark.word(), remark)),
    )
    .collect()
}

fn name(kind: Kind, address: IpAddr) -> Option<FileName> {
    FileName::new(&format!("{}-{}", kind.word(), address_text(address)))
}

fn line(word: &str, text: impl Display) -> String {
    format!("{word} {text}")
}

fn address_text(address: IpAddr) -> String {
    match address {
        IpAddr::V4(ipv4_address) => ipv4_address.to_string(),
        IpAddr::V6(ipv6_address) => format!("{:032x}", ipv6_address.to_bits()),
    }
}

fn lines(text: &str) -> Vec<(&str, &str)> {
    text.lines()
        .map(|line| line.split_once(' ').unwrap_or((line, "")))
        .collect()
}

#[cfg(test)]
pub(crate) mod tests;
