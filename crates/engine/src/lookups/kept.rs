use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::registry::ANSWER_CEILING;
use super::{LookupProblem, Registration, ResolvedHostname, Settled, SettledAnswer};
use crate::VariantArray;
use crate::cache::{Durability, FileName, Shelf};
use crate::message::Message;

const KEPT_LIFETIME: Duration = Duration::from_hours(24);
const UNTIL: &str = "until ";
const KEPT: &str = "kept ";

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

    fn named(word: &str) -> Option<Self> {
        Self::VARIANTS
            .iter()
            .copied()
            .find(|answer| answer.word() == word)
    }
}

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
        let loaded = self.load(&name("hostname", address)?, now)?;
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
        let loaded = self.load(&name("registration", address)?, now)?;
        let at = loaded
            .kept
            .or_else(|| loaded.until.checked_sub(KEPT_LIFETIME))?;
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
            Settled::Found(ResolvedHostname::Verified(name)) => {
                format!("{} {name}", KeptAnswer::Verified.word())
            }
            Settled::Found(ResolvedHostname::Unverified(name)) => {
                format!("{} {name}", KeptAnswer::Unverified.word())
            }
            Settled::Nothing => KeptAnswer::Nothing.word().to_owned(),
        };
        if !lifetime.is_zero()
            && let Some(name) = name("hostname", address)
        {
            self.store(
                &name,
                &[line],
                now.checked_add(lifetime.min(KEPT_LIFETIME)),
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
        let until = now.checked_add(KEPT_LIFETIME);
        let lines = match registration {
            Settled::Found(found) => found_lines(found),
            Settled::Nothing => vec![KeptAnswer::Nothing.word().to_owned()],
        };
        if let Some(name) = name("registration", address) {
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

    fn load(&mut self, name: &FileName, now: SystemTime) -> Option<Loaded> {
        let text = self.text(name)?;
        let (first, rest) = text.split_once('\n')?;
        let until = first
            .strip_prefix(UNTIL)
            .and_then(seconds)
            .and_then(|seconds| UNIX_EPOCH.checked_add(Duration::from_secs(seconds)))?;
        if until <= now
            || now
                .checked_add(KEPT_LIFETIME)
                .is_some_and(|latest| until > latest)
        {
            self.remove(name);
            return None;
        }
        let (kept, text) = match rest.strip_prefix(KEPT) {
            Some(line) => {
                let (seconds, text) = line.split_once('\n')?;
                let kept = seconds.parse().ok().and_then(time)?;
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
        let Some(until) = until.and_then(seconds_of) else {
            return;
        };
        let Some(kept) = seconds_of(now) else {
            return;
        };
        let text = format!("{UNTIL}{until}\n{KEPT}{kept}\n{}\n", lines.join("\n"));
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

fn seconds(text: &str) -> Option<u64> {
    text.parse().ok()
}

fn time(seconds: u64) -> Option<SystemTime> {
    UNIX_EPOCH.checked_add(Duration::from_secs(seconds))
}

fn seconds_of(time: SystemTime) -> Option<u64> {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .map(|since| since.as_secs())
}

fn expiry(text: &str) -> Option<SystemTime> {
    text.split_once('\n')?
        .0
        .strip_prefix(UNTIL)?
        .parse()
        .ok()
        .and_then(|seconds| UNIX_EPOCH.checked_add(Duration::from_secs(seconds)))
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
    for (word, text) in lines {
        let owned = Some(text.to_owned());
        match Key::named(word)? {
            Key::First => first = Some(text.parse().ok()?),
            Key::Last => last = Some(text.parse().ok()?),
            Key::Name => name = owned,
            Key::Organization => organization = owned,
            Key::Country => country = owned,
            Key::Abuse => abuse = owned,
            Key::Remark => remarks.push(text.to_owned()),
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
        Some(format!("{} {}", Key::First.word(), found.first_address)),
        Some(format!("{} {}", Key::Last.word(), found.last_address)),
        found
            .name
            .as_ref()
            .map(|text| format!("{} {text}", Key::Name.word())),
        found
            .organization
            .as_ref()
            .map(|text| format!("{} {text}", Key::Organization.word())),
        found
            .country
            .as_ref()
            .map(|text| format!("{} {text}", Key::Country.word())),
        found
            .abuse
            .as_ref()
            .map(|text| format!("{} {text}", Key::Abuse.word())),
    ]
    .into_iter()
    .flatten()
    .chain(
        found
            .remarks
            .iter()
            .map(|remark| format!("{} {remark}", Key::Remark.word())),
    )
    .collect()
}

fn name(kind: &str, address: IpAddr) -> Option<FileName> {
    FileName::new(&format!("{kind}-{}", address_text(address)))
}

fn address_text(address: IpAddr) -> String {
    match address {
        IpAddr::V4(address) => address.to_string(),
        IpAddr::V6(address) => format!("{:032x}", address.to_bits()),
    }
}

fn lines(text: &str) -> Vec<(&str, &str)> {
    text.lines()
        .map(|line| line.split_once(' ').unwrap_or((line, "")))
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::ANSWER_CEILING;
    use super::{
        KEPT_LIFETIME, Kept, KeptAnswer, Key, UNTIL, found_lines, lines, read_registration,
    };
    use crate::VariantArray;
    use crate::cache::{Durability, FileName, Shelf};
    use crate::lookups::{LookupProblem, Registration, ResolvedHostname, Settled};
    use crate::test_support::{GOOGLE as GOOGLE_IPV4, Scratch};

    const GOOGLE: IpAddr = IpAddr::V4(GOOGLE_IPV4);
    const NOW: Duration = Duration::from_mins(29_375_000);

    fn shelf(scratch: &Scratch) -> Shelf {
        scratch.shelf("lookups").expect("a plain test shelf name")
    }

    fn folder(scratch: &Scratch) -> PathBuf {
        scratch.shelf_folder("lookups")
    }

    fn write(scratch: &Scratch, name: &str, text: &str) {
        let name = FileName::new(name).expect("a plain name");
        shelf(scratch)
            .put(&name, text.as_bytes(), Durability::Synced)
            .expect("the record is written");
    }

    fn ipv4(address: [u8; 4]) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(address))
    }

    fn at(seconds: Duration) -> SystemTime {
        UNIX_EPOCH + seconds
    }

    fn google() -> Registration {
        Registration {
            first_address: ipv4([8, 8, 8, 0]),
            last_address: ipv4([8, 8, 8, 255]),
            name: Some("GOGL".to_owned()),
            organization: Some("Google LLC".to_owned()),
            country: Some("US".to_owned()),
            abuse: Some("network-abuse@google.com".to_owned()),
            remarks: vec!["first remark".to_owned(), "second remark".to_owned()],
        }
    }

    fn fixed(cases: u32) -> ProptestConfig {
        ProptestConfig {
            cases,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    fn a_text() -> impl Strategy<Value = String> {
        prop::collection::vec(
            any::<char>().prop_filter("one line", |character| !matches!(character, '\r' | '\n')),
            0..12,
        )
        .prop_map(|characters| characters.into_iter().collect())
    }

    fn a_registration() -> impl Strategy<Value = Registration> {
        (any::<bool>(), any::<u128>(), any::<u128>())
            .prop_flat_map(|(is_ipv6, first, last)| {
                let (first, last) = if is_ipv6 {
                    (
                        IpAddr::V6(Ipv6Addr::from_bits(first)),
                        IpAddr::V6(Ipv6Addr::from_bits(last)),
                    )
                } else {
                    (
                        ipv4(
                            u32::try_from(first & u128::from(u32::MAX))
                                .expect("an address")
                                .to_be_bytes(),
                        ),
                        ipv4(
                            u32::try_from(last & u128::from(u32::MAX))
                                .expect("an address")
                                .to_be_bytes(),
                        ),
                    )
                };
                let (first, last) = if first <= last {
                    (first, last)
                } else {
                    (last, first)
                };
                (
                    Just(first),
                    Just(last),
                    prop::option::of(a_text()),
                    prop::option::of(a_text()),
                    prop::option::of(a_text()),
                    prop::option::of(a_text()),
                    prop::collection::vec(a_text(), 0..4),
                )
            })
            .prop_map(
                |(first, last, name, organization, country, abuse, remarks)| Registration {
                    first_address: first,
                    last_address: last,
                    name,
                    organization,
                    country,
                    abuse,
                    remarks,
                },
            )
    }

    #[test]
    fn keeps_each_answer_and_reads_it_back_while_it_is_valid() {
        let scratch = Scratch::new();
        let mut kept = Kept::new(shelf(&scratch), at(NOW));
        let now = at(NOW);
        let day = Duration::from_secs(72_883);
        kept.keep_registration(GOOGLE, &Settled::Found(google()), now);
        kept.keep_hostname(
            GOOGLE,
            &Settled::Found(ResolvedHostname::Verified("dns.google".to_owned())),
            day,
            now,
        );
        let later = at(NOW + Duration::from_hours(1));
        assert_eq!(
            kept.registration_answer(GOOGLE, later),
            Some(Settled::Found(google()))
        );
        assert_eq!(
            kept.hostname_answer(GOOGLE, later),
            Some(Settled::Found(ResolvedHostname::Verified(
                "dns.google".to_owned()
            )))
        );
        let other = ipv4([1, 2, 3, 4]);
        kept.keep_registration(other, &Settled::Nothing, now);
        kept.keep_hostname(
            other,
            &Settled::Found(ResolvedHostname::Unverified("spoofed.example".to_owned())),
            day,
            now,
        );
        assert_eq!(
            kept.registration_answer(other, later),
            Some(Settled::Nothing)
        );
        assert_eq!(
            kept.hostname_answer(other, later),
            Some(Settled::Found(ResolvedHostname::Unverified(
                "spoofed.example".to_owned()
            )))
        );
        let bare = ipv4([9, 9, 9, 9]);
        let unnamed = Registration {
            first_address: bare,
            last_address: bare,
            ..Registration::default()
        };
        kept.keep_registration(bare, &Settled::Found(unnamed.clone()), now);
        kept.keep_hostname(bare, &Settled::Nothing, day, now);
        assert_eq!(
            kept.registration_answer(bare, later),
            Some(Settled::Found(unnamed))
        );
        assert_eq!(kept.hostname_answer(bare, later), Some(Settled::Nothing));
    }

    #[test]
    fn keeps_when_each_answer_was_kept_for_its_source() {
        let scratch = Scratch::new();
        let now = at(NOW);
        let mut kept = Kept::new(shelf(&scratch), now);
        kept.keep_registration(GOOGLE, &Settled::Found(google()), now);
        kept.keep_hostname(
            GOOGLE,
            &Settled::Found(ResolvedHostname::Verified("dns.google".to_owned())),
            Duration::from_secs(72_883),
            now,
        );
        let later = at(NOW + Duration::from_hours(1));
        assert_eq!(
            kept.registration(GOOGLE, later).map(|found| found.at),
            Some(now)
        );
        assert_eq!(
            kept.hostname(GOOGLE, later).map(|found| found.at),
            Some(now)
        );
        let registration = shelf(&scratch)
            .read(
                &FileName::new("registration-8.8.8.8").expect("a plain name"),
                ANSWER_CEILING.0,
            )
            .expect("a read")
            .expect("a registration");
        let text = String::from_utf8(registration).expect("text");
        assert!(text.starts_with(&format!(
            "until {}\nkept {}\n",
            (NOW + KEPT_LIFETIME).as_secs(),
            NOW.as_secs()
        )));
    }

    #[test]
    fn dates_an_old_registration_as_its_lifetime_before_it_expires() {
        let scratch = Scratch::new();
        let valid = at(NOW + Duration::from_hours(1))
            .duration_since(UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs();
        write(
            &scratch,
            "registration-8.8.8.8",
            &format!("until {valid}\nfirst 8.8.8.0\nlast 8.8.8.255\n"),
        );
        let mut kept = Kept::new(shelf(&scratch), at(NOW));
        let kept_at = kept
            .registration(GOOGLE, at(NOW))
            .map(|found| found.at)
            .expect("an old registration still answers");
        let until = NOW + Duration::from_hours(1);
        assert_eq!(
            kept_at,
            at(until
                .checked_sub(KEPT_LIFETIME)
                .expect("the lifetime is shorter than the test's time"))
        );
    }

    #[test]
    fn refuses_an_old_hostname_it_cannot_date() {
        let scratch = Scratch::new();
        let valid = at(NOW + Duration::from_hours(1))
            .duration_since(UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs();
        write(
            &scratch,
            "hostname-8.8.8.8",
            &format!("until {valid}\nverified dns.google\n"),
        );
        let mut kept = Kept::new(shelf(&scratch), at(NOW));
        assert_eq!(kept.hostname(GOOGLE, at(NOW)), None);
    }

    #[test]
    fn keeps_every_word_it_writes_in_a_kept_file() {
        assert_eq!(
            Key::VARIANTS
                .iter()
                .copied()
                .map(Key::word)
                .collect::<Vec<_>>(),
            [
                "first",
                "last",
                "name",
                "organization",
                "country",
                "abuse",
                "remark"
            ]
        );
        for &key in Key::VARIANTS {
            assert_eq!(Key::named(key.word()), Some(key));
        }
        assert_eq!(
            KeptAnswer::VARIANTS
                .iter()
                .copied()
                .map(KeptAnswer::word)
                .collect::<Vec<_>>(),
            ["nothing", "verified", "unverified"]
        );
        for &answer in KeptAnswer::VARIANTS {
            assert_eq!(KeptAnswer::named(answer.word()), Some(answer));
        }
        assert_eq!(UNTIL, "until ");
    }

    #[test]
    fn reads_the_ends_of_a_registration_whatever_order_they_come_in() {
        let scratch = Scratch::new();
        let valid = at(NOW + Duration::from_hours(1))
            .duration_since(UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs();
        write(
            &scratch,
            "registration-8.8.8.8",
            &format!(
                "until {valid}\nlast 8.8.8.255\nfirst 8.8.8.0\nname GOGL\norganization Google LLC\ncountry US\nabuse network-abuse@google.com\nremark first remark\nremark second remark\n"
            ),
        );
        let mut kept = Kept::new(shelf(&scratch), at(NOW));
        assert_eq!(
            kept.registration_answer(GOOGLE, at(NOW)),
            Some(Settled::Found(google()))
        );
    }

    #[test]
    fn serves_a_registration_only_to_the_address_it_was_asked_about() {
        let scratch = Scratch::new();
        let mut kept = Kept::new(shelf(&scratch), at(NOW));
        let now = at(NOW);
        kept.keep_registration(GOOGLE, &Settled::Found(google()), now);
        let neighbour = ipv4([8, 8, 8, 9]);
        let later = at(NOW + Duration::from_hours(1));
        assert_eq!(
            kept.registration_answer(GOOGLE, later),
            Some(Settled::Found(google()))
        );
        assert_eq!(kept.registration_answer(neighbour, later), None);
        let mut restarted = Kept::new(shelf(&scratch), at(NOW));
        assert_eq!(
            restarted.registration_answer(GOOGLE, later),
            Some(Settled::Found(google()))
        );
        assert_eq!(restarted.registration(neighbour, later), None);
        assert_eq!(
            shelf(&scratch).names().expect("the names"),
            [FileName::new("registration-8.8.8.8").expect("a plain name")]
        );
    }

    #[test]
    fn keeps_an_ipv6_answer_under_a_file_name_windows_can_hold() {
        let scratch = Scratch::new();
        let mut kept = Kept::new(shelf(&scratch), at(NOW));
        let now = at(NOW);
        let peer = IpAddr::V6(
            "2001:4860:4860::8888"
                .parse::<Ipv6Addr>()
                .expect("an address"),
        );
        let registration = Registration {
            first_address: IpAddr::V6("2001:4860::".parse().expect("a block")),
            last_address: IpAddr::V6(
                "2001:4860:ffff:ffff:ffff:ffff:ffff:ffff"
                    .parse()
                    .expect("a block"),
            ),
            name: Some("GOOGLE".to_owned()),
            organization: Some("Google LLC".to_owned()),
            country: None,
            abuse: None,
            remarks: vec![],
        };
        kept.keep_registration(peer, &Settled::Found(registration.clone()), now);
        kept.keep_hostname(
            peer,
            &Settled::Found(ResolvedHostname::Verified("dns.google".to_owned())),
            Duration::from_secs(72_883),
            now,
        );
        let later = at(NOW + Duration::from_hours(1));
        assert_eq!(
            kept.registration_answer(peer, later),
            Some(Settled::Found(registration.clone()))
        );
        assert_eq!(
            kept.hostname_answer(peer, later),
            Some(Settled::Found(ResolvedHostname::Verified(
                "dns.google".to_owned()
            )))
        );
        assert_eq!(
            shelf(&scratch).names().expect("the names"),
            [
                FileName::new("hostname-20014860486000000000000000008888").expect("a plain name"),
                FileName::new("registration-20014860486000000000000000008888")
                    .expect("a plain name")
            ]
        );
        let mut restarted = Kept::new(shelf(&scratch), at(NOW));
        assert_eq!(
            restarted.registration_answer(peer, later),
            Some(Settled::Found(registration))
        );
    }

    #[test]
    fn keeps_the_latest_answer_for_an_address() {
        let scratch = Scratch::new();
        let mut kept = Kept::new(shelf(&scratch), at(NOW));
        let now = at(NOW);
        let narrow = Registration {
            first_address: GOOGLE,
            last_address: GOOGLE,
            organization: Some("Narrow".to_owned()),
            ..google()
        };
        kept.keep_registration(GOOGLE, &Settled::Found(google()), now);
        kept.keep_registration(GOOGLE, &Settled::Found(narrow.clone()), now);
        assert_eq!(
            kept.registration_answer(GOOGLE, now),
            Some(Settled::Found(narrow))
        );
    }

    #[test]
    fn keeps_nothing_with_no_lifetime_and_forgets_what_expires() {
        let scratch = Scratch::new();
        let mut kept = Kept::new(shelf(&scratch), at(NOW));
        let now = at(NOW);
        kept.keep_hostname(GOOGLE, &Settled::Nothing, Duration::ZERO, now);
        assert_eq!(kept.hostname_answer(GOOGLE, now), None);
        kept.keep_registration(GOOGLE, &Settled::Found(google()), now);
        kept.keep_registration(
            GOOGLE,
            &Settled::Found(google()),
            UNIX_EPOCH
                .checked_sub(Duration::from_hours(48))
                .unwrap_or(now),
        );
        let expired = at(NOW + KEPT_LIFETIME);
        assert_eq!(kept.registration_answer(GOOGLE, expired), None);
        assert_eq!(
            shelf(&scratch)
                .read(
                    &FileName::new("registration-8.8.8.8").expect("a plain name"),
                    ANSWER_CEILING.0,
                )
                .ok()
                .flatten(),
            None
        );
    }

    #[test]
    fn forgets_a_hostname_within_a_year_whatever_lifetime_its_record_claims() {
        let scratch = Scratch::new();
        let mut kept = Kept::new(shelf(&scratch), at(NOW));
        kept.keep_hostname(
            GOOGLE,
            &Settled::Found(ResolvedHostname::Verified("old-owner.example".to_owned())),
            crate::lookups::hostname::HOSTNAME_LIFETIME,
            at(NOW),
        );
        let a_year_later = at(NOW + Duration::from_hours(24 * 365));
        let mut restarted = Kept::new(shelf(&scratch), a_year_later);
        assert_eq!(restarted.hostname_answer(GOOGLE, a_year_later), None);
    }

    #[test]
    fn keeps_a_hostname_no_longer_than_the_ceiling_its_record_claims() {
        let scratch = Scratch::new();
        let mut kept = Kept::new(shelf(&scratch), at(NOW));
        kept.keep_hostname(
            GOOGLE,
            &Settled::Found(ResolvedHostname::Verified("old-owner.example".to_owned())),
            crate::lookups::hostname::HOSTNAME_LIFETIME,
            at(NOW),
        );
        let file = shelf(&scratch)
            .read(
                &FileName::new("hostname-8.8.8.8").expect("a plain name"),
                ANSWER_CEILING.0,
            )
            .expect("a read")
            .expect("a hostname");
        let text = String::from_utf8(file).expect("text");
        assert!(text.starts_with(&format!(
            "until {}\nkept {}\n",
            (NOW + KEPT_LIFETIME).as_secs(),
            NOW.as_secs()
        )));
    }

    #[test]
    fn forgets_a_hostname_file_dated_past_the_ceiling() {
        let scratch = Scratch::new();
        let until = at(NOW + Duration::from_hours(25))
            .duration_since(UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs();
        write(
            &scratch,
            "hostname-8.8.8.8",
            &format!(
                "until {until}\nkept {}\nverified old-owner.example\n",
                NOW.as_secs()
            ),
        );
        let mut kept = Kept::new(shelf(&scratch), at(NOW));
        assert_eq!(kept.hostname_answer(GOOGLE, at(NOW)), None);
        assert!(!folder(&scratch).join("hostname-8.8.8.8").exists());
    }

    #[test]
    fn forgets_a_hostname_when_its_own_lifetime_ends_first() {
        let scratch = Scratch::new();
        let mut kept = Kept::new(shelf(&scratch), at(NOW));
        let hostname = ResolvedHostname::Verified("dns.google".to_owned());
        kept.keep_hostname(
            GOOGLE,
            &Settled::Found(hostname.clone()),
            Duration::from_hours(1),
            at(NOW),
        );
        assert_eq!(
            kept.hostname_answer(GOOGLE, at(NOW + Duration::from_mins(59))),
            Some(Settled::Found(hostname))
        );
        assert_eq!(
            kept.hostname_answer(GOOGLE, at(NOW + Duration::from_hours(1))),
            None
        );
    }

    #[test]
    fn refuses_a_dated_hostname_line_it_cannot_read() {
        let scratch = Scratch::new();
        let kept = at(NOW + Duration::from_hours(1))
            .duration_since(UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs();
        write(
            &scratch,
            "hostname-8.8.8.8",
            &format!("until {kept}\nkept {kept}\nverified dns.google\nextra\n"),
        );
        write(
            &scratch,
            "hostname-8.8.4.4",
            &format!("until {kept}\nkept {kept}\nnothing extra\n"),
        );
        let mut reader = Kept::new(shelf(&scratch), at(NOW));
        assert_eq!(reader.hostname(GOOGLE, at(NOW)), None);
        assert_eq!(reader.hostname(ipv4([8, 8, 4, 4]), at(NOW)), None);
    }

    #[test]
    fn writes_no_file_for_a_time_it_cannot_write() {
        let scratch = Scratch::new();
        let mut kept = Kept::new(shelf(&scratch), at(NOW));
        let name = FileName::new("a-list").expect("a plain name");
        kept.store(&name, &[], None, at(NOW));
        kept.store(
            &name,
            &[],
            Some(at(NOW)),
            UNIX_EPOCH - Duration::from_secs(1),
        );
        assert_eq!(shelf(&scratch).names().expect("the names"), []);
    }

    #[test]
    fn refuses_a_record_it_cannot_trust() {
        let scratch = Scratch::new();
        let now = at(NOW);
        for (name, text) in [
            ("hostname-8.8.8.8", "until soon\nverified dns.google\n"),
            (
                "hostname-8.8.4.4",
                "until 18446744073709551615\nverified dns.google\n",
            ),
            ("hostname-8.8.8.9", "until 1762503600\nnothing extra\n"),
            (
                "hostname-1.1.1.1",
                "until 1762503600\nverified a.example\nverified b.example\n",
            ),
            (
                "registration-8.8.8.8",
                "until 1762503600\nfirst 8.8.8.0\nlast 8.8.8.255\nowner someone\n",
            ),
            (
                "registration-8.8.4.4",
                "until 1762503600\nfirst 1.1.1.0\nlast 1.1.1.255\n",
            ),
            ("registration-1.1.1.1", "until 1762503600\nfirst 1.1.1.0\n"),
            (
                "registration-9.9.9.9",
                "until 1762503600\nfirst nine\nlast 9.9.9.9\n",
            ),
            ("registration-2.2.2.2", "\u{ff}"),
            ("registration-3.3.3.3", "until 1762503600\nnothing\n"),
        ] {
            write(&scratch, name, text);
        }
        let mut kept = Kept::new(shelf(&scratch), at(NOW));
        for address in [
            GOOGLE,
            ipv4([8, 8, 4, 4]),
            ipv4([8, 8, 8, 9]),
            ipv4([1, 1, 1, 1]),
        ] {
            assert_eq!(kept.hostname_answer(address, now), None, "{address}");
        }
        for address in [
            GOOGLE,
            ipv4([8, 8, 4, 4]),
            ipv4([1, 1, 1, 1]),
            ipv4([9, 9, 9, 9]),
            ipv4([2, 2, 2, 2]),
        ] {
            assert_eq!(kept.registration_answer(address, now), None, "{address}");
        }
    }

    #[test]
    fn forgets_an_answer_kept_while_the_clock_ran_ahead() {
        let scratch = Scratch::new();
        let mut kept = Kept::new(shelf(&scratch), at(NOW));
        let ahead = at(NOW + Duration::from_hours(24 * 365));
        kept.keep_registration(GOOGLE, &Settled::Found(google()), ahead);
        assert_eq!(kept.registration_answer(GOOGLE, at(NOW)), None);
    }

    #[test]
    fn reports_a_kept_answer_it_cannot_read() {
        let scratch = Scratch::new();
        let blocked = folder(&scratch).join("hostname-8.8.8.8");
        fs::create_dir_all(&blocked).expect("a folder where the kept answer belongs");
        let mut kept = Kept::new(shelf(&scratch), at(NOW));
        assert_eq!(kept.hostname_answer(GOOGLE, at(NOW)), None);
        assert!(matches!(
            kept.problem(),
            Some(LookupProblem::KeptReading(_))
        ));
    }

    #[test]
    fn starts_past_a_kept_answer_longer_than_its_longest() {
        let scratch = Scratch::new();
        let folder = folder(&scratch);
        fs::create_dir_all(&folder).expect("the shelf folder is made");
        fs::write(
            folder.join("registration-8.8.8.8"),
            vec![b'a'; usize::try_from(ANSWER_CEILING.0).expect("a length") + 1],
        )
        .expect("the oversized answer is written");
        let valid = at(NOW + Duration::from_hours(1))
            .duration_since(UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs();
        write(
            &scratch,
            "hostname-8.8.4.4",
            &format!(
                "until {valid}\nkept {}\nverified dns.google\n",
                NOW.as_secs()
            ),
        );
        write(
            &scratch,
            "registration-8.8.4.4",
            &format!(
                "until {valid}\nkept {}\nfirst 8.8.4.0\nlast 8.8.4.255\n",
                NOW.as_secs()
            ),
        );
        let mut kept = Kept::new(shelf(&scratch), at(NOW));
        assert!(matches!(
            kept.problem(),
            Some(LookupProblem::KeptReading(_))
        ));
        assert_eq!(
            kept.hostname_answer(ipv4([8, 8, 4, 4]), at(NOW)),
            Some(Settled::Found(ResolvedHostname::Verified(
                "dns.google".to_owned()
            )))
        );
        assert_eq!(
            kept.registration_answer(ipv4([8, 8, 4, 4]), at(NOW)),
            Some(Settled::Found(Registration {
                first_address: ipv4([8, 8, 4, 0]),
                last_address: ipv4([8, 8, 4, 255]),
                ..Registration::default()
            }))
        );
    }

    #[test]
    fn reports_a_kept_answer_that_is_not_text() {
        let scratch = Scratch::new();
        let folder = folder(&scratch);
        fs::create_dir_all(&folder).expect("the shelf folder is made");
        fs::write(folder.join("hostname-8.8.8.8"), [0xff]).expect("the bytes are written");
        let mut kept = Kept::new(shelf(&scratch), at(NOW));
        assert_eq!(kept.hostname_answer(GOOGLE, at(NOW)), None);
        assert!(matches!(kept.problem(), Some(LookupProblem::KeptText(_))));
    }

    #[test]
    fn reports_a_kept_answer_it_cannot_write() {
        let scratch = Scratch::new();
        let blocked = folder(&scratch).join("hostname-8.8.8.8");
        fs::create_dir_all(&blocked).expect("a folder where the kept answer belongs");
        let mut kept = Kept::new(shelf(&scratch), at(NOW));
        kept.keep_hostname(GOOGLE, &Settled::Nothing, Duration::from_hours(1), at(NOW));
        assert!(matches!(kept.problem(), Some(LookupProblem::KeptSaving(_))));
        fs::remove_dir(&blocked).expect("the folder is taken");
        kept.keep_hostname(GOOGLE, &Settled::Nothing, Duration::from_hours(1), at(NOW));
        assert_eq!(kept.problem(), None);
    }

    #[test]
    fn sweeps_an_expired_answer_at_the_start() {
        let scratch = Scratch::new();
        write(
            &scratch,
            "hostname-8.8.8.8",
            "until 1\nverified dns.google\n",
        );
        let valid = at(NOW + Duration::from_hours(1))
            .duration_since(UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs();
        write(
            &scratch,
            "hostname-8.8.4.4",
            &format!("until {valid}\nverified dns.google\n"),
        );
        let kept = Kept::new(shelf(&scratch), at(NOW));
        assert_eq!(kept.problem(), None);
        assert!(!folder(&scratch).join("hostname-8.8.8.8").exists());
        assert!(folder(&scratch).join("hostname-8.8.4.4").exists());
    }

    #[cfg(unix)]
    #[test]
    fn reports_a_cache_it_cannot_list() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new();
        write(&scratch, "hostname-8.8.8.8", "until 1762503600\nnothing\n");
        let folder = folder(&scratch);
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o000))
            .expect("the folder is closed");
        let kept = Kept::new(shelf(&scratch), at(NOW));
        let problem = kept.problem().cloned();
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o755))
            .expect("the folder is open again");
        assert!(
            matches!(problem, Some(LookupProblem::KeptListing(_))),
            "{problem:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn reports_an_expired_answer_it_cannot_remove() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new();
        write(
            &scratch,
            "hostname-8.8.8.8",
            "until 1\nverified dns.google\n",
        );
        let folder = folder(&scratch);
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o555))
            .expect("the folder is read-only");
        let kept = Kept::new(shelf(&scratch), at(NOW));
        assert!(matches!(
            kept.problem(),
            Some(LookupProblem::KeptRemoving(_))
        ));
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o755))
            .expect("the folder is writable again");
    }

    proptest! {
        #![proptest_config(fixed(256))]

        #[test]
        fn reads_back_every_registration_it_writes(registration in a_registration()) {
            let text = found_lines(&registration).join("\n");
            prop_assert_eq!(
                read_registration(&text, registration.first_address),
                Some(Settled::Found(registration)),
                "{}",
                text
            );
        }

        #[test]
        fn reads_any_registration_text_without_panicking(text in any::<String>(), address in any::<u32>()) {
            let _ = read_registration(&text, ipv4(address.to_be_bytes()));
            let _ = lines(&text);
        }
    }

    proptest! {
        #![proptest_config(fixed(64))]

        #[test]
        fn keeps_every_hostname_it_is_given(name in a_text(), is_verified in any::<bool>()) {
            let scratch = Scratch::new();
            let mut kept = Kept::new(shelf(&scratch), at(NOW));
            let answer = if is_verified {
                ResolvedHostname::Verified(name.clone())
            } else {
                ResolvedHostname::Unverified(name.clone())
            };
            kept.keep_hostname(
                GOOGLE,
                &Settled::Found(answer.clone()),
                Duration::from_hours(1),
                at(NOW),
            );
            prop_assert_eq!(
                kept.hostname_answer(GOOGLE, at(NOW + Duration::from_mins(1))),
                Some(Settled::Found(answer))
            );
        }
    }
}
