use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::hostname::HOSTNAME_LIFETIME;
use super::ranges::{Range, Ranges};
use super::{Registration, ResolvedHostname, Settled};
use crate::cache::{Durability, FileName, Shelf};

const REGISTRATION_LIFETIME: Duration = Duration::from_hours(24);
const UNTIL: &str = "until ";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    const ALL: [Self; 7] = [
        Self::First,
        Self::Last,
        Self::Name,
        Self::Organization,
        Self::Country,
        Self::Abuse,
        Self::Remark,
    ];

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
        Self::ALL.into_iter().find(|key| key.word() == word)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeptAnswer {
    Nothing,
    Verified,
    Unverified,
}

impl KeptAnswer {
    const ALL: [Self; 3] = [Self::Nothing, Self::Verified, Self::Unverified];

    const fn word<'word>(self) -> &'word str {
        match self {
            Self::Nothing => "nothing",
            Self::Verified => "verified",
            Self::Unverified => "unverified",
        }
    }

    fn named(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|answer| answer.word() == word)
    }
}

pub(crate) struct Kept {
    shelf: Shelf,
    problem: Option<String>,
    registrations: Ranges<FileName>,
}

impl Kept {
    pub(crate) fn new(shelf: Shelf, now: SystemTime) -> Self {
        let mut kept = Self {
            shelf,
            problem: None,
            registrations: Ranges::default(),
        };
        kept.sweep(now);
        for name in kept.names() {
            if let Some((range, name)) = registration_file(&name) {
                kept.registrations.insert(range, name);
            }
        }
        kept
    }

    pub(crate) fn problem(&self) -> Option<&str> {
        self.problem.as_deref()
    }

    pub(crate) fn hostname(
        &mut self,
        address: IpAddr,
        now: SystemTime,
    ) -> Option<Settled<ResolvedHostname>> {
        let text = self.load(&name("hostname", address)?, now, HOSTNAME_LIFETIME)?;
        let lines = lines(&text);
        let [(word, saved)] = lines.as_slice() else {
            return None;
        };
        match (KeptAnswer::named(word)?, *saved) {
            (KeptAnswer::Nothing, "") => Some(Settled::Nothing),
            (KeptAnswer::Verified, name) => {
                Some(Settled::Found(ResolvedHostname::Verified(name.to_owned())))
            }
            (KeptAnswer::Unverified, name) => Some(Settled::Found(ResolvedHostname::Unverified(
                name.to_owned(),
            ))),
            (KeptAnswer::Nothing, _) => None,
        }
    }

    pub(crate) fn registration(
        &mut self,
        address: IpAddr,
        now: SystemTime,
    ) -> Option<Settled<Registration>> {
        let names: Vec<FileName> = self.registrations.covering(address).cloned().collect();
        for name in names {
            if let Some(text) = self.load(&name, now, REGISTRATION_LIFETIME)
                && let Some(registration) = read_registration(&text, address)
            {
                return Some(registration);
            }
        }
        None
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
            self.store(&name, &[line], now.checked_add(lifetime));
        }
    }

    pub(crate) fn keep_registration(
        &mut self,
        address: IpAddr,
        registration: &Settled<Registration>,
        now: SystemTime,
    ) {
        let until = now.checked_add(REGISTRATION_LIFETIME);
        match registration {
            Settled::Found(found) => {
                if let Some(name) = range_name(found.range()) {
                    self.store(&name, &found_lines(found), until);
                    self.registrations.insert(found.range(), name);
                }
            }
            Settled::Nothing => {
                if let Some(name) = name("registration", address) {
                    self.store(&name, &[KeptAnswer::Nothing.word().to_owned()], until);
                    self.registrations.insert(
                        Range {
                            first: address,
                            last: address,
                        },
                        name,
                    );
                }
            }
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
                self.problem = Some(format!(
                    "Sniffer couldn't list its kept lookup answers: {error}"
                ));
                Vec::new()
            }
        }
    }

    fn text(&mut self, name: &FileName) -> Option<String> {
        let bytes = match self.shelf.read(name) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return None,
            Err(error) => {
                self.problem = Some(format!(
                    "Sniffer couldn't read a kept lookup answer: {error}"
                ));
                return None;
            }
        };
        match String::from_utf8(bytes) {
            Ok(text) => Some(text),
            Err(error) => {
                self.problem = Some(format!(
                    "Sniffer couldn't read a kept lookup answer, since it isn't text: {error}"
                ));
                None
            }
        }
    }

    fn load(&mut self, name: &FileName, now: SystemTime, longest: Duration) -> Option<String> {
        let text = self.text(name)?;
        let (first, rest) = text.split_once('\n')?;
        let until = first
            .strip_prefix(UNTIL)
            .and_then(|seconds| seconds.parse().ok())
            .and_then(|seconds| UNIX_EPOCH.checked_add(Duration::from_secs(seconds)));
        if until.is_none_or(|until| {
            until <= now
                || now
                    .checked_add(longest)
                    .is_some_and(|latest| until > latest)
        }) {
            self.remove(name);
            return None;
        }
        Some(rest.to_owned())
    }

    fn remove(&mut self, name: &FileName) {
        if let Some(error) = self.shelf.remove(name).err() {
            self.problem = Some(format!(
                "Sniffer couldn't remove an expired lookup answer: {error}"
            ));
        }
    }

    fn store(&mut self, name: &FileName, lines: &[String], until: Option<SystemTime>) {
        let Some(seconds) = until
            .and_then(|until| until.duration_since(UNIX_EPOCH).ok())
            .map(|since| since.as_secs())
        else {
            return;
        };
        let text = format!("{UNTIL}{seconds}\n{}\n", lines.join("\n"));
        match self.shelf.put(name, text.as_bytes(), Durability::Unsynced) {
            Ok(()) => self.problem = None,
            Err(error) => {
                self.problem = Some(format!("Sniffer couldn't keep a lookup answer: {error}"));
            }
        }
    }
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

fn registration_file(name: &FileName) -> Option<(Range, FileName)> {
    let rest = name.text().strip_prefix("registration-")?;
    if let Some((first, last)) = rest.split_once('-') {
        let first = address_from_text(first)?;
        let last = address_from_text(last)?;
        (first.is_ipv4() == last.is_ipv4() && first <= last)
            .then(|| (Range { first, last }, name.clone()))
    } else {
        let address = address_from_text(rest)?;
        Some((
            Range {
                first: address,
                last: address,
            },
            name.clone(),
        ))
    }
}

fn range_name(range: Range) -> Option<FileName> {
    FileName::new(&format!(
        "registration-{}-{}",
        address_text(range.first),
        address_text(range.last)
    ))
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

fn address_from_text(text: &str) -> Option<IpAddr> {
    if let Ok(address) = text.parse::<IpAddr>() {
        return Some(address);
    }
    (text.len() == 32)
        .then(|| u128::from_str_radix(text, 16).ok())
        .flatten()
        .map(|bits| IpAddr::V6(Ipv6Addr::from_bits(bits)))
}

fn lines(text: &str) -> Vec<(&str, &str)> {
    text.lines()
        .map(|line| line.split_once(' ').unwrap_or((line, "")))
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use std::{env, fs, process};

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{
        Kept, KeptAnswer, Key, REGISTRATION_LIFETIME, UNTIL, found_lines, lines, read_registration,
    };
    use crate::cache::{Durability, FileName, Shelf};
    use crate::folders::Folders;
    use crate::lookups::{Registration, ResolvedHostname, Settled};
    use crate::test_support::GOOGLE as GOOGLE_IPV4;

    const GOOGLE: IpAddr = IpAddr::V4(GOOGLE_IPV4);
    const NOW: Duration = Duration::from_mins(29_375_000);

    pub(crate) struct Scratch(pub(crate) PathBuf);

    impl Scratch {
        pub(crate) fn new(name: &str) -> Self {
            let path = env::temp_dir().join(format!("sniffer-lookups-{name}-{}", process::id()));
            let _ = fs::remove_dir_all(&path);
            Self(path)
        }

        pub(crate) fn shelf(&self) -> Shelf {
            let folders = Folders::under(&self.0.join("Roaming"), &self.0.join("Local"));
            Shelf::open(&folders, &FileName::new("lookups").expect("a plain name"))
        }

        fn write(&self, name: &str, text: &str) {
            let name = FileName::new(name).expect("a plain name");
            self.shelf()
                .put(&name, text.as_bytes(), Durability::Synced)
                .expect("the record is written");
        }

        fn folder(&self) -> PathBuf {
            self.0
                .join("Local")
                .join("Sniffer")
                .join("Cache")
                .join("lookups")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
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
        let scratch = Scratch::new("round-trip");
        let mut kept = Kept::new(scratch.shelf(), at(NOW));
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
            kept.registration(GOOGLE, later),
            Some(Settled::Found(google()))
        );
        assert_eq!(
            kept.hostname(GOOGLE, later),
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
        assert_eq!(kept.registration(other, later), Some(Settled::Nothing));
        assert_eq!(
            kept.hostname(other, later),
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
            kept.registration(bare, later),
            Some(Settled::Found(unnamed))
        );
        assert_eq!(kept.hostname(bare, later), Some(Settled::Nothing));
    }

    #[test]
    fn keeps_every_word_it_writes_in_a_kept_file() {
        assert_eq!(
            Key::ALL.map(Key::word),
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
        for key in Key::ALL {
            assert_eq!(Key::named(key.word()), Some(key));
        }
        assert_eq!(
            KeptAnswer::ALL.map(KeptAnswer::word),
            ["nothing", "verified", "unverified"]
        );
        for answer in KeptAnswer::ALL {
            assert_eq!(KeptAnswer::named(answer.word()), Some(answer));
        }
        assert_eq!(UNTIL, "until ");
    }

    #[test]
    fn reads_the_ends_of_a_registration_whatever_order_they_come_in() {
        let scratch = Scratch::new("end-order");
        let valid = at(NOW + Duration::from_hours(1))
            .duration_since(UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs();
        scratch.write(
            "registration-8.8.8.8",
            &format!(
                "until {valid}\nlast 8.8.8.255\nfirst 8.8.8.0\nname GOGL\norganization Google LLC\ncountry US\nabuse network-abuse@google.com\nremark first remark\nremark second remark\n"
            ),
        );
        let mut kept = Kept::new(scratch.shelf(), at(NOW));
        assert_eq!(
            kept.registration(GOOGLE, at(NOW)),
            Some(Settled::Found(google()))
        );
    }

    #[test]
    fn serves_one_answer_to_every_address_in_its_range() {
        let scratch = Scratch::new("range");
        let mut kept = Kept::new(scratch.shelf(), at(NOW));
        let now = at(NOW);
        let day = Duration::from_secs(72_883);
        kept.keep_registration(GOOGLE, &Settled::Found(google()), now);
        kept.keep_hostname(
            GOOGLE,
            &Settled::Found(ResolvedHostname::Verified("dns.google".to_owned())),
            day,
            now,
        );
        let neighbour = ipv4([8, 8, 8, 9]);
        let later = at(NOW + Duration::from_hours(1));
        assert_eq!(
            kept.registration(neighbour, later),
            Some(Settled::Found(google()))
        );
        let mut restarted = Kept::new(scratch.shelf(), at(NOW));
        assert_eq!(
            restarted.registration(neighbour, later),
            Some(Settled::Found(google()))
        );
        assert_eq!(
            scratch.shelf().names().expect("the names"),
            [
                FileName::new("hostname-8.8.8.8").expect("a plain name"),
                FileName::new("registration-8.8.8.0-8.8.8.255").expect("a plain name")
            ]
        );
    }

    #[test]
    fn keeps_an_ipv6_answer_under_a_file_name_windows_can_hold() {
        let scratch = Scratch::new("ipv6");
        let mut kept = Kept::new(scratch.shelf(), at(NOW));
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
            kept.registration(peer, later),
            Some(Settled::Found(registration.clone()))
        );
        assert_eq!(
            kept.hostname(peer, later),
            Some(Settled::Found(ResolvedHostname::Verified(
                "dns.google".to_owned()
            )))
        );
        assert_eq!(
            scratch.shelf().names().expect("the names"),
            [
                FileName::new("hostname-20014860486000000000000000008888").expect("a plain name"),
                FileName::new(
                    "registration-20014860000000000000000000000000-20014860ffffffffffffffffffffffff"
                )
                .expect("a plain name")
            ]
        );
        let mut restarted = Kept::new(scratch.shelf(), at(NOW));
        assert_eq!(
            restarted.registration(peer, later),
            Some(Settled::Found(registration))
        );
    }

    #[test]
    fn prefers_the_narrower_range_for_an_address_inside_both() {
        let scratch = Scratch::new("narrow");
        let mut kept = Kept::new(scratch.shelf(), at(NOW));
        let now = at(NOW);
        let narrow = Registration {
            first_address: GOOGLE,
            last_address: GOOGLE,
            organization: Some("Narrow".to_owned()),
            ..google()
        };
        kept.keep_registration(GOOGLE, &Settled::Found(google()), now);
        kept.keep_registration(GOOGLE, &Settled::Found(narrow.clone()), now);
        assert_eq!(kept.registration(GOOGLE, now), Some(Settled::Found(narrow)));
    }

    #[test]
    fn falls_back_to_a_wider_answer_when_a_narrower_one_expired() {
        let scratch = Scratch::new("fallback");
        let valid = at(NOW + Duration::from_hours(1))
            .duration_since(UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs();
        scratch.write(
            "registration-8.8.8.8",
            &format!("until {valid}\nfirst 8.8.8.8\nlast 8.8.8.8\n"),
        );
        let mut kept = Kept::new(scratch.shelf(), at(NOW));
        let now = at(NOW);
        kept.keep_registration(GOOGLE, &Settled::Found(google()), now);
        let later = at(NOW + Duration::from_hours(2));
        assert_eq!(
            kept.registration(GOOGLE, later),
            Some(Settled::Found(google()))
        );
    }

    #[test]
    fn keeps_nothing_with_no_lifetime_and_forgets_what_expires() {
        let scratch = Scratch::new("expiry");
        let mut kept = Kept::new(scratch.shelf(), at(NOW));
        let now = at(NOW);
        kept.keep_hostname(GOOGLE, &Settled::Nothing, Duration::ZERO, now);
        assert_eq!(kept.hostname(GOOGLE, now), None);
        kept.keep_registration(GOOGLE, &Settled::Found(google()), now);
        kept.keep_registration(
            GOOGLE,
            &Settled::Found(google()),
            UNIX_EPOCH
                .checked_sub(Duration::from_hours(48))
                .unwrap_or(now),
        );
        let expired = at(NOW + REGISTRATION_LIFETIME);
        assert_eq!(kept.registration(GOOGLE, expired), None);
        assert_eq!(
            scratch
                .shelf()
                .read(&FileName::new("registration-8.8.8.8").expect("a plain name"))
                .ok()
                .flatten(),
            None
        );
    }

    #[test]
    fn refuses_a_record_it_cannot_trust() {
        let scratch = Scratch::new("garbled");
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
            scratch.write(name, text);
        }
        let mut kept = Kept::new(scratch.shelf(), at(NOW));
        for address in [
            GOOGLE,
            ipv4([8, 8, 4, 4]),
            ipv4([8, 8, 8, 9]),
            ipv4([1, 1, 1, 1]),
        ] {
            assert_eq!(kept.hostname(address, now), None, "{address}");
        }
        for address in [
            GOOGLE,
            ipv4([8, 8, 4, 4]),
            ipv4([1, 1, 1, 1]),
            ipv4([9, 9, 9, 9]),
            ipv4([2, 2, 2, 2]),
        ] {
            assert_eq!(kept.registration(address, now), None, "{address}");
        }
    }

    #[test]
    fn forgets_an_answer_kept_while_the_clock_ran_ahead() {
        let scratch = Scratch::new("clock");
        let mut kept = Kept::new(scratch.shelf(), at(NOW));
        let ahead = at(NOW + Duration::from_hours(24 * 365));
        kept.keep_registration(GOOGLE, &Settled::Found(google()), ahead);
        assert_eq!(kept.registration(GOOGLE, at(NOW)), None);
    }

    #[test]
    fn reports_a_kept_answer_it_cannot_read() {
        let scratch = Scratch::new("unreadable-answer");
        let blocked = scratch.folder().join("hostname-8.8.8.8");
        fs::create_dir_all(&blocked).expect("a folder where the kept answer belongs");
        let mut kept = Kept::new(scratch.shelf(), at(NOW));
        assert_eq!(kept.hostname(GOOGLE, at(NOW)), None);
        let problem = kept.problem().map(str::to_owned);
        assert!(
            problem
                .as_deref()
                .is_some_and(|problem| problem.contains("couldn't read")),
            "{problem:?}"
        );
    }

    #[test]
    fn reports_a_kept_answer_that_is_not_text() {
        let scratch = Scratch::new("unreadable-text");
        let folder = scratch.folder();
        fs::create_dir_all(&folder).expect("the shelf folder is made");
        fs::write(folder.join("hostname-8.8.8.8"), [0xff]).expect("the bytes are written");
        let mut kept = Kept::new(scratch.shelf(), at(NOW));
        assert_eq!(kept.hostname(GOOGLE, at(NOW)), None);
        let problem = kept.problem().map(str::to_owned);
        assert!(
            problem
                .as_deref()
                .is_some_and(|problem| problem.contains("isn't text")),
            "{problem:?}"
        );
    }

    #[test]
    fn reports_a_kept_answer_it_cannot_write() {
        let scratch = Scratch::new("unwritable-answer");
        let blocked = scratch.folder().join("hostname-8.8.8.8");
        fs::create_dir_all(&blocked).expect("a folder where the kept answer belongs");
        let mut kept = Kept::new(scratch.shelf(), at(NOW));
        kept.keep_hostname(GOOGLE, &Settled::Nothing, Duration::from_hours(1), at(NOW));
        let problem = kept.problem().map(str::to_owned);
        assert!(
            problem
                .as_deref()
                .is_some_and(|problem| problem.contains("couldn't keep")),
            "{problem:?}"
        );
        fs::remove_dir(&blocked).expect("the folder is taken");
        kept.keep_hostname(GOOGLE, &Settled::Nothing, Duration::from_hours(1), at(NOW));
        assert_eq!(kept.problem(), None);
    }

    #[test]
    fn sweeps_an_expired_answer_at_the_start() {
        let scratch = Scratch::new("start-sweep");
        scratch.write("hostname-8.8.8.8", "until 1\nverified dns.google\n");
        let valid = at(NOW + Duration::from_hours(1))
            .duration_since(UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs();
        scratch.write(
            "hostname-8.8.4.4",
            &format!("until {valid}\nverified dns.google\n"),
        );
        let kept = Kept::new(scratch.shelf(), at(NOW));
        assert_eq!(kept.problem(), None);
        assert!(!scratch.folder().join("hostname-8.8.8.8").exists());
        assert!(scratch.folder().join("hostname-8.8.4.4").exists());
    }

    #[cfg(unix)]
    #[test]
    fn reports_a_cache_it_cannot_list() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new("unlistable");
        scratch.write("hostname-8.8.8.8", "until 1762503600\nnothing\n");
        let folder = scratch.folder();
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o000))
            .expect("the folder is closed");
        let kept = Kept::new(scratch.shelf(), at(NOW));
        let problem = kept.problem().map(str::to_owned);
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o755))
            .expect("the folder is open again");
        assert!(
            problem
                .as_deref()
                .is_some_and(|problem| problem.contains("couldn't list")),
            "{problem:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn reports_an_expired_answer_it_cannot_remove() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new("unremovable");
        scratch.write("hostname-8.8.8.8", "until 1\nverified dns.google\n");
        let folder = scratch.folder();
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o555))
            .expect("the folder is read-only");
        let kept = Kept::new(scratch.shelf(), at(NOW));
        let problem = kept.problem().map(str::to_owned);
        assert!(
            problem
                .as_deref()
                .is_some_and(|problem| problem.contains("couldn't remove")),
            "{problem:?}"
        );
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
            let scratch = Scratch::new("hostname-property");
            let mut kept = Kept::new(scratch.shelf(), at(NOW));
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
                kept.hostname(GOOGLE, at(NOW + Duration::from_mins(1))),
                Some(Settled::Found(answer))
            );
        }
    }
}
