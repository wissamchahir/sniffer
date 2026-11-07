use std::io::Write;
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{Hostname, Lookup, Registration};
use crate::cache::{FileName, Shelf, Written};

pub(crate) const REGISTRATION_LIFETIME: Duration = Duration::from_hours(24);
const HOSTNAME_LIFETIME: Duration = Duration::from_secs(i32::MAX.unsigned_abs() as u64);

pub(crate) struct Kept {
    shelf: Shelf,
}

impl Kept {
    pub(crate) fn new(shelf: Shelf) -> Self {
        Self { shelf }
    }

    pub(crate) fn hostname(&self, address: Ipv4Addr, now: SystemTime) -> Option<Lookup<Hostname>> {
        let text = self.load(&name("hostname", address)?, now, HOSTNAME_LIFETIME)?;
        match lines(&text).as_slice() {
            [("nothing", "")] => Some(Lookup::Nothing),
            [("verified", name)] => Some(Lookup::Found(Hostname::Verified((*name).to_owned()))),
            [("unverified", name)] => Some(Lookup::Found(Hostname::Unverified((*name).to_owned()))),
            _ => None,
        }
    }

    pub(crate) fn registration(
        &self,
        address: Ipv4Addr,
        now: SystemTime,
    ) -> Option<Lookup<Registration>> {
        let text = self.load(&name("registration", address)?, now, REGISTRATION_LIFETIME)?;
        let lines = lines(&text);
        if lines == [("nothing", "")] {
            return Some(Lookup::Nothing);
        }
        let mut found = Registration {
            first: Ipv4Addr::UNSPECIFIED,
            last: Ipv4Addr::UNSPECIFIED,
            name: None,
            organization: None,
            country: None,
            abuse: None,
            remarks: Vec::new(),
        };
        let (mut has_first, mut has_last) = (false, false);
        for (key, text) in lines {
            let owned = Some(text.to_owned());
            match key {
                "first" => (found.first, has_first) = (text.parse().ok()?, true),
                "last" => (found.last, has_last) = (text.parse().ok()?, true),
                "name" => found.name = owned,
                "organization" => found.organization = owned,
                "country" => found.country = owned,
                "abuse" => found.abuse = owned,
                "remark" => found.remarks.push(text.to_owned()),
                _ => return None,
            }
        }
        (has_first && has_last && found.contains(address)).then_some(Lookup::Found(found))
    }

    pub(crate) fn keep_hostname(
        &self,
        address: Ipv4Addr,
        hostname: &Lookup<Hostname>,
        lifetime: Duration,
        now: SystemTime,
    ) {
        let line = match hostname {
            Lookup::Found(Hostname::Verified(name)) => format!("verified {name}"),
            Lookup::Found(Hostname::Unverified(name)) => format!("unverified {name}"),
            Lookup::Nothing => "nothing".to_owned(),
            Lookup::Waiting | Lookup::Offline | Lookup::Failed(_) => return,
        };
        if !lifetime.is_zero()
            && let Some(name) = name("hostname", address)
        {
            self.store(&name, &[line], now.checked_add(lifetime));
        }
    }

    pub(crate) fn keep_registration(
        &self,
        address: Ipv4Addr,
        registration: &Lookup<Registration>,
        now: SystemTime,
    ) {
        let lines = match registration {
            Lookup::Found(found) => [
                Some(format!("first {}", found.first)),
                Some(format!("last {}", found.last)),
                found.name.as_ref().map(|text| format!("name {text}")),
                found
                    .organization
                    .as_ref()
                    .map(|text| format!("organization {text}")),
                found.country.as_ref().map(|text| format!("country {text}")),
                found.abuse.as_ref().map(|text| format!("abuse {text}")),
            ]
            .into_iter()
            .flatten()
            .chain(
                found
                    .remarks
                    .iter()
                    .map(|remark| format!("remark {remark}")),
            )
            .collect(),
            Lookup::Nothing => vec!["nothing".to_owned()],
            Lookup::Waiting | Lookup::Offline | Lookup::Failed(_) => return,
        };
        if let Some(name) = name("registration", address) {
            self.store(&name, &lines, now.checked_add(REGISTRATION_LIFETIME));
        }
    }

    fn load(&self, name: &FileName, now: SystemTime, longest: Duration) -> Option<String> {
        let text = String::from_utf8(self.shelf.read(name).ok()??).ok()?;
        let (first, rest) = text.split_once('\n')?;
        let until = first
            .strip_prefix("until ")?
            .parse()
            .ok()
            .and_then(|seconds| UNIX_EPOCH.checked_add(Duration::from_secs(seconds)));
        if until.is_none_or(|until| {
            until <= now
                || now
                    .checked_add(longest)
                    .is_some_and(|latest| until > latest)
        }) {
            let _ = self.shelf.remove(name);
            return None;
        }
        Some(rest.to_owned())
    }

    fn store(&self, name: &FileName, lines: &[String], until: Option<SystemTime>) {
        let Some(seconds) = until
            .and_then(|until| until.duration_since(UNIX_EPOCH).ok())
            .map(|since| since.as_secs())
        else {
            return;
        };
        let text = format!("until {seconds}\n{}\n", lines.join("\n"));
        let _ = self.shelf.stage(name).and_then(|mut staged| {
            staged.write_all(text.as_bytes())?;
            let mut written = staged.written()?;
            let is_intact = written.read()? == text.as_bytes();
            is_intact.then_some(written).map_or(Ok(()), Written::commit)
        });
    }
}

fn lines(text: &str) -> Vec<(&str, &str)> {
    text.lines()
        .map(|line| line.split_once(' ').unwrap_or((line, "")))
        .collect()
}

fn name(kind: &str, address: Ipv4Addr) -> Option<FileName> {
    FileName::new(&format!("{kind}-{address}"))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use std::{env, fs, process};

    use super::{Kept, REGISTRATION_LIFETIME};
    use crate::cache::{FileName, Shelf};
    use crate::folders::Folders;
    use crate::lookups::{Hostname, Lookup, Registration};

    const GOOGLE: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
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
            let folder = self
                .0
                .join("Local")
                .join("Sniffer")
                .join("Cache")
                .join("lookups");
            fs::create_dir_all(&folder).expect("the shelf folder is made");
            fs::write(folder.join(name), text).expect("the record is written");
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn at(seconds: Duration) -> SystemTime {
        UNIX_EPOCH + seconds
    }

    fn google() -> Registration {
        Registration {
            first: Ipv4Addr::new(8, 8, 8, 0),
            last: Ipv4Addr::new(8, 8, 8, 255),
            name: Some("GOGL".to_owned()),
            organization: Some("Google LLC".to_owned()),
            country: Some("US".to_owned()),
            abuse: Some("network-abuse@google.com".to_owned()),
            remarks: vec!["first remark".to_owned(), "second remark".to_owned()],
        }
    }

    #[test]
    fn keeps_each_answer_and_reads_it_back_while_it_is_valid() {
        let scratch = Scratch::new("round-trip");
        let kept = Kept::new(scratch.shelf());
        let now = at(NOW);
        let day = Duration::from_secs(72_883);
        kept.keep_registration(GOOGLE, &Lookup::Found(google()), now);
        kept.keep_hostname(
            GOOGLE,
            &Lookup::Found(Hostname::Verified("dns.google".to_owned())),
            day,
            now,
        );
        let later = at(NOW + Duration::from_hours(1));
        assert_eq!(
            kept.registration(GOOGLE, later),
            Some(Lookup::Found(google()))
        );
        assert_eq!(
            kept.hostname(GOOGLE, later),
            Some(Lookup::Found(Hostname::Verified("dns.google".to_owned())))
        );
        let other = Ipv4Addr::new(1, 2, 3, 4);
        kept.keep_registration(other, &Lookup::Nothing, now);
        kept.keep_hostname(
            other,
            &Lookup::Found(Hostname::Unverified("spoofed.example".to_owned())),
            day,
            now,
        );
        assert_eq!(kept.registration(other, later), Some(Lookup::Nothing));
        assert_eq!(
            kept.hostname(other, later),
            Some(Lookup::Found(Hostname::Unverified(
                "spoofed.example".to_owned()
            )))
        );
        let bare = Ipv4Addr::new(9, 9, 9, 9);
        let unnamed = Registration {
            first: bare,
            last: bare,
            name: None,
            organization: None,
            country: None,
            abuse: None,
            remarks: vec![],
        };
        kept.keep_registration(bare, &Lookup::Found(unnamed.clone()), now);
        kept.keep_hostname(bare, &Lookup::Nothing, day, now);
        assert_eq!(kept.registration(bare, later), Some(Lookup::Found(unnamed)));
        assert_eq!(kept.hostname(bare, later), Some(Lookup::Nothing));
    }

    #[test]
    fn keeps_nothing_unfinished_or_already_expired_and_forgets_what_expires() {
        let scratch = Scratch::new("expiry");
        let kept = Kept::new(scratch.shelf());
        let now = at(NOW);
        kept.keep_hostname(GOOGLE, &Lookup::Nothing, Duration::ZERO, now);
        kept.keep_hostname(
            GOOGLE,
            &Lookup::Failed("timed out".to_owned()),
            Duration::from_hours(1),
            now,
        );
        kept.keep_registration(GOOGLE, &Lookup::Waiting, now);
        assert_eq!(kept.hostname(GOOGLE, now), None);
        assert_eq!(kept.registration(GOOGLE, now), None);
        kept.keep_registration(GOOGLE, &Lookup::Found(google()), now);
        kept.keep_registration(
            GOOGLE,
            &Lookup::Found(google()),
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
        let kept = Kept::new(scratch.shelf());
        let now = at(NOW);
        for (name, text) in [
            ("hostname-8.8.8.8", "until soon\nverified dns.google\n"),
            (
                "hostname-8.8.4.4",
                "until 18446744073709551615\nverified dns.google\n",
            ),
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
        for address in [GOOGLE, Ipv4Addr::new(8, 8, 4, 4), Ipv4Addr::new(1, 1, 1, 1)] {
            assert_eq!(kept.hostname(address, now), None, "{address}");
        }
        for address in [
            GOOGLE,
            Ipv4Addr::new(8, 8, 4, 4),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(9, 9, 9, 9),
            Ipv4Addr::new(2, 2, 2, 2),
        ] {
            assert_eq!(kept.registration(address, now), None, "{address}");
        }
    }

    #[test]
    fn forgets_an_answer_kept_while_the_clock_ran_ahead() {
        let scratch = Scratch::new("clock");
        let kept = Kept::new(scratch.shelf());
        let ahead = at(NOW + Duration::from_hours(24 * 365));
        kept.keep_registration(GOOGLE, &Lookup::Found(google()), ahead);
        assert_eq!(kept.registration(GOOGLE, at(NOW)), None);
    }
}
