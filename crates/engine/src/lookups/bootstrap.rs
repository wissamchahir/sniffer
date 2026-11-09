use std::net::{IpAddr, Ipv4Addr};

use crate::block::AddressBlock;
use crate::http::{AddressError, HttpsAddress};
use crate::json::Json;

use super::registry;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Bootstrap {
    prefixes: Vec<(AddressBlock, HttpsAddress)>,
    refusals: Vec<(AddressBlock, AddressError)>,
}

impl Bootstrap {
    #[must_use]
    pub fn read(file: &Json) -> Option<Self> {
        let mut prefixes = Vec::new();
        let mut refusals = Vec::new();
        for service in file.member("services")?.items() {
            let [blocks, bases] = service.items() else {
                continue;
            };
            let texts: Vec<&str> = bases.items().iter().filter_map(Json::text).collect();
            let base = texts
                .iter()
                .filter_map(|text| registry::base(text).ok())
                .find(|base| registry::rdap(base, IpAddr::V4(Ipv4Addr::UNSPECIFIED)).is_some());
            let Some(base) = base else {
                if let Some(refusal) = texts.iter().find_map(|text| registry::base(text).err()) {
                    for block in blocks
                        .items()
                        .iter()
                        .filter_map(Json::text)
                        .filter_map(|text| AddressBlock::try_from(text).ok())
                    {
                        if !refusals.iter().any(|(known, _)| *known == block) {
                            refusals.push((block, refusal));
                        }
                    }
                }
                continue;
            };
            for block in blocks
                .items()
                .iter()
                .filter_map(Json::text)
                .filter_map(|text| AddressBlock::try_from(text).ok())
            {
                if !prefixes.iter().any(|(known, _)| *known == block) {
                    prefixes.push((block, base.clone()));
                }
            }
        }
        (!prefixes.is_empty()).then_some(Self { prefixes, refusals })
    }

    pub(crate) fn merge(&mut self, other: Self) {
        for (block, base) in other.prefixes {
            if !self.prefixes.iter().any(|(known, _)| *known == block) {
                self.prefixes.push((block, base));
            }
        }
        for (block, refusal) in other.refusals {
            if !self.refusals.iter().any(|(known, _)| *known == block) {
                self.refusals.push((block, refusal));
            }
        }
    }

    #[must_use]
    pub fn base(&self, address: IpAddr) -> Option<&HttpsAddress> {
        self.prefixes
            .iter()
            .filter(|(block, _)| block.has_address(address))
            .max_by_key(|(block, _)| block.prefix_length())
            .map(|(_, base)| base)
    }

    #[must_use]
    pub fn refusal(&self, address: IpAddr) -> Option<AddressError> {
        self.refusals
            .iter()
            .filter(|(block, _)| block.has_address(address))
            .max_by_key(|(block, _)| block.prefix_length())
            .map(|(_, refusal)| *refusal)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::Bootstrap;
    use crate::http::{AddressError, HttpsAddress};
    use crate::json::Json;
    use crate::json::tests::{object, text};

    pub(crate) fn file(services: &[(&[&str], &[&str])]) -> Json {
        let services = services
            .iter()
            .map(|(blocks, bases)| {
                Json::List(vec![
                    Json::List(blocks.iter().copied().map(text).collect()),
                    Json::List(bases.iter().copied().map(text).collect()),
                ])
            })
            .collect();
        object(vec![
            ("version", text("1.0")),
            ("services", Json::List(services)),
        ])
    }

    fn base(bootstrap: Option<&Bootstrap>, address: IpAddr) -> Option<&str> {
        bootstrap?.base(address).map(HttpsAddress::text)
    }

    fn ipv4(address: [u8; 4]) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(address))
    }

    fn ipv6(address: &str) -> IpAddr {
        address.parse().expect("an address")
    }

    #[test]
    fn sends_each_address_to_the_registry_of_its_longest_matching_prefix() {
        let bootstrap = Bootstrap::read(&file(&[
            (
                &["8.0.0.0/8", "193.0.0.0/8"],
                &["https://rdap.arin.net/registry/"],
            ),
            (&["193.0.0.0/16"], &["https://rdap.db.ripe.net/"]),
        ]));
        assert_eq!(
            base(bootstrap.as_ref(), ipv4([8, 8, 8, 8])),
            Some("https://rdap.arin.net/registry/")
        );
        assert_eq!(
            base(bootstrap.as_ref(), ipv4([193, 0, 6, 139])),
            Some("https://rdap.db.ripe.net/")
        );
        assert_eq!(
            base(bootstrap.as_ref(), ipv4([193, 1, 0, 1])),
            Some("https://rdap.arin.net/registry/")
        );
        assert_eq!(base(bootstrap.as_ref(), ipv4([1, 1, 1, 1])), None);
    }

    #[test]
    fn sends_an_ipv6_address_to_the_registry_of_its_longest_matching_prefix() {
        let bootstrap = Bootstrap::read(&file(&[
            (
                &["2001:4200::/23", "2c00::/12"],
                &["https://rdap.afrinic.net/rdap/"],
            ),
            (&["2c00::/16"], &["https://rdap.example.net/rdap/"]),
        ]));
        assert_eq!(
            base(bootstrap.as_ref(), ipv6("2c00::1")),
            Some("https://rdap.example.net/rdap/")
        );
        assert_eq!(
            base(bootstrap.as_ref(), ipv6("2c01::1")),
            Some("https://rdap.afrinic.net/rdap/")
        );
        assert_eq!(base(bootstrap.as_ref(), ipv4([8, 8, 8, 8])), None);
    }

    #[test]
    fn serves_each_family_from_the_file_it_came_in() {
        let mut bootstrap = Bootstrap::read(&file(&[(
            &["8.0.0.0/8"],
            &["https://rdap.arin.net/registry/"],
        )]))
        .expect("the IPv4 file");
        let ipv6_file = Bootstrap::read(&file(&[(
            &["2001:4860::/32"],
            &["https://rdap.arin.net/registry/"],
        )]))
        .expect("the IPv6 file");
        bootstrap.merge(ipv6_file);
        assert_eq!(
            base(Some(&bootstrap), ipv6("2001:4860:4860::8888")),
            Some("https://rdap.arin.net/registry/")
        );
        assert_eq!(
            base(Some(&bootstrap), ipv4([8, 8, 8, 8])),
            Some("https://rdap.arin.net/registry/")
        );
        let repeated = Bootstrap::read(&file(&[(&["8.0.0.0/8"], &["https://rdap.db.ripe.net/"])]))
            .expect("a second IPv4 file");
        bootstrap.merge(repeated);
        assert_eq!(
            base(Some(&bootstrap), ipv4([8, 8, 8, 8])),
            Some("https://rdap.arin.net/registry/")
        );
    }

    #[test]
    fn takes_only_an_https_base_and_skips_what_it_cannot_read() {
        let bootstrap = Bootstrap::read(&file(&[
            (
                &["196.0.0.0/8"],
                &[
                    "http://rdap.afrinic.net/rdap/",
                    "https://rdap.afrinic.net/rdap/",
                ],
            ),
            (&["200.0.0.0/8"], &["http://rdap.lacnic.net/rdap/"]),
            (&["not a block", "1.0.0.0/33"], &["https://rdap.apnic.net/"]),
        ]));
        assert_eq!(
            base(bootstrap.as_ref(), ipv4([196, 216, 2, 1])),
            Some("https://rdap.afrinic.net/rdap/")
        );
        assert_eq!(base(bootstrap.as_ref(), ipv4([200, 160, 2, 3])), None);
        assert_eq!(base(bootstrap.as_ref(), ipv4([1, 1, 1, 1])), None);
        let odd = object(vec![(
            "services",
            Json::List(vec![text("a service"), Json::List(vec![])]),
        )]);
        assert_eq!(Bootstrap::read(&odd), None);
        assert_eq!(Bootstrap::read(&Json::Null), None);
    }

    #[test]
    fn skips_a_base_that_cannot_carry_an_address_for_the_next_one() {
        let bootstrap = Bootstrap::read(&file(&[(
            &["8.0.0.0/8"],
            &[
                "https://rdap.example.net/?source=iana",
                "https://rdap.arin.net/registry/",
            ],
        )]));
        assert_eq!(
            base(bootstrap.as_ref(), ipv4([8, 8, 8, 8])),
            Some("https://rdap.arin.net/registry/")
        );
        let unqueryable = Bootstrap::read(&file(&[
            (&["9.0.0.0/8"], &["https://rdap.example.net/?source=iana"]),
            (&["8.0.0.0/8"], &["https://rdap.arin.net/registry/"]),
        ]));
        assert_eq!(base(unqueryable.as_ref(), ipv4([9, 0, 0, 0])), None);
        assert_eq!(
            unqueryable
                .as_ref()
                .and_then(|bootstrap| bootstrap.refusal(ipv4([9, 0, 0, 0]))),
            None
        );
    }

    #[test]
    fn names_the_reason_a_base_of_a_block_no_other_base_covers_was_refused() {
        let bootstrap = Bootstrap::read(&file(&[
            (&["8.0.0.0/8"], &["https://rdap.example.net/8.8.8.8/"]),
            (&["196.0.0.0/8"], &["http://rdap.afrinic.net/rdap/"]),
            (&["193.0.0.0/8"], &["https://rdap.db.ripe.net/"]),
        ]));
        let refusal = |address: IpAddr| {
            bootstrap
                .as_ref()
                .and_then(|bootstrap| bootstrap.refusal(address))
        };
        assert_eq!(
            refusal(ipv4([8, 8, 8, 8])),
            Some(AddressError::CarriesAPublicAddress)
        );
        assert_eq!(
            refusal(ipv4([196, 216, 2, 1])),
            Some(AddressError::NotHttps)
        );
        assert_eq!(
            base(bootstrap.as_ref(), ipv4([193, 0, 6, 139])),
            Some("https://rdap.db.ripe.net/")
        );
        assert_eq!(refusal(ipv4([193, 0, 6, 139])), None);
        assert_eq!(refusal(ipv4([1, 1, 1, 1])), None);
    }

    #[test]
    fn counts_a_prefix_listed_twice_once() {
        let repeated = Bootstrap::read(&file(&[
            (
                &["8.0.0.0/8", "8.0.0.0/8"],
                &["https://rdap.arin.net/registry/"],
            ),
            (&["8.0.0.0/8"], &["https://rdap.db.ripe.net/"]),
        ]));
        assert_eq!(
            base(repeated.as_ref(), ipv4([8, 8, 8, 8])),
            Some("https://rdap.arin.net/registry/")
        );
    }
}
