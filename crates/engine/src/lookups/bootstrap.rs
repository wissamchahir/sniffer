use std::net::Ipv4Addr;

use crate::block::AddressBlock;
use crate::http::{AddressError, HttpsAddress};
use crate::json::Json;

#[derive(Clone, Debug, PartialEq, Eq)]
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
                .filter_map(|text| HttpsAddress::parse(text).ok())
                .find(|base| HttpsAddress::rdap(base, Ipv4Addr::UNSPECIFIED).is_some());
            let Some(base) = base else {
                if let Some(refusal) = texts
                    .iter()
                    .find_map(|text| HttpsAddress::parse(text).err())
                {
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

    #[must_use]
    pub fn base(&self, address: Ipv4Addr) -> Option<&HttpsAddress> {
        self.prefixes
            .iter()
            .filter(|(block, _)| block.contains(address))
            .max_by_key(|(block, _)| block.prefix_length())
            .map(|(_, base)| base)
    }

    #[must_use]
    pub fn refusal(&self, address: Ipv4Addr) -> Option<AddressError> {
        self.refusals
            .iter()
            .filter(|(block, _)| block.contains(address))
            .max_by_key(|(block, _)| block.prefix_length())
            .map(|(_, refusal)| *refusal)
    }

    #[must_use]
    pub fn can_replace(&self, last: &Self) -> bool {
        self.prefixes.len().saturating_mul(2) >= last.prefixes.len()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::Ipv4Addr;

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

    fn base(bootstrap: Option<&Bootstrap>, address: [u8; 4]) -> Option<&str> {
        bootstrap?
            .base(Ipv4Addr::from(address))
            .map(HttpsAddress::text)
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
            base(bootstrap.as_ref(), [8, 8, 8, 8]),
            Some("https://rdap.arin.net/registry/")
        );
        assert_eq!(
            base(bootstrap.as_ref(), [193, 0, 6, 139]),
            Some("https://rdap.db.ripe.net/")
        );
        assert_eq!(
            base(bootstrap.as_ref(), [193, 1, 0, 1]),
            Some("https://rdap.arin.net/registry/")
        );
        assert_eq!(base(bootstrap.as_ref(), [1, 1, 1, 1]), None);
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
            base(bootstrap.as_ref(), [196, 216, 2, 1]),
            Some("https://rdap.afrinic.net/rdap/")
        );
        assert_eq!(base(bootstrap.as_ref(), [200, 160, 2, 3]), None);
        assert_eq!(base(bootstrap.as_ref(), [1, 1, 1, 1]), None);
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
            base(bootstrap.as_ref(), [8, 8, 8, 8]),
            Some("https://rdap.arin.net/registry/")
        );
        let unqueryable = Bootstrap::read(&file(&[
            (&["9.0.0.0/8"], &["https://rdap.example.net/?source=iana"]),
            (&["8.0.0.0/8"], &["https://rdap.arin.net/registry/"]),
        ]));
        assert_eq!(base(unqueryable.as_ref(), [9, 0, 0, 0]), None);
        assert_eq!(
            unqueryable
                .as_ref()
                .and_then(|bootstrap| bootstrap.refusal(Ipv4Addr::new(9, 0, 0, 0))),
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
        let refusal = |address: [u8; 4]| {
            bootstrap
                .as_ref()
                .and_then(|bootstrap| bootstrap.refusal(Ipv4Addr::from(address)))
        };
        assert_eq!(
            refusal([8, 8, 8, 8]),
            Some(AddressError::CarriesAPublicAddress)
        );
        assert_eq!(refusal([196, 216, 2, 1]), Some(AddressError::NotHttps));
        assert_eq!(
            base(bootstrap.as_ref(), [193, 0, 6, 139]),
            Some("https://rdap.db.ripe.net/")
        );
        assert_eq!(refusal([193, 0, 6, 139]), None);
        assert_eq!(refusal([1, 1, 1, 1]), None);
    }

    #[test]
    fn counts_a_prefix_listed_twice_once() {
        let last = Bootstrap::read(&file(&[(
            &["1.0.0.0/8", "2.0.0.0/8", "3.0.0.0/8"],
            &["https://rdap.example.net/"],
        )]));
        let repeated = Bootstrap::read(&file(&[
            (
                &["8.0.0.0/8", "8.0.0.0/8"],
                &["https://rdap.arin.net/registry/"],
            ),
            (&["8.0.0.0/8"], &["https://rdap.db.ripe.net/"]),
        ]));
        assert_eq!(
            base(repeated.as_ref(), [8, 8, 8, 8]),
            Some("https://rdap.arin.net/registry/")
        );
        assert_eq!(
            repeated.zip(last).map(|(new, last)| new.can_replace(&last)),
            Some(false)
        );
    }

    #[test]
    fn refuses_a_copy_with_under_half_the_prefixes_of_the_last_good_one() {
        let four = Bootstrap::read(&file(&[(
            &["1.0.0.0/8", "2.0.0.0/8", "3.0.0.0/8", "4.0.0.0/8"],
            &["https://rdap.example.net/"],
        )]));
        let two = Bootstrap::read(&file(&[(
            &["1.0.0.0/8", "2.0.0.0/8"],
            &["https://rdap.example.net/"],
        )]));
        let one = Bootstrap::read(&file(&[(&["1.0.0.0/8"], &["https://rdap.example.net/"])]));
        let can_replace = |new: &Option<Bootstrap>| {
            new.as_ref()
                .zip(four.as_ref())
                .map(|(new, last)| new.can_replace(last))
        };
        assert_eq!(can_replace(&two), Some(true));
        assert_eq!(can_replace(&one), Some(false));
    }
}
