use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr};

use crate::json::Json;
use crate::lists::ip_types;

const COUNTRY_LETTERS: usize = 2;
const REGISTRANT_ROLE: &str = "registrant";
const ABUSE_ROLE: &str = "abuse";
#[cfg(test)]
const TECHNICAL_ROLE: &str = "technical";
const VCARD_PROPERTIES_INDEX: usize = 1;
const VCARD_VALUE_INDEX: usize = 3;
const INVISIBLE: [(char, char); 21] = [
    ('\u{ad}', '\u{ad}'),
    ('\u{600}', '\u{605}'),
    ('\u{61c}', '\u{61c}'),
    ('\u{6dd}', '\u{6dd}'),
    ('\u{70f}', '\u{70f}'),
    ('\u{890}', '\u{891}'),
    ('\u{8e2}', '\u{8e2}'),
    ('\u{180e}', '\u{180e}'),
    ('\u{200b}', '\u{200f}'),
    ('\u{2028}', '\u{202e}'),
    ('\u{2060}', '\u{2064}'),
    ('\u{2066}', '\u{206f}'),
    ('\u{feff}', '\u{feff}'),
    ('\u{fff9}', '\u{fffb}'),
    ('\u{110bd}', '\u{110bd}'),
    ('\u{110cd}', '\u{110cd}'),
    ('\u{13430}', '\u{1343f}'),
    ('\u{1bca0}', '\u{1bca3}'),
    ('\u{1d173}', '\u{1d17a}'),
    ('\u{e0001}', '\u{e0001}'),
    ('\u{e0020}', '\u{e007f}'),
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub first_address: IpAddr,
    pub last_address: IpAddr,
    pub name: Option<String>,
    pub organization: Option<String>,
    pub country: Option<String>,
    pub abuse: Option<String>,
    pub remarks: Vec<String>,
}

impl Default for Registration {
    fn default() -> Self {
        Self {
            first_address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            last_address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            name: None,
            organization: None,
            country: None,
            abuse: None,
            remarks: Vec::new(),
        }
    }
}

impl Registration {
    #[must_use]
    pub(crate) fn read(answer: &Json, address: IpAddr) -> Option<Self> {
        let first: IpAddr = answer
            .member("startAddress")?
            .known(|text| text.parse().ok())?;
        let last: IpAddr = answer
            .member("endAddress")?
            .known(|text| text.parse().ok())?;
        if first.is_ipv4() != last.is_ipv4() || !(first..=last).contains(&address) {
            return None;
        }
        let entities = answer.member("entities").map_or(&[][..], Json::items);
        let mut registration = Self {
            first_address: first,
            last_address: last,
            ..Self::default()
        };
        registration.name = answer.member("name").and_then(Json::text).and_then(clean);
        registration.organization = organization(entities);
        registration.country = answer
            .member("country")
            .and_then(Json::text)
            .filter(|code| {
                code.len() == COUNTRY_LETTERS && code.bytes().all(|byte| byte.is_ascii_alphabetic())
            })
            .map(str::to_ascii_uppercase);
        registration.abuse = abuse(entities);
        registration.remarks = answer
            .member("remarks")
            .map_or(&[][..], Json::items)
            .iter()
            .flat_map(|remark| remark.member("description").map_or(&[][..], Json::items))
            .filter_map(|line| line.text().and_then(clean))
            .collect();
        Some(registration)
    }

    #[must_use]
    pub fn has_address(&self, address: IpAddr) -> bool {
        self.first_address.is_ipv4() == self.last_address.is_ipv4()
            && self.first_address.is_ipv4() == address.is_ipv4()
            && (self.first_address..=self.last_address).contains(&address)
    }

    #[must_use]
    pub fn organization(&self) -> Option<&str> {
        ip_types::organization(self.organization.as_deref(), self.name.as_deref())
    }
}

fn organization(entities: &[Json]) -> Option<String> {
    entities
        .iter()
        .find(|entity| has_role(entity, REGISTRANT_ROLE) && property(entity, "kind") == Some("org"))
        .and_then(|entity| property(entity, "fn"))
        .and_then(clean)
}

fn abuse(entities: &[Json]) -> Option<String> {
    let mut waiting: VecDeque<&Json> = entities.iter().collect();
    while let Some(entity) = waiting.pop_front() {
        if has_role(entity, ABUSE_ROLE)
            && let Some(email) = property(entity, "email").and_then(clean)
        {
            return Some(email);
        }
        waiting.extend(entity.member("entities").map_or(&[][..], Json::items));
    }
    None
}

fn has_role(entity: &Json, role: &str) -> bool {
    entity
        .member("roles")
        .map_or(&[][..], Json::items)
        .iter()
        .any(|named| named.text() == Some(role))
}

fn property<'answer>(entity: &'answer Json, name: &str) -> Option<&'answer str> {
    let properties = vcard(entity)?;
    let field = properties
        .iter()
        .find(|field| field.items().first().and_then(Json::text) == Some(name))?;
    field.items().get(VCARD_VALUE_INDEX)?.text()
}

fn vcard(entity: &Json) -> Option<&[Json]> {
    let properties = entity
        .member("vcardArray")?
        .items()
        .get(VCARD_PROPERTIES_INDEX)?;
    Some(properties.items())
}

fn clean(text: &str) -> Option<String> {
    let cleaned: String = text
        .chars()
        .filter(|character| {
            !character.is_control()
                && !INVISIBLE
                    .iter()
                    .any(|(first, last)| (first..=last).contains(&character))
        })
        .collect();
    let trimmed = cleaned.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{ABUSE_ROLE, REGISTRANT_ROLE, Registration, TECHNICAL_ROLE};
    use crate::json::tests::{object, text};
    use crate::json::{Json, parse};
    use crate::test_support::GOOGLE as GOOGLE_IPV4;

    const GOOGLE: IpAddr = IpAddr::V4(GOOGLE_IPV4);

    pub(crate) fn entity(roles: &[&str], fields: &[(&str, &str)], nested: Vec<Json>) -> Json {
        let card = fields
            .iter()
            .map(|(name, content)| {
                Json::List(vec![
                    text(name),
                    object(vec![]),
                    text("text"),
                    text(content),
                ])
            })
            .collect();
        object(vec![
            (
                "roles",
                Json::List(roles.iter().map(|role| text(role)).collect()),
            ),
            (
                "vcardArray",
                Json::List(vec![text("vcard"), Json::List(card)]),
            ),
            ("entities", Json::List(nested)),
        ])
    }

    pub(crate) fn answer(first: &str, last: &str, members: Vec<(&str, Json)>) -> Json {
        let mut all = vec![("startAddress", text(first)), ("endAddress", text(last))];
        all.extend(members);
        object(all)
    }

    #[test]
    fn skips_a_key_it_does_not_know_and_refuses_an_address_it_does_not_know() {
        let known = answer("8.8.8.0", "8.8.8.255", vec![("name", text("GOGL"))]);
        let with_extra = answer(
            "8.8.8.0",
            "8.8.8.255",
            vec![
                ("name", text("GOGL")),
                ("laterKey", object(vec![("deeper", Json::Bool(true))])),
            ],
        );
        assert!(Registration::read(&known, GOOGLE).is_some());
        assert_eq!(
            Registration::read(&with_extra, GOOGLE),
            Registration::read(&known, GOOGLE)
        );
        for (first, last) in [("8.8.8.0", "later"), ("later", "8.8.8.255")] {
            assert_eq!(
                Registration::read(&answer(first, last, vec![]), GOOGLE),
                None,
                "{first} {last}"
            );
        }
        let number = object(vec![
            ("startAddress", Json::Number(8.0)),
            ("endAddress", text("8.8.8.255")),
        ]);
        assert_eq!(Registration::read(&number, GOOGLE), None);
    }

    #[test]
    fn reads_arin_whose_abuse_contact_sits_inside_the_registrant() {
        let abuse = entity(
            &[ABUSE_ROLE],
            &[("fn", "Abuse"), ("email", "network-abuse@google.com")],
            vec![],
        );
        let registrant = entity(
            &[REGISTRANT_ROLE],
            &[("fn", "Google LLC"), ("kind", "org")],
            vec![abuse],
        );
        let arin = answer(
            "8.8.8.0",
            "8.8.8.255",
            vec![
                ("name", text("GOGL")),
                ("entities", Json::List(vec![registrant])),
            ],
        );
        assert_eq!(
            Registration::read(&arin, GOOGLE),
            Some(Registration {
                first_address: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 0)),
                last_address: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 255)),
                name: Some("GOGL".to_owned()),
                organization: Some("Google LLC".to_owned()),
                country: None,
                abuse: Some("network-abuse@google.com".to_owned()),
                remarks: vec![],
            })
        );
    }

    #[test]
    fn prefers_the_organization_among_registrants_and_the_top_level_abuse_contact() {
        let maintainer = entity(
            &[REGISTRANT_ROLE],
            &[("fn", "RIPE-NCC-MNT"), ("kind", "individual")],
            vec![],
        );
        let organization = entity(
            &[REGISTRANT_ROLE],
            &[("fn", "RIPE NCC"), ("kind", "org")],
            vec![entity(
                &[ABUSE_ROLE],
                &[("email", "nested@example.net")],
                vec![],
            )],
        );
        let operations = entity(
            &[ABUSE_ROLE],
            &[("fn", "RIPE NCC Operations"), ("email", "abuse@ripe.net")],
            vec![],
        );
        let ripe = answer(
            "193.0.0.0",
            "193.0.7.255",
            vec![
                ("country", text("nl")),
                (
                    "entities",
                    Json::List(vec![maintainer, organization, operations]),
                ),
                (
                    "remarks",
                    Json::List(vec![object(vec![(
                        "description",
                        Json::List(vec![text("Mobile Broadband Service"), Json::Null]),
                    )])]),
                ),
            ],
        );
        let registration = Registration::read(&ripe, IpAddr::V4(Ipv4Addr::new(193, 0, 6, 139)));
        assert_eq!(
            registration
                .as_ref()
                .and_then(|found| found.organization.as_deref()),
            Some("RIPE NCC")
        );
        assert_eq!(
            registration
                .as_ref()
                .and_then(|found| found.abuse.as_deref()),
            Some("abuse@ripe.net")
        );
        assert_eq!(
            registration
                .as_ref()
                .and_then(|found| found.country.as_deref()),
            Some("NL")
        );
        assert_eq!(
            registration.map(|found| found.remarks),
            Some(vec!["Mobile Broadband Service".to_owned()])
        );
    }

    #[test]
    fn says_nothing_where_the_registry_lists_no_abuse_contact_or_registrant() {
        let afrinic = answer(
            "196.216.2.0",
            "196.216.3.255",
            vec![(
                "entities",
                Json::List(vec![entity(
                    &[TECHNICAL_ROLE],
                    &[("fn", "Infrastructure Team"), ("email", "a@b.net")],
                    vec![],
                )]),
            )],
        );
        let registration = Registration::read(&afrinic, IpAddr::V4(Ipv4Addr::new(196, 216, 2, 1)));
        assert_eq!(registration.as_ref().map(|found| &found.abuse), Some(&None));
        assert_eq!(registration.map(|found| found.organization), Some(None));
    }

    #[test]
    fn cleans_control_characters_a_registrant_could_hide_in_its_name() {
        let hostile = answer(
            "8.8.8.0",
            "8.8.8.255",
            vec![
                ("name", text("\u{1b}[2J\u{7}")),
                ("country", text("Netherlands")),
                (
                    "entities",
                    Json::List(vec![entity(
                        &[REGISTRANT_ROLE],
                        &[("kind", "org"), ("fn", "Evil\u{1b}[31m Corp\n")],
                        vec![],
                    )]),
                ),
            ],
        );
        let registration = Registration::read(&hostile, GOOGLE);
        assert_eq!(
            registration.as_ref().map(|found| &found.name),
            Some(&Some("[2J".to_owned()))
        );
        assert_eq!(
            registration.as_ref().map(|found| &found.country),
            Some(&None)
        );
        assert_eq!(
            registration.map(|found| found.organization),
            Some(Some("Evil[31m Corp".to_owned()))
        );
    }

    #[test]
    fn drops_invisible_and_direction_characters_that_disguise_a_name() {
        let hostile = answer(
            "8.8.8.0",
            "8.8.8.255",
            vec![
                ("name", text("GOGL\u{202e}")),
                (
                    "entities",
                    Json::List(vec![
                        entity(
                            &[REGISTRANT_ROLE],
                            &[
                                ("kind", "org"),
                                (
                                    "fn",
                                    "Evil \u{202e}proC\u{202c} Goo\u{200b}gle\u{2028}LLC\u{feff}",
                                ),
                            ],
                            vec![],
                        ),
                        entity(
                            &[ABUSE_ROLE],
                            &[("email", "abuse@\u{2067}example.com\u{e0041}\u{ad}")],
                            vec![],
                        ),
                    ]),
                ),
                (
                    "remarks",
                    Json::List(vec![object(vec![(
                        "description",
                        Json::List(vec![text("line\u{2029}two\u{61c}")]),
                    )])]),
                ),
            ],
        );
        let registration = Registration::read(&hostile, GOOGLE);
        assert_eq!(
            registration
                .as_ref()
                .and_then(|found| found.name.as_deref()),
            Some("GOGL")
        );
        assert_eq!(
            registration
                .as_ref()
                .and_then(|found| found.organization.as_deref()),
            Some("Evil proC GoogleLLC")
        );
        assert_eq!(
            registration
                .as_ref()
                .and_then(|found| found.abuse.as_deref()),
            Some("abuse@example.com")
        );
        assert_eq!(
            registration.map(|found| found.remarks),
            Some(vec!["linetwo".to_owned()])
        );
    }

    #[test]
    fn names_no_organization_when_only_a_maintainer_is_registered() {
        let maintainer_only = answer(
            "217.38.7.0",
            "217.38.7.255",
            vec![(
                "entities",
                Json::List(vec![entity(
                    &[REGISTRANT_ROLE],
                    &[("fn", "BTNET-MNT"), ("kind", "individual")],
                    vec![],
                )]),
            )],
        );
        let registration =
            Registration::read(&maintainer_only, IpAddr::V4(Ipv4Addr::new(217, 38, 7, 69)));
        assert_eq!(registration.map(|found| found.organization), Some(None));
    }

    #[test]
    fn reads_an_ipv6_registration_for_an_address_inside_its_block() {
        let peer = IpAddr::V6("2001:4860:4860::8888".parse().expect("an address"));
        let google = answer(
            "2001:4860::",
            "2001:4860:ffff:ffff:ffff:ffff:ffff:ffff",
            vec![(
                "entities",
                Json::List(vec![entity(
                    &["registrant"],
                    &[("kind", "org"), ("fn", "Google LLC")],
                    vec![],
                )]),
            )],
        );
        let registration = Registration::read(&google, peer).expect("a registration");
        assert_eq!(registration.organization.as_deref(), Some("Google LLC"));
        assert!(
            !registration.has_address(IpAddr::V6("2001:4861::1".parse().expect("another address")))
        );
        let mixed = answer("8.8.8.0", "2001:4860:ffff::", vec![]);
        assert_eq!(Registration::read(&mixed, peer), None);
    }

    #[test]
    fn refuses_an_answer_that_does_not_cover_the_address_asked_about() {
        let elsewhere = answer("1.1.1.0", "1.1.1.255", vec![]);
        let broken = answer("8.8.8", "8.8.8.255", vec![]);
        assert_eq!(Registration::read(&elsewhere, GOOGLE), None);
        assert_eq!(Registration::read(&broken, GOOGLE), None);
        assert_eq!(Registration::read(&Json::Null, GOOGLE), None);
        let covering = Registration::read(&answer("8.8.0.0", "8.8.255.255", vec![]), GOOGLE);
        assert_eq!(
            covering.map(|found| found.has_address(IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)))),
            Some(true)
        );
    }

    #[test]
    fn reads_arins_saved_answer() {
        let answer = parse(include_bytes!("../../samples/rdap-arin-8.8.8.8.json"))
            .expect("ARIN's saved answer parses");
        let registration = Registration::read(&answer, GOOGLE).expect("the answer covers 8.8.8.8");
        assert_eq!(
            registration.first_address,
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 0))
        );
        assert_eq!(
            registration.last_address,
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 255))
        );
        assert_eq!(registration.name.as_deref(), Some("GOGL"));
        assert_eq!(registration.organization.as_deref(), Some("Google LLC"));
        assert_eq!(
            registration.abuse.as_deref(),
            Some("network-abuse@google.com")
        );
        assert_eq!(registration.country, None);
        assert_eq!(registration.remarks, [] as [String; 0]);
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn reads_any_json_document_without_panicking(
            document in any::<String>(),
            ipv4 in any::<u32>(),
            ipv6 in any::<u128>(),
        ) {
            if let Some(answer) = parse(document.as_bytes()) {
                for address in [
                    IpAddr::V4(Ipv4Addr::from_bits(ipv4)),
                    IpAddr::V6(Ipv6Addr::from_bits(ipv6)),
                ] {
                    if let Some(registration) = Registration::read(&answer, address) {
                        prop_assert!(registration.has_address(address));
                        prop_assert!(registration.first_address <= registration.last_address);
                    }
                }
            }
        }
    }
}
