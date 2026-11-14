use std::net::IpAddr;

use super::Lists;
use super::ip_types::{Answer, Classification, CompanyNetwork, IpType, LookupAnswers};
use crate::block::AddressBlock;
use crate::location::{AsNumber, Locations};
use crate::source::Source;

mod filter;
mod proposal;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Address(IpAddr),
    Block(AddressBlock),
    Network(AsNumber),
    Organization(String),
    Type(IpType),
}

impl Target {
    fn networks_within(&self, locations: &Locations) -> Vec<AsNumber> {
        match self {
            Self::Block(block) => locations.networks_within(*block),
            Self::Address(address) => locations.network_number(*address).into_iter().collect(),
            Self::Network(_) | Self::Organization(_) | Self::Type(_) => Vec::new(),
        }
    }

    fn is_hiding_company_network(
        &self,
        company_network: &CompanyNetwork,
        within: &[AsNumber],
    ) -> bool {
        match self {
            Self::Network(network) => network == &company_network.network,
            Self::Block(_) | Self::Address(_) => within.contains(&company_network.network),
            Self::Organization(organization) => {
                has_company_name(organization, &company_network.company)
            }
            Self::Type(ip_type) => *ip_type == IpType::GameServer,
        }
    }

    fn is_hiding(&self, peer: &Observed) -> bool {
        match self {
            Self::Address(address) => *address == peer.address,
            Self::Block(block) => block.has_address(peer.address),
            Self::Network(network) => peer.network == Some(*network),
            Self::Organization(organization) => peer
                .organization
                .as_deref()
                .is_some_and(|found| fold_case(found) == fold_case(organization)),
            Self::Type(ip_type) => matches!(
                peer.classification,
                Classification::Known(typing) if typing.ip_type == *ip_type
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RuleId(pub u64);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub id: RuleId,
    pub target: Target,
    pub is_on: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approved {
    target: Target,
}

impl Approved {
    #[must_use]
    pub fn target(&self) -> &Target {
        &self.target
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Warned {
    pub networks: Vec<CompanyNetwork>,
    approved: Approved,
}

impl Warned {
    #[must_use]
    pub fn confirm(self) -> Approved {
        self.approved
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Proposal {
    Clear(Approved),
    Warn(Warned),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observed {
    pub address: IpAddr,
    pub network: Option<AsNumber>,
    pub organization: Option<String>,
    pub classification: Classification<'static>,
    pub classification_source: Option<Source>,
}

impl Lists {
    #[must_use]
    pub fn observe(&self, address: impl Into<IpAddr>, lookups: &dyn LookupAnswers) -> Observed {
        let address = address.into();
        let network = self.network(address);
        let (classification, classification_source) =
            self.classify_with_source(address, network, lookups);
        Observed {
            address,
            network,
            organization: match lookups.registered(address) {
                Answer::Found(registered) => registered.organization().map(str::to_owned),
                _ => None,
            },
            classification,
            classification_source,
        }
    }
}

pub struct SortedPeers<'book> {
    pub shown: Vec<Observed>,
    pub hidden: Vec<(Observed, &'book Rule)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleBook {
    rules: Vec<Rule>,
}

impl RuleBook {
    #[must_use]
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub(crate) fn from_rules(rules: Vec<Rule>) -> Self {
        Self { rules }
    }

    pub(crate) fn insert(&mut self, rule: Rule) {
        self.rules.push(rule);
    }

    pub(crate) fn update(&mut self, rule: &Rule) {
        if let Some(found) = self.rules.iter_mut().find(|found| found.id == rule.id) {
            found.is_on = rule.is_on;
        }
    }

    pub(crate) fn remove(&mut self, id: RuleId) {
        self.rules.retain(|rule| rule.id != id);
    }
}

fn has_company_name(organization: &str, company: &str) -> bool {
    fold_case(organization).contains(&fold_case(company))
}

fn fold_case(text: &str) -> String {
    text.to_lowercase()
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    use super::{Observed, Proposal, Rule, RuleBook, RuleId, Target, Warned};
    use crate::block::AddressBlock;
    use crate::lists::Lists;
    use crate::lists::ip_types::{
        Answer, Classification, CompanyNetwork, Hostname, IpType, LookupAnswers, Matched,
        Registered, Typing,
    };
    use crate::location::{AsNumber, Locations, MaxMindDatabase, MaxMindLayout};
    use crate::test_support::GOOGLE;
    use crate::test_support::fixtures::NETWORKS;

    struct Registry(Answer<Registered>);

    impl LookupAnswers for Registry {
        fn hostname(&self, _address: IpAddr) -> Answer<Hostname<'_>> {
            Answer::Nothing
        }

        fn registered(&self, _address: IpAddr) -> Answer<&Registered> {
            match &self.0 {
                Answer::Found(registered) => Answer::Found(registered),
                _ => Answer::Waiting,
            }
        }
    }

    fn block(text: &str) -> AddressBlock {
        AddressBlock::try_from(text).expect("a valid block")
    }

    fn company_network(company: &str, network: AsNumber) -> CompanyNetwork {
        CompanyNetwork {
            company: company.to_owned(),
            network,
        }
    }

    fn known_peer(address: [u8; 4], network: Option<AsNumber>, ip_type: IpType) -> Observed {
        classified_peer(address, network, ip_type, true)
    }

    fn provisional_peer(address: [u8; 4], network: Option<AsNumber>, ip_type: IpType) -> Observed {
        classified_peer(address, network, ip_type, false)
    }

    fn classified_peer(
        address: [u8; 4],
        network: Option<AsNumber>,
        ip_type: IpType,
        is_known: bool,
    ) -> Observed {
        let typing = Typing {
            ip_type,
            matched: Matched::Nothing,
            is_stale: false,
        };
        Observed {
            address: Ipv4Addr::from(address).into(),
            network,
            organization: None,
            classification: if is_known {
                Classification::Known(typing)
            } else {
                Classification::Provisional(typing)
            },
            classification_source: None,
        }
    }

    fn warning(target: Target) -> Option<Warned> {
        match RuleBook::propose(target, &Locations::built_in()) {
            Proposal::Warn(warned) => Some(warned),
            Proposal::Clear(_) => None,
        }
    }

    fn book(targets: Vec<Target>) -> RuleBook {
        let mut book = RuleBook::default();
        for (number, target) in (1..).zip(targets) {
            book.insert(Rule {
                id: RuleId(number),
                target,
                is_on: true,
            });
        }
        book
    }

    fn hidden_by(book: &RuleBook, peers: Vec<Observed>) -> Vec<(IpAddr, Option<RuleId>)> {
        let sorted = book.sort(peers);
        sorted
            .shown
            .iter()
            .map(|peer| (peer.address, None))
            .chain(
                sorted
                    .hidden
                    .iter()
                    .map(|(peer, rule)| (peer.address, Some(rule.id))),
            )
            .collect()
    }

    #[test]
    fn hides_each_peer_by_the_first_rule_that_matches_and_names_it() {
        let block = AddressBlock::new(Ipv4Addr::new(203, 0, 113, 0), 24).expect("a block");
        let book = book(vec![
            Target::Address(Ipv4Addr::new(1, 1, 1, 1).into()),
            Target::Block(block),
            Target::Network(AsNumber(16_509)),
            Target::Organization("Example Hosting".to_owned()),
            Target::Type(IpType::Hosting),
            Target::Address(Ipv4Addr::new(203, 0, 113, 9).into()),
            Target::Network(AsNumber(46_555)),
        ]);
        let mut organized = known_peer([9, 9, 9, 9], None, IpType::Unknown);
        organized.organization = Some("Example Hosting".to_owned());
        let peers = vec![
            known_peer([1, 1, 1, 1], None, IpType::Isp),
            known_peer([203, 0, 113, 9], None, IpType::Isp),
            known_peer([3, 5, 140, 1], Some(AsNumber(16_509)), IpType::Isp),
            organized,
            known_peer([8, 8, 8, 8], None, IpType::Hosting),
            provisional_peer([8, 8, 4, 4], None, IpType::Hosting),
            known_peer([2, 58, 100, 1], Some(AsNumber(3_320)), IpType::Isp),
        ];
        assert_eq!(
            hidden_by(&book, peers),
            vec![
                (Ipv4Addr::new(8, 8, 4, 4).into(), None),
                (Ipv4Addr::new(2, 58, 100, 1).into(), None),
                (Ipv4Addr::new(1, 1, 1, 1).into(), Some(RuleId(1))),
                (Ipv4Addr::new(203, 0, 113, 9).into(), Some(RuleId(2))),
                (Ipv4Addr::new(3, 5, 140, 1).into(), Some(RuleId(3))),
                (Ipv4Addr::new(9, 9, 9, 9).into(), Some(RuleId(4))),
                (GOOGLE.into(), Some(RuleId(5))),
            ]
        );
    }

    #[test]
    fn hides_an_ipv6_peer_by_the_ipv6_block_or_address_that_holds_it() {
        let book = book(vec![
            Target::Block(block("2001:4860::/32")),
            Target::Address("2001:db9::7".parse().expect("an address")),
        ]);
        let mut inside = known_peer([0, 0, 0, 0], None, IpType::Isp);
        inside.address = "2001:4860:4860::8888".parse().expect("an address");
        let mut elsewhere = known_peer([0, 0, 0, 0], None, IpType::Isp);
        elsewhere.address = "2001:4861::1".parse().expect("an address");
        let mut exact = known_peer([0, 0, 0, 0], None, IpType::Isp);
        exact.address = "2001:db9::7".parse().expect("an address");
        assert_eq!(
            hidden_by(&book, vec![inside, elsewhere, exact]),
            vec![
                ("2001:4861::1".parse().expect("an address"), None),
                (
                    "2001:4860:4860::8888".parse().expect("an address"),
                    Some(RuleId(1))
                ),
                ("2001:db9::7".parse().expect("an address"), Some(RuleId(2))),
            ]
        );
    }

    #[test]
    fn keeps_a_rule_that_is_off_without_using_it() {
        let mut book = book(vec![Target::Address(Ipv4Addr::new(1, 1, 1, 1).into())]);
        let peer = || vec![known_peer([1, 1, 1, 1], None, IpType::Isp)];
        let rule = book.rules().first().expect("the rule").clone();
        book.update(&Rule {
            is_on: false,
            ..rule.clone()
        });
        assert_eq!(
            hidden_by(&book, peer()),
            vec![(Ipv4Addr::new(1, 1, 1, 1).into(), None)]
        );
        assert!(book.rules().iter().all(|rule| !rule.is_on));
        book.update(&rule);
        assert_eq!(
            hidden_by(&book, peer()),
            vec![(Ipv4Addr::new(1, 1, 1, 1).into(), Some(RuleId(1)))]
        );
        book.remove(RuleId(1));
        assert_eq!(book.rules(), []);
    }

    #[test]
    fn warns_before_a_rule_hides_a_game_company_network() {
        assert_eq!(warning(Target::Network(AsNumber(16_509))), None);
        let warned = warning(Target::Network(AsNumber(46_555))).expect("a game network warns");
        assert_eq!(
            warned.networks,
            [company_network("Rockstar", AsNumber(46_555))]
        );
        let every = warning(Target::Type(IpType::GameServer)).expect("game servers warn");
        assert_eq!(every.networks.len(), 8);
        assert!(
            every
                .networks
                .contains(&company_network("Bungie", AsNumber(394_073)))
        );
        assert_eq!(warning(Target::Type(IpType::Hosting)), None);
        assert_eq!(
            warned.confirm().target(),
            &Target::Network(AsNumber(46_555))
        );
    }

    #[test]
    fn warns_before_a_rule_hides_a_block_of_a_game_company_network() {
        let relay = AddressBlock::new(Ipv4Addr::new(104, 255, 104, 0), 24).expect("a block");
        assert_eq!(
            warning(Target::Block(relay)).map(|warned| warned.networks),
            Some(vec![company_network("Rockstar", AsNumber(46_555))])
        );
        let elsewhere = AddressBlock::new(Ipv4Addr::new(8, 8, 8, 0), 24).expect("a block");
        assert_eq!(warning(Target::Block(elsewhere)), None);
    }

    #[test]
    fn decides_a_block_from_the_locations_it_is_given() {
        let mut locations = Locations::built_in();
        let networks = MaxMindDatabase::open(NETWORKS.to_vec(), MaxMindLayout::Networks)
            .expect("the fixture is an ASN database");
        locations.set_networks(Arc::new(networks));
        let relay = AddressBlock::try_from("104.255.104.0/24").expect("a block");
        assert!(matches!(
            RuleBook::propose(Target::Block(relay), &locations),
            Proposal::Clear(_)
        ));
        assert!(matches!(
            RuleBook::propose(Target::Block(relay), &Locations::built_in()),
            Proposal::Warn(_)
        ));
    }

    #[test]
    fn warns_before_a_rule_hides_a_game_company_address() {
        assert_eq!(
            warning(Target::Address(Ipv4Addr::new(104, 255, 104, 10).into()))
                .map(|warned| warned.networks),
            Some(vec![company_network("Rockstar", AsNumber(46_555))])
        );
        assert_eq!(warning(Target::Address(GOOGLE.into())), None);
    }

    #[test]
    fn review_finds_the_network_of_an_ipv6_address_or_block_before_a_rule_hides_it() {
        use crate::test_support::fixtures::NETWORKS_V6;
        let mut locations = Locations::built_in();
        let networks = MaxMindDatabase::open(NETWORKS_V6.to_vec(), MaxMindLayout::Networks)
            .expect("the fixture is an ASN database");
        locations.set_networks(Arc::new(networks));
        let address: IpAddr = "2a00:1450:4001:82f::200e".parse().expect("an address");
        assert_eq!(locations.network_number(address), Some(AsNumber(15_169)));
        assert_eq!(
            Target::Address(address).networks_within(&locations),
            [AsNumber(15_169)]
        );
        assert_eq!(
            Target::Block(block("2a00:1450:4001:82f::/64")).networks_within(&locations),
            [AsNumber(15_169)]
        );
    }

    #[test]
    fn warns_before_a_rule_hides_an_ipv6_address_or_block_of_a_game_company_network() {
        use crate::test_support::fixtures::NETWORKS_V6_GAME;
        let mut locations = Locations::built_in();
        let networks = MaxMindDatabase::open(NETWORKS_V6_GAME.to_vec(), MaxMindLayout::Networks)
            .expect("the fixture is an ASN database");
        locations.set_networks(Arc::new(networks));
        let warning = |target| match RuleBook::propose(target, &locations) {
            Proposal::Warn(warned) => Some(warned.networks),
            Proposal::Clear(_) => None,
        };
        assert_eq!(
            warning(Target::Address(
                "2a00:1450:4001:82f::200e".parse().expect("an address")
            )),
            Some(vec![company_network("Sony", AsNumber(33_353))])
        );
        assert_eq!(
            warning(Target::Block(block("2a00:1450:4001:82f::/64"))),
            Some(vec![company_network("Sony", AsNumber(33_353))])
        );
    }

    #[test]
    fn warns_before_a_rule_hides_an_ipv6_block_whose_networks_share_a_terminal_record() {
        use crate::test_support::fixtures::NETWORKS_V6_SHARED_GAME;
        let mut locations = Locations::built_in();
        let networks =
            MaxMindDatabase::open(NETWORKS_V6_SHARED_GAME.to_vec(), MaxMindLayout::Networks)
                .expect("the fixture is an ASN database");
        locations.set_networks(Arc::new(networks));
        let target = Target::Block(block("::/0"));
        assert_eq!(
            target.networks_within(&locations),
            [AsNumber(33_353), AsNumber(33_353)],
            "both IPv6 networks that share a terminal record are found"
        );
        assert_eq!(
            match RuleBook::propose(target, &locations) {
                Proposal::Warn(warned) => Some(warned.networks),
                Proposal::Clear(_) => None,
            },
            Some(vec![company_network("Sony", AsNumber(33_353))])
        );
    }

    #[test]
    fn warns_before_a_rule_hides_a_game_company_organization() {
        assert_eq!(
            warning(Target::Organization("Rockstar".to_owned())).map(|warned| warned.networks),
            Some(vec![
                company_network("Rockstar", AsNumber(46_555)),
                company_network("Rockstar", AsNumber(202_021)),
            ])
        );
        assert_eq!(
            warning(Target::Organization(
                "Sony Interactive Entertainment LLC".to_owned()
            ))
            .map(|warned| warned.networks),
            Some(vec![
                company_network("Sony", AsNumber(33_353)),
                company_network("Sony", AsNumber(25_562)),
            ])
        );
        assert_eq!(
            warning(Target::Organization("Example Hosting".to_owned())),
            None
        );
    }

    #[test]
    fn hides_the_organization_the_warning_names_whatever_its_case() {
        let book = book(vec![Target::Organization("Rockstar".to_owned())]);
        let mut relay = known_peer(
            [104, 255, 104, 10],
            Some(AsNumber(46_555)),
            IpType::GameServer,
        );
        relay.organization = Some("rockstar".to_owned());
        assert_eq!(
            hidden_by(&book, vec![relay]),
            vec![(Ipv4Addr::new(104, 255, 104, 10).into(), Some(RuleId(1)))]
        );
    }

    #[test]
    fn observes_the_network_organization_and_type_of_a_peer() {
        let lists = Lists::default();
        let registered = Registered {
            organization: Some("Example Hosting".to_owned()),
            ..Registered::default()
        };
        let observed = lists.observe(
            Ipv4Addr::new(10, 0, 0, 1),
            &Registry(Answer::Found(registered)),
        );
        assert_eq!(observed.organization.as_deref(), Some("Example Hosting"));
        assert_eq!(observed.classification.typing().ip_type, IpType::Local);
        let waiting = lists.observe(Ipv4Addr::new(7, 7, 7, 7), &Registry(Answer::Waiting));
        assert_eq!(waiting.organization, None);
        assert!(matches!(
            waiting.classification,
            Classification::Provisional(_)
        ));
    }

    #[test]
    fn takes_the_organization_the_registration_names_so_a_rule_hides_it() {
        let registered = Registered {
            name: Some("GOGL".to_owned()),
            remarks: Vec::new(),
            organization: None,
        };
        let observed = Lists::default().observe(GOOGLE, &Registry(Answer::Found(registered)));
        assert_eq!(observed.organization.as_deref(), Some("GOGL"));
        let book = book(vec![
            Target::Organization("Rockstar".to_owned()),
            Target::Organization("gogl".to_owned()),
        ]);
        let sorted = book.sort([observed]);
        assert_eq!(sorted.hidden.len(), 1);
        assert_eq!(
            sorted.hidden.first().map(|(_, rule)| rule.target.clone()),
            Some(Target::Organization("gogl".to_owned()))
        );
    }
}
