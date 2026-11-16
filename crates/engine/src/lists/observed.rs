use std::net::IpAddr;

use super::Lists;
use super::ip_types::{Answer, Classification, LookupAnswers};
use crate::location::{AsNumber, Locations};
use crate::source::Source;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observed {
    pub address: IpAddr,
    pub network: Option<AsNumber>,
    pub organization: Option<String>,
    pub country: Option<String>,
    pub ports: Vec<u16>,
    pub classification: Classification<'static>,
    pub classification_source: Option<Source>,
}

impl Lists {
    #[must_use]
    pub fn observe(&self, address: impl Into<IpAddr>, lookups: &dyn LookupAnswers) -> Observed {
        self.observe_in(&self.locations(), address, lookups)
    }

    #[must_use]
    pub fn observe_in(
        &self,
        locations: &Locations,
        address: impl Into<IpAddr>,
        lookups: &dyn LookupAnswers,
    ) -> Observed {
        let address = address.into();
        let network = locations.network_number(address);
        let (classification, classification_source) =
            self.classify_with_source(locations, address, network, lookups);
        Observed {
            address,
            network,
            organization: match lookups.registered(address) {
                Answer::Found(registered) => registered.organization().map(str::to_owned),
                Answer::Waiting | Answer::Offline | Answer::Nothing => None,
            },
            country: None,
            ports: Vec::new(),
            classification,
            classification_source,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use crate::hiding::{Rule, RuleBook, RuleId, Target};
    use crate::lists::Lists;
    use crate::lists::ip_types::{
        Answer, Classification, Hostname, IpType, LookupAnswers, Registered,
    };
    use crate::test_support::GOOGLE;

    struct Registry(Answer<Registered>);

    impl LookupAnswers for Registry {
        fn hostname(&self, _address: IpAddr) -> Answer<Hostname<'_>> {
            Answer::Nothing
        }

        fn registered(&self, _address: IpAddr) -> Answer<&Registered> {
            match &self.0 {
                Answer::Found(registered) => Answer::Found(registered),
                Answer::Waiting | Answer::Offline | Answer::Nothing => Answer::Waiting,
            }
        }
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
        let book = RuleBook::from_rules(
            [
                Target::Organization("Rockstar".to_owned()),
                Target::Organization("gogl".to_owned()),
            ]
            .into_iter()
            .zip(1..)
            .map(|(target, number)| Rule {
                id: RuleId(number),
                target,
                is_on: true,
            })
            .collect(),
        );
        let sorted = book.sort([observed]);
        assert_eq!(sorted.hidden.len(), 1);
        assert_eq!(
            sorted.hidden.first().map(|(_, rule)| rule.target.clone()),
            Some(Target::Organization("gogl".to_owned()))
        );
    }
}
