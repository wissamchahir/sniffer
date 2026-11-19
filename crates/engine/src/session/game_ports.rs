use std::collections::HashSet;

use super::Owner;
use crate::datagram::{Direction, Ports};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct GamePorts {
    learned: HashSet<u16>,
}

impl GamePorts {
    pub(crate) fn is_heard_on(&self, owner: Owner, direction: Direction, ports: Ports) -> bool {
        ports.remote == ports.local
            || (owner == Owner::PartyHost
                && direction == Direction::Received
                && self.learned.contains(&ports.local))
    }

    pub(crate) fn learn(&mut self, owner: Owner, is_two_way: bool, ports: Ports) {
        if owner == Owner::Unlisted && is_two_way {
            self.learned.insert(ports.local);
        }
    }
}

pub(crate) fn is_company(owner: Owner, is_on_game_port: bool) -> bool {
    owner != Owner::Unlisted && !is_on_game_port
}

#[cfg(test)]
mod tests {
    use super::{GamePorts, Owner, Ports, is_company};
    use crate::VariantArray as _;
    use crate::datagram::Direction;

    const CONSOLE_SIDE: Ports = Ports {
        local: 6672,
        remote: 3454,
    };

    fn learned_from(owner: Owner, is_two_way: bool) -> GamePorts {
        let mut game_ports = GamePorts::default();
        game_ports.learn(
            owner,
            is_two_way,
            Ports {
                local: 6672,
                remote: 6672,
            },
        );
        game_ports
    }

    #[test]
    fn hears_one_port_at_both_ends_as_the_game_port_for_every_owner() {
        let same_port = Ports {
            local: 50_000,
            remote: 50_000,
        };
        for owner in Owner::VARIANTS {
            for direction in Direction::VARIANTS {
                assert!(
                    GamePorts::default().is_heard_on(*owner, *direction, same_port),
                    "{owner:?} {direction:?}"
                );
            }
        }
    }

    #[test]
    fn hears_only_a_party_host_answering_on_a_learned_port_as_the_game_port() {
        let learned = learned_from(Owner::Unlisted, true);
        assert!(learned.is_heard_on(Owner::PartyHost, Direction::Received, CONSOLE_SIDE));
        assert!(!learned.is_heard_on(Owner::PartyHost, Direction::Sent, CONSOLE_SIDE));
        assert!(!learned.is_heard_on(Owner::Company, Direction::Received, CONSOLE_SIDE));
        assert!(!GamePorts::default().is_heard_on(
            Owner::PartyHost,
            Direction::Received,
            CONSOLE_SIDE
        ));
    }

    #[test]
    fn learns_only_from_an_unlisted_peer_heard_both_ways() {
        for (owner, is_two_way, is_learned) in [
            (Owner::Unlisted, true, true),
            (Owner::Unlisted, false, false),
            (Owner::PartyHost, true, false),
            (Owner::Company, true, false),
        ] {
            assert_eq!(
                learned_from(owner, is_two_way).is_heard_on(
                    Owner::PartyHost,
                    Direction::Received,
                    CONSOLE_SIDE
                ),
                is_learned,
                "{owner:?} {is_two_way}"
            );
        }
    }

    #[test]
    fn counts_a_listed_owner_as_a_company_only_off_the_game_port() {
        assert!(!is_company(Owner::Unlisted, false));
        assert!(is_company(Owner::Company, false));
        assert!(is_company(Owner::PartyHost, false));
        assert!(!is_company(Owner::PartyHost, true));
    }
}
