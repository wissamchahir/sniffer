use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::test_support::fixed;
use proptest::prelude::*;
use proptest::test_runner::TestRunner;

use super::{IpRange, NotASubnet, Subnet, next};

fn an_address_and_its_longest_prefix() -> impl Strategy<Value = (IpAddr, u8)> {
    prop_oneof![
        (any::<u32>(), 0_u8..=32).prop_map(|(bits, prefix_length)| (
            IpAddr::V4(Ipv4Addr::from_bits(bits)),
            prefix_length
        )),
        (any::<u128>(), 0_u8..=128).prop_map(|(bits, prefix_length)| (
            IpAddr::V6(Ipv6Addr::from_bits(bits)),
            prefix_length
        )),
    ]
}

fn is_in_prefix(block: Subnet, address: IpAddr) -> bool {
    let prefix_length = block.prefix_length();
    match (block.first_address(), address) {
        (IpAddr::V4(first), IpAddr::V4(ipv4_address)) => {
            let mask = u32::MAX
                .checked_shl(u32::BITS.saturating_sub(u32::from(prefix_length)))
                .unwrap_or(0);
            first.to_bits() & mask == ipv4_address.to_bits() & mask
        }
        (IpAddr::V6(first), IpAddr::V6(ipv6_address)) => {
            let mask = u128::MAX
                .checked_shl(u128::BITS.saturating_sub(u32::from(prefix_length)))
                .unwrap_or(0);
            first.to_bits() & mask == ipv6_address.to_bits() & mask
        }
        (IpAddr::V4(_), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(_)) => false,
    }
}

fn block(text: &str) -> Subnet {
    Subnet::try_from(text).expect("a valid block")
}

fn v4(bits: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from_bits(bits))
}

fn v6(bits: u128) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from_bits(bits))
}

#[test]
fn reads_an_address_or_a_block_of_either_family() {
    let range = |text| {
        let range = IpRange::try_from(text).expect("a valid range");
        (range.first(), range.last())
    };
    assert_eq!(range("104.24.0.0/14"), (v4(0x6818_0000), v4(0x681B_FFFF)));
    assert_eq!(range("3.4.12.4/32"), (v4(0x0304_0C04), v4(0x0304_0C04)));
    assert_eq!(range("155.133.248.36"), (v4(0x9B85_F824), v4(0x9B85_F824)));
    assert_eq!(range("10.1.2.3/8"), (v4(0x0A00_0000), v4(0x0AFF_FFFF)));
    assert_eq!(range("0.0.0.0/0"), (v4(0), v4(u32::MAX)));
    assert_eq!(
        range("2600:3c00::/32"),
        (
            v6(0x2600_3C00_0000_0000_0000_0000_0000_0000),
            v6(0x2600_3C00_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF)
        )
    );
    assert_eq!(
        range("2a04:4e40::1"),
        (
            v6(0x2A04_4E40_0000_0000_0000_0000_0000_0001),
            v6(0x2A04_4E40_0000_0000_0000_0000_0000_0001)
        )
    );
    assert_eq!(range("::/0"), (v6(0), v6(u128::MAX)));
}

#[test]
fn refuses_text_that_is_not_a_block() {
    for text in [
        "192.168.0/16",
        "192.168.0.0/x",
        "192.168.0.0/33",
        "fd00::/129",
        "fd00::/x",
        "10.0.0.0/",
        "2600:3c00::/",
        "10.0.0.0/+8",
        "10.0.0/8",
        "",
        "10.0.0.0/8/8",
    ] {
        assert_eq!(IpRange::try_from(text), Err(NotASubnet), "{text}");
    }
}

#[test]
fn reads_a_bare_address_as_one_address() {
    assert_eq!(
        Subnet::try_from("155.133.248.36").map(Subnet::prefix_length),
        Ok(32)
    );
    assert_eq!(
        Subnet::try_from("155.133.248.36").map(|block| block.to_string()),
        Ok("155.133.248.36/32".to_owned())
    );
    assert_eq!(
        Subnet::try_from("2600:3c00::1").map(Subnet::prefix_length),
        Ok(128)
    );
    assert_eq!(
        Subnet::try_from("2600:3c00::1").map(|block| block.to_string()),
        Ok("2600:3c00::1/128".to_owned())
    );
}

#[test]
fn refuses_a_range_whose_ends_are_reversed_or_of_two_families() {
    assert_eq!(IpRange::new(Ipv4Addr::from(10), Ipv4Addr::from(9)), None);
    assert_eq!(IpRange::new(Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST), None);
}

#[test]
fn keeps_only_the_network_part_of_the_address() {
    assert_eq!(
        Subnet::new(Ipv4Addr::new(192, 168, 137, 1), 24),
        Some(block("192.168.137.0/24"))
    );
    assert_eq!(block("192.168.137.77/24").to_string(), "192.168.137.0/24");
    assert_eq!(
        Subnet::new("fd00::1".parse::<Ipv6Addr>().expect("an address"), 64),
        Some(block("fd00::/64"))
    );
    assert_eq!(block("fd00::1/64").to_string(), "fd00::/64");
}

#[test]
fn contains_exactly_the_addresses_of_its_prefix() {
    let sharing = block("192.168.137.0/24");
    assert!(sharing.has_address(Ipv4Addr::new(192, 168, 137, 0)));
    assert!(sharing.has_address(Ipv4Addr::new(192, 168, 137, 255)));
    assert!(!sharing.has_address(Ipv4Addr::new(192, 168, 136, 255)));
    assert!(!sharing.has_address(Ipv4Addr::new(192, 168, 138, 0)));
    assert!(!sharing.has_address(Ipv4Addr::new(64, 168, 137, 1)));
    let players = block("2001:4860::/32");
    assert!(players.has_address(block("2001:4860:4860::8888/128").first_address()));
    assert!(!players.has_address(block("2001:4861::1/128").first_address()));
    assert!(!players.has_address(Ipv4Addr::new(8, 8, 8, 8)));
    assert!(!sharing.has_address(block("fd00::1/128").first_address()));
}

#[test]
fn covers_everything_at_length_zero_and_one_address_at_its_longest() {
    assert!(block("0.0.0.0/0").has_address(Ipv4Addr::new(203, 0, 113, 9)));
    let broadcast = block("255.255.255.255/32");
    assert!(broadcast.has_address(Ipv4Addr::BROADCAST));
    assert!(!broadcast.has_address(Ipv4Addr::new(255, 255, 255, 254)));
    assert!(block("::/0").has_address(Ipv6Addr::from(0x2001_4860_u128 << 96_i32)));
    let one = block("2001:db8::1/128");
    assert!(one.has_address(block("2001:db8::1/128").first_address()));
    assert!(!one.has_address(block("2001:db8::2/128").first_address()));
}

#[test]
fn steps_to_the_next_address_until_the_family_ends() {
    assert_eq!(next(v4(9)), Some(v4(10)));
    assert_eq!(next(v4(u32::MAX - 1)), Some(v4(u32::MAX)));
    assert_eq!(next(v4(u32::MAX)), None);
    assert_eq!(next(v6(u128::from(u32::MAX))), Some(v6(1 << 32)));
    assert_eq!(next(v6(u128::MAX)), None);
}

#[test]
fn reads_a_netmask_as_a_prefix_length() {
    assert_eq!(
        Subnet::from_netmask(
            Ipv4Addr::new(192, 168, 1, 17),
            Ipv4Addr::new(255, 255, 255, 0)
        ),
        Some(block("192.168.1.0/24"))
    );
    assert_eq!(
        Subnet::from_netmask(
            Ipv4Addr::new(172, 22, 160, 1),
            Ipv4Addr::new(255, 255, 240, 0)
        )
        .map(Subnet::prefix_length),
        Some(20)
    );
}

#[test]
fn refuses_a_netmask_with_gaps() {
    assert_eq!(
        Subnet::from_netmask(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(255, 0, 255, 0)),
        None
    );
}

#[test]
fn tells_ipv4_blocks_from_ipv6_ones() {
    assert!(block("192.168.0.0/16").is_ipv4());
    assert!(!block("fc00::/7").is_ipv4());
    assert_eq!(
        block("192.168.0.0/16").first_address(),
        IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0))
    );
    assert_eq!(
        block("fc00::/7").first_address(),
        IpAddr::V6(Ipv6Addr::from(0xFC00_u128 << 112_i32))
    );
}

proptest! {
    #![proptest_config(fixed(256))]

    #[test]
    fn prints_every_block_in_a_form_it_reads_back(
        (address, prefix_length) in an_address_and_its_longest_prefix(),
        probes in prop::collection::vec(an_address_and_its_longest_prefix(), 0..8),
    ) {
        let block = Subnet::new(address, prefix_length).expect("a prefix in range");
        let printed = block.to_string();
        prop_assert_eq!(Subnet::try_from(printed.as_str()), Ok(block));
        prop_assert_eq!(block.prefix_length(), prefix_length);
        let range = IpRange::of(block);
        prop_assert_eq!(IpRange::try_from(printed.as_str()), Ok(range));
        for (probe, _) in probes {
            prop_assert_eq!(block.has_address(probe), is_in_prefix(block, probe));
            prop_assert_eq!(block.has_address(probe), range.has_address(probe));
        }
    }
}

fn a_printed_block() -> impl Strategy<Value = String> {
    an_address_and_its_longest_prefix()
        .prop_map(|(address, prefix_length)| format!("{address}/{prefix_length}"))
}

fn text_that_often_reads_as_a_block() -> impl Strategy<Value = String> {
    prop_oneof![
        "[0-9a-f:./]{0,24}",
        a_printed_block(),
        a_printed_block().prop_map(|mut text| {
            text.pop();
            text
        }),
    ]
}

#[test]
fn reads_any_text_as_a_prefix_or_refuses_it() {
    let read_count = Cell::new(0_u32);
    let mut runner = TestRunner::new(fixed(256));
    runner
        .run(&text_that_often_reads_as_a_block(), |text| {
            if let Ok(block) = Subnet::try_from(text.as_str()) {
                read_count.set(read_count.get() + 1);
                prop_assert_eq!(Subnet::try_from(block.to_string().as_str()), Ok(block));
            }
            if let Ok(range) = IpRange::try_from(text.as_str()) {
                prop_assert!(range.first() <= range.last());
                prop_assert_eq!(range.first().is_ipv4(), range.last().is_ipv4());
            }
            Ok(())
        })
        .expect("every text reads back or is refused");
    assert!(read_count.get() > 0);
}
