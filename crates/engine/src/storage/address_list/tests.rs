use std::fmt::Write as _;
use std::io::{self, Cursor, ErrorKind, Read as _, repeat};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{AddressList, AddressListFailure, FileFailure, LONGEST_FILE, MOST_ADDRESSES};
use crate::test_support;

const FRIEND: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
const FRIEND6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888);

struct Broken;

impl io::Read for Broken {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from(ErrorKind::Other))
    }
}

#[test]
fn refuses_a_list_that_cannot_be_read() {
    assert_eq!(
        AddressList::read(Broken),
        Err(AddressListFailure::Unreadable(FileFailure::from(
            io::Error::from(ErrorKind::Other)
        )))
    );
}

#[test]
fn reads_a_plain_list_and_names_the_bad_line() {
    let text = "203.0.113.7\r\n\n  \n2001:4860:4860::8888\n";
    let list = AddressList::read(Cursor::new(text)).expect("the list reads");
    assert_eq!(
        list.addresses(),
        [IpAddr::from(FRIEND), IpAddr::from(FRIEND6)]
    );
    assert_eq!(
        AddressList::read(Cursor::new("203.0.113.7\nnot-an-address\n")),
        Err(AddressListFailure::Line { number: 2 })
    );
    assert_eq!(
        AddressList::read(Cursor::new(&format!("{}\n", "a".repeat(100)))),
        Err(AddressListFailure::Line { number: 1 })
    );
    assert_eq!(
        AddressList::read(&b"203.0.113.7\n\xff"[..]),
        Err(AddressListFailure::NotText)
    );
    let checked = AddressList::check(Cursor::new(&format!(
        "203.0.113.7\nnot-an-address\n{}\n2001:4860:4860::8888\nanother-bad\n",
        "a".repeat(100)
    )))
    .expect("the list checks");
    assert_eq!(
        checked.addresses(),
        [IpAddr::from(FRIEND), IpAddr::from(FRIEND6)]
    );
    assert_eq!(checked.refused_lines(), [2, 3, 5]);
    assert_eq!(list.refused_lines(), Vec::<usize>::new());
}

#[test]
fn reads_a_list_that_starts_with_a_byte_order_mark() {
    let list = AddressList::read(Cursor::new("\u{feff}203.0.113.7\n")).expect("the list reads");
    assert_eq!(list.addresses(), [IpAddr::from(FRIEND)]);
}

#[test]
fn measurements_names_the_longest_address_line() {
    assert_eq!(
        test_support::measurement("An address line in a plain text list"),
        Some(
            u64::try_from(super::LONGEST_ADDRESS_LINE)
                .expect("the longest address line fits a u64")
        )
    );
}

#[test]
fn refuses_more_addresses_than_a_capture_keeps() {
    let mut text = String::new();
    for index in 0..=MOST_ADDRESSES {
        let third = u8::try_from(index / 256).expect("a third byte");
        let fourth = u8::try_from(index % 256).expect("a fourth byte");
        writeln!(text, "10.0.{third}.{fourth}").unwrap_or_default();
    }
    assert_eq!(
        AddressList::read(Cursor::new(text)),
        Err(AddressListFailure::TooMany {
            most: MOST_ADDRESSES
        })
    );
    let oversized = repeat(b'a').take(u64::try_from(LONGEST_FILE).expect("fits") + 1);
    assert_eq!(
        AddressList::read(oversized),
        Err(AddressListFailure::TooBig {
            longest: LONGEST_FILE
        })
    );
}
