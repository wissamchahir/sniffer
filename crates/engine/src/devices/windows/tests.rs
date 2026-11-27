use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use sniffer_bindings::{E_POINTER, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND, NO_ERROR};
use sniffer_bindings::{
    NlnsDelay, NlnsIncomplete, NlnsMaximum, NlnsPermanent, NlnsProbe, NlnsReachable, NlnsStale,
    NlnsUnreachable, SOCKADDR_INET,
};

use super::{
    adapter_list, hotspot, hotspot_of_profile_error, ip_address, listed, neighbour_status, state_of,
};
use crate::adapter::{chosen, internet_address, list};
use crate::devices::Hotspot;
use crate::devices::NeighbourState;
use crate::devices::Neighbours as _;
use crate::devices::windows::WindowsNeighbours;
use crate::npcap::detect;

#[test]
fn reads_the_real_neighbour_table_once_with_npcap() {
    let loaded = detect().expect("Npcap loads");
    let adapters = list(&loaded).expect("the system lists its adapters");
    let internet = internet_address().expect("a route to the internet");
    let route = adapters
        .iter()
        .find(|adapter| {
            adapter
                .addresses
                .iter()
                .any(|interface| IpAddr::V4(interface.address) == internet)
        })
        .expect("an adapter to the internet");
    let adapter = chosen(&adapters, &route.id()).expect("the adapter to the internet");
    let reading = WindowsNeighbours.read(&adapter);
    let rows = reading.neighbour_table.expect("the neighbour table reads");
    assert_ne!(rows, [], "the adapter has no neighbour");
    assert!(
        rows.iter().any(|row| row
            .addresses
            .first()
            .is_some_and(|address| adapter.network.has_address(*address))),
        "no neighbour is on the adapter's network"
    );
    assert!(
        reading
            .own_hardware
            .iter()
            .all(|hardware| *hardware != [0; 6]),
        "an own hardware address is all zero: {:?}",
        reading.own_hardware
    );
}

#[test]
fn reads_each_neighbour_state_as_windows_defines_it() {
    assert_eq!(state_of(NlnsUnreachable), NeighbourState::Unreachable);
    assert_eq!(state_of(NlnsIncomplete), NeighbourState::Incomplete);
    for state in [
        NlnsProbe,
        NlnsDelay,
        NlnsStale,
        NlnsReachable,
        NlnsPermanent,
        NlnsMaximum,
    ] {
        assert_eq!(state_of(state), NeighbourState::Usable, "{state:?}");
    }
}

#[test]
fn reads_an_ipv4_and_an_ipv6_neighbour_address() {
    let four = Ipv4Addr::new(192, 168, 137, 23);
    let six = "fd00::23".parse::<Ipv6Addr>().expect("an address");
    assert_eq!(
        ip_address(SOCKADDR_INET::from(SocketAddrV4::new(four, 0))),
        Some(IpAddr::V4(four))
    );
    assert_eq!(
        ip_address(SOCKADDR_INET::from(SocketAddrV6::new(six, 0, 0, 0))),
        Some(IpAddr::V6(six))
    );
}

#[test]
fn reads_the_hotspot_on_every_tick_after_the_first_with_windows() {
    for tick in 1_u32..=3 {
        let reading = hotspot();
        assert!(
            !matches!(reading, Hotspot::Unreadable(_)),
            "tick {tick}: {reading:?}"
        );
    }
}

#[test]
fn reads_a_missing_internet_profile_as_a_hotspot_that_is_not_running() {
    assert_eq!(
        hotspot_of_profile_error(&sniffer_bindings::Error::empty()),
        Hotspot::NotRunning
    );
    assert!(
        matches!(
            hotspot_of_profile_error(&sniffer_bindings::Error::from_hresult(E_POINTER)),
            Hotspot::Unreadable(_)
        ),
        "a real error stays unreadable"
    );
}

#[test]
fn lists_adapters_without_the_address_lists_it_never_reads() {
    let buffer = adapter_list().expect("the system lists its adapters");
    let adapters = listed(&buffer).collect::<Vec<_>>();
    assert_ne!(adapters.len(), 0, "the system has no adapter");
    for adapter in adapters {
        assert!(adapter.FirstAnycastAddress.is_null());
        assert!(adapter.FirstMulticastAddress.is_null());
        assert!(adapter.FirstDnsServerAddress.is_null());
    }
}

#[test]
fn reads_an_empty_neighbour_table_as_success_and_any_other_status_as_a_problem() {
    assert_eq!(neighbour_status(NO_ERROR), Ok(()));
    assert_eq!(neighbour_status(ERROR_NOT_FOUND), Ok(()));
    neighbour_status(ERROR_INVALID_PARAMETER).expect_err("a refused status is a problem");
}
