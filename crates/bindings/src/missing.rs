use std::net::{SocketAddrV4, SocketAddrV6};

use crate::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, GUID, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN,
    SOCKADDR_IN6, SOCKADDR_IN6_LH_0, SOCKADDR_INET,
};

#[allow(non_upper_case_globals)]
pub const FOLDERID_LocalAppData: GUID = GUID::from_u128(0xf1b3_2785_6fba_4fcf_9d55_7b8e_7f15_7091);

#[allow(non_upper_case_globals)]
pub const FOLDERID_RoamingAppData: GUID =
    GUID::from_u128(0x3eb6_85db_65f9_4cf6_a03a_e3ef_6572_9f3d);

#[allow(non_upper_case_globals)]
pub const FOLDERID_System: GUID = GUID::from_u128(0x1ac1_4e77_02e7_4e5d_b744_2eb1_ae51_98b7);

impl From<SocketAddrV4> for SOCKADDR_INET {
    fn from(address: SocketAddrV4) -> Self {
        Self {
            Ipv4: SOCKADDR_IN {
                sin_family: ADDRESS_FAMILY(AF_INET as u16),
                sin_port: address.port().to_be(),
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: address.ip().to_bits().to_be(),
                    },
                },
                ..SOCKADDR_IN::default()
            },
        }
    }
}

impl From<SocketAddrV6> for SOCKADDR_INET {
    fn from(address: SocketAddrV6) -> Self {
        Self {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: ADDRESS_FAMILY(AF_INET6 as u16),
                sin6_port: address.port().to_be(),
                sin6_flowinfo: address.flowinfo().to_be(),
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 {
                        Byte: address.ip().octets(),
                    },
                },
                Anonymous: SOCKADDR_IN6_LH_0 {
                    sin6_scope_id: address.scope_id(),
                },
            },
        }
    }
}
