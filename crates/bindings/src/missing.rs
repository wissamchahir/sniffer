use std::net::{SocketAddrV4, SocketAddrV6};

use crate::{
    ADDRESS_FAMILY, GUID, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_IN6_LH_0, SOCKADDR_INET,
};

#[expect(
    non_upper_case_globals,
    reason = "Windows names its known folders this way"
)]
pub const FOLDERID_LocalAppData: GUID = GUID::from_u128(0xf1b3_2785_6fba_4fcf_9d55_7b8e_7f15_7091);

#[expect(
    non_upper_case_globals,
    reason = "Windows names its known folders this way"
)]
pub const FOLDERID_RoamingAppData: GUID =
    GUID::from_u128(0x3eb6_85db_65f9_4cf6_a03a_e3ef_6572_9f3d);

#[expect(
    non_upper_case_globals,
    reason = "Windows names its known folders this way"
)]
pub const FOLDERID_System: GUID = GUID::from_u128(0x1ac1_4e77_02e7_4e5d_b744_2eb1_ae51_98b7);

impl From<SocketAddrV4> for SOCKADDR_INET {
    fn from(address: SocketAddrV4) -> Self {
        Self {
            Ipv4: SOCKADDR_IN {
                sin_family: ADDRESS_FAMILY(as_u16::AF_INET),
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
                sin6_family: ADDRESS_FAMILY(as_u16::AF_INET6),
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

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

    use crate::{AF_INET, AF_INET6, SOCKADDR_INET};

    #[test]
    fn writes_an_ipv4_socket_address_in_network_order() {
        let address =
            SOCKADDR_INET::from(SocketAddrV4::new(Ipv4Addr::new(192, 168, 137, 23), 3074));
        let ipv4 = unsafe { address.Ipv4 };
        assert_eq!(i32::from(ipv4.sin_family.0), AF_INET);
        assert_eq!(ipv4.sin_port.to_ne_bytes(), 3074_u16.to_be_bytes());
        assert_eq!(
            unsafe { ipv4.sin_addr.S_un.S_addr }.to_ne_bytes(),
            [192, 168, 137, 23]
        );
    }

    #[test]
    fn writes_an_ipv6_socket_address_in_network_order() {
        let ip = "fd00::23".parse::<Ipv6Addr>().expect("an address");
        let address = SOCKADDR_INET::from(SocketAddrV6::new(ip, 3074, 5, 9));
        let ipv6 = unsafe { address.Ipv6 };
        assert_eq!(i32::from(ipv6.sin6_family.0), AF_INET6);
        assert_eq!(ipv6.sin6_port.to_ne_bytes(), 3074_u16.to_be_bytes());
        assert_eq!(ipv6.sin6_flowinfo.to_ne_bytes(), 5_u32.to_be_bytes());
        assert_eq!(unsafe { ipv6.sin6_addr.u.Byte }, ip.octets());
        assert_eq!(unsafe { ipv6.Anonymous.sin6_scope_id }, 9);
    }
}

pub mod as_u16 {
    const fn narrowed(value: i32) -> u16 {
        assert!(
            value.cast_unsigned() >> u16::BITS == 0,
            "the constant fits in sixteen bits"
        );
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the assertion above checks the range when compiling"
        )]
        {
            value.cast_unsigned() as u16
        }
    }

    pub const AF_APPLETALK: u16 = narrowed(crate::AF_APPLETALK);
    pub const AF_INET: u16 = narrowed(crate::AF_INET);
    pub const AF_INET6: u16 = narrowed(crate::AF_INET6);
    pub const AF_UNSPEC: u16 = narrowed(crate::AF_UNSPEC);
    pub const DNS_TYPE_A: u16 = narrowed(crate::DNS_TYPE_A);
    pub const DNS_TYPE_AAAA: u16 = narrowed(crate::DNS_TYPE_AAAA);
    pub const DNS_TYPE_MX: u16 = narrowed(crate::DNS_TYPE_MX);
    pub const DNS_TYPE_PTR: u16 = narrowed(crate::DNS_TYPE_PTR);
    pub const DNS_TYPE_SOA: u16 = narrowed(crate::DNS_TYPE_SOA);
    pub const DNS_TYPE_TEXT: u16 = narrowed(crate::DNS_TYPE_TEXT);
}
