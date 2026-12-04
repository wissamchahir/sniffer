pub mod as_u16;

use std::ffi::c_void;
use std::net::{SocketAddrV4, SocketAddrV6};

use windows_core::{HRESULT, PWSTR};

use crate::{
    GUID, HANDLE, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, KNOWN_FOLDER_FLAG, SOCKADDR_IN,
    SOCKADDR_IN6, SOCKADDR_IN6_LH_0, SOCKADDR_INET,
};

#[expect(
    non_upper_case_globals,
    reason = "Windows names its known folders this way"
)]
pub const FOLDERID_LocalAppData: GUID = GUID::from_u128(0xF1B3_2785_6FBA_4FCF_9D55_7B8E_7F15_7091);

#[expect(
    non_upper_case_globals,
    reason = "Windows names its known folders this way"
)]
pub const FOLDERID_RoamingAppData: GUID =
    GUID::from_u128(0x3EB6_85DB_65F9_4CF6_A03A_E3EF_6572_9F3D);

#[expect(
    non_upper_case_globals,
    reason = "Windows names its known folders this way"
)]
pub const FOLDERID_System: GUID = GUID::from_u128(0x1AC1_4E77_02E7_4E5D_B744_2EB1_AE51_98B7);

#[cfg(target_pointer_width = "64")]
#[expect(non_snake_case, reason = "Windows names its structure fields this way")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ICMP_ECHO_REPLY32 {
    pub Address: u32,
    pub Status: u32,
    pub RoundTripTime: u32,
    pub DataSize: u16,
    pub Reserved: u16,
    pub Data: *mut c_void,
    pub Options: IP_OPTION_INFORMATION32,
}

#[cfg(target_pointer_width = "64")]
#[expect(non_snake_case, reason = "Windows names its structure fields this way")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IP_OPTION_INFORMATION32 {
    pub Ttl: u8,
    pub Tos: u8,
    pub Flags: u8,
    pub OptionsSize: u8,
    pub OptionsData: *mut u8,
}

impl From<SocketAddrV4> for SOCKADDR_INET {
    fn from(address: SocketAddrV4) -> Self {
        Self {
            Ipv4: SOCKADDR_IN {
                sin_family: as_u16::AF_INET,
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
                sin6_family: as_u16::AF_INET6,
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

#[expect(non_snake_case, reason = "Windows names its functions this way")]
pub fn SHGetKnownFolderPath(folder: &GUID, flags: KNOWN_FOLDER_FLAG, path: &mut PWSTR) -> HRESULT {
    windows_core::link!("shell32.dll" "system" fn SHGetKnownFolderPath(rfid : *const GUID, dwflags : u32, htoken : HANDLE, ppszpath : *mut PWSTR) -> HRESULT);
    unsafe { SHGetKnownFolderPath(folder, flags.cast_unsigned(), HANDLE::default(), path) }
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
        assert_eq!(i32::from(ipv4.sin_family), AF_INET);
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
        assert_eq!(i32::from(ipv6.sin6_family), AF_INET6);
        assert_eq!(ipv6.sin6_port.to_ne_bytes(), 3074_u16.to_be_bytes());
        assert_eq!(ipv6.sin6_flowinfo.to_ne_bytes(), 5_u32.to_be_bytes());
        assert_eq!(unsafe { ipv6.sin6_addr.u.Byte }, ip.octets());
        assert_eq!(unsafe { ipv6.Anonymous.sin6_scope_id }, 9);
    }
}
