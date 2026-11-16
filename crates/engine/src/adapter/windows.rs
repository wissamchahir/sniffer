use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};

use sniffer_bindings::SOCKADDR_INET;
use sniffer_bindings::{GetBestRoute2, MIB_IPFORWARD_ROW2, NET_IFINDEX};

use crate::notification::AddressChanges;
use crate::service::Cause;

const DOCUMENTATION_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

#[must_use]
pub fn internet_address() -> Option<IpAddr> {
    let destination = SOCKADDR_INET::from(SocketAddrV4::new(DOCUMENTATION_ADDRESS, 0));
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    let found = unsafe {
        GetBestRoute2(
            None,
            NET_IFINDEX(0),
            None,
            &raw const destination,
            0,
            &raw mut route,
            &raw mut source,
        )
    };
    found.is_ok().then(|| {
        let ipv4 = unsafe { source.Ipv4 };
        let bits = unsafe { ipv4.sin_addr.S_un.S_addr };
        IpAddr::V4(Ipv4Addr::from_bits(u32::from_be(bits)))
    })
}

#[derive(Debug)]
pub struct AddressWatch {
    _changes: AddressChanges,
}

impl AddressWatch {
    pub fn start(
        on_change: impl Fn() + Send + Sync + 'static,
        on_failure: impl Fn(Cause) + Send + Sync + 'static,
    ) -> Option<Self> {
        let changes = AddressChanges::start(on_change, on_failure)?;
        Some(Self { _changes: changes })
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::sync::Mutex;
    use std::sync::mpsc::{self, RecvTimeoutError};

    use super::{AddressWatch, internet_address};
    use crate::test_support::PATIENCE;

    #[test]
    fn picks_the_same_source_address_as_windows_route_lookup() {
        let output = Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "(Find-NetRoute -RemoteIPAddress 192.0.2.1 | Select-Object -First 1).IPAddress",
            ])
            .output()
            .expect("PowerShell runs");
        let expected = String::from_utf8_lossy(&output.stdout).trim().parse().ok();
        assert_eq!(internet_address(), expected);
    }

    #[test]
    fn reports_the_current_addresses_as_soon_as_it_starts() {
        let (sender, receiver) = mpsc::channel();
        let shared_sender = Mutex::new(sender);
        let watch = AddressWatch::start(
            move || {
                drop(
                    shared_sender
                        .lock()
                        .map(|locked_sender| locked_sender.send(())),
                );
            },
            |_| {},
        )
        .expect("Windows accepts the address watch");
        assert_eq!(receiver.recv_timeout(PATIENCE), Ok(()));
        drop(watch);
    }

    #[test]
    fn releases_its_callback_once_stopped() {
        let (sender, receiver) = mpsc::channel();
        let shared_sender = Mutex::new(sender);
        let watch = AddressWatch::start(
            move || {
                drop(
                    shared_sender
                        .lock()
                        .map(|locked_sender| locked_sender.send(())),
                );
            },
            |_| {},
        )
        .expect("Windows accepts the address watch");
        assert_eq!(receiver.recv_timeout(PATIENCE), Ok(()));
        drop(watch);
        let end = loop {
            if let Some(error) = receiver.recv_timeout(PATIENCE).err() {
                break error;
            }
        };
        assert_eq!(end, RecvTimeoutError::Disconnected);
    }
}
