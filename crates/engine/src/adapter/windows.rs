use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};

use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, GetBestRoute2, MIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE,
    MIB_UNICASTIPADDRESS_ROW, NotifyUnicastIpAddressChange,
};
use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_INET};

const DOCUMENTATION_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

#[must_use]
pub fn internet_address() -> Option<IpAddr> {
    let destination = SOCKADDR_INET::from(SocketAddrV4::new(DOCUMENTATION_ADDRESS, 0));
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    let found = unsafe {
        GetBestRoute2(
            None,
            0,
            None,
            &raw const destination,
            0,
            &raw mut route,
            &raw mut source,
        )
    };
    found.is_ok().then(|| {
        IpAddr::V4(Ipv4Addr::from_bits(u32::from_be(unsafe {
            source.Ipv4.sin_addr.S_un.S_addr
        })))
    })
}

type Callback = Box<dyn Fn() + Send + Sync>;

pub struct AddressWatch {
    handle: HANDLE,
    callback: *mut Callback,
}

unsafe impl Send for AddressWatch {}

impl AddressWatch {
    pub fn start(on_change: impl Fn() + Send + Sync + 'static) -> Option<Self> {
        let callback: *mut Callback = Box::into_raw(Box::new(Box::new(on_change)));
        let mut handle = HANDLE::default();
        let registered = unsafe {
            NotifyUnicastIpAddressChange(
                AF_INET,
                Some(address_changed),
                Some(callback.cast_const().cast()),
                true,
                &raw mut handle,
            )
        };
        if registered.is_err() {
            drop(unsafe { Box::from_raw(callback) });
            return None;
        }
        Some(Self { handle, callback })
    }
}

impl Drop for AddressWatch {
    fn drop(&mut self) {
        if unsafe { CancelMibChangeNotify2(self.handle) }.is_ok() {
            drop(unsafe { Box::from_raw(self.callback) });
        }
    }
}

unsafe extern "system" fn address_changed(
    callback: *const c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    _change: MIB_NOTIFICATION_TYPE,
) {
    let callback = unsafe { &*callback.cast::<Callback>() };
    callback();
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::time::Duration;

    use super::{AddressWatch, internet_address};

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
        let sender = std::sync::Mutex::new(sender);
        let watch = AddressWatch::start(move || {
            let _ = sender.lock().map(|sender| sender.send(()));
        })
        .expect("Windows accepts the address watch");
        assert_eq!(receiver.recv_timeout(Duration::from_secs(5)), Ok(()));
        drop(watch);
    }

    #[test]
    fn releases_its_callback_once_stopped() {
        let (sender, receiver) = mpsc::channel();
        let sender = std::sync::Mutex::new(sender);
        let watch = AddressWatch::start(move || {
            let _ = sender.lock().map(|sender| sender.send(()));
        })
        .expect("Windows accepts the address watch");
        assert_eq!(receiver.recv_timeout(Duration::from_secs(5)), Ok(()));
        drop(watch);
        let end = loop {
            if let Some(error) = receiver.recv_timeout(Duration::from_secs(5)).err() {
                break error;
            }
        };
        assert_eq!(end, RecvTimeoutError::Disconnected);
    }
}
