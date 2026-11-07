use windows::Win32::Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash};

use super::ListsSystem;
use crate::connectivity::{ConnectivityWatch, Reach};
use crate::folders::Folders;
use crate::http::{Exchange, WinHttp};
use crate::service::Sink;

pub struct WindowsLists;

impl ListsSystem for WindowsLists {
    fn folders(&self) -> Result<Folders, String> {
        Folders::locate().map_err(|error| error.0)
    }

    fn exchange(&self) -> Result<Box<dyn Exchange>, String> {
        WinHttp::open().map(|http| -> Box<dyn Exchange> { Box::new(http) })
    }

    fn sha256(&self, bytes: &[u8]) -> Option<[u8; 32]> {
        let mut digest = [0; 32];
        unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, None, bytes, &mut digest) }
            .is_ok()
            .then_some(digest)
    }

    fn watch_reach(&self, changes: Sink<Reach>) -> Option<Box<dyn Send>> {
        ConnectivityWatch::start(move |reach| {
            changes.deliver(reach);
        })
        .map(|watch| -> Box<dyn Send> { Box::new(watch) })
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;
    use std::sync::mpsc;
    use std::time::Duration;

    use super::WindowsLists;
    use crate::lists::ListsSystem;
    use crate::service::Sink;

    #[test]
    fn hashes_with_windows_sha256() {
        let digest = WindowsLists.sha256(b"abc").expect("CNG hashes");
        let hex = digest.iter().fold(String::new(), |mut hex, byte| {
            let _ = write!(hex, "{byte:02x}");
            hex
        });
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn finds_the_cache_under_local_application_data() {
        let folders = WindowsLists.folders().expect("Windows names the folders");
        assert!(folders.local().ends_with("AppData\\Local\\Sniffer"));
    }

    #[test]
    fn opens_windows_http_and_hears_the_connectivity_level() {
        assert!(WindowsLists.exchange().is_ok());
        let (heard, hearing) = mpsc::channel();
        let watch = WindowsLists.watch_reach(Sink::new(move |reach| heard.send(reach).is_ok()));
        assert!(watch.is_some());
        assert!(hearing.recv_timeout(Duration::from_secs(5)).is_ok());
    }
}
