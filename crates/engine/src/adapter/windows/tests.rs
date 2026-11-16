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
