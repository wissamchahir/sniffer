use std::process::Command;
use std::sync::Mutex;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};

use sniffer_bindings::{GetBestRoute2, MIB_IPFORWARD_ROW2, NET_IFINDEX, SOCKADDR_INET};

use super::{internet_address, links, succeeded};
use crate::adapter::{AdapterId, Link};
use crate::notification::AddressChanges;
use crate::testing::PATIENCE;

fn started_watch() -> (AddressChanges, Receiver<()>) {
    let (sender, receiver) = mpsc::channel();
    let shared_sender = Mutex::new(sender);
    let watch = AddressChanges::start(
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
    (watch, receiver)
}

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
fn reads_each_adapters_link_as_windows_powershell_reports_it() {
    let output = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "Get-NetAdapter -IncludeHidden | ForEach-Object { \
             $forwarding = (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4 \
             -ErrorAction SilentlyContinue).Forwarding; \
             '{0} {1} {2} {3}' -f $_.InterfaceGuid, $_.ifOperStatus, $_.HardwareInterface, $forwarding }",
        ])
        .output()
        .expect("PowerShell runs");
    let read = links();
    let reported = String::from_utf8_lossy(&output.stdout).into_owned();
    let mut compared = 0_usize;
    for line in reported.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [guid, status, hardware, rest @ ..] = fields.as_slice() else {
            continue;
        };
        let expected = if *status == "Up" {
            Link::Connected {
                is_hardware: *hardware == "True",
                is_forwarding: rest.first() == Some(&"Enabled"),
            }
        } else {
            Link::Disconnected
        };
        let found = read
            .iter()
            .find(|(id, _)| *id == AdapterId::of(guid))
            .map(|(_, link)| *link);
        assert_eq!(found, Some(expected), "{line}");
        compared += 1_usize;
    }
    assert!(compared > 0_usize, "{reported}");
}

#[test]
fn reports_the_current_addresses_as_soon_as_it_starts() {
    let (watch, receiver) = started_watch();
    assert_eq!(receiver.recv_timeout(PATIENCE), Ok(()));
    drop(watch);
}

#[test]
fn releases_its_callback_once_stopped() {
    let (watch, receiver) = started_watch();
    assert_eq!(receiver.recv_timeout(PATIENCE), Ok(()));
    drop(watch);
    let end = loop {
        if let Some(error) = receiver.recv_timeout(PATIENCE).err() {
            break error;
        }
    };
    assert_eq!(end, RecvTimeoutError::Disconnected);
}

#[test]
fn reads_a_failed_route_lookup_as_a_failure() {
    let destination = SOCKADDR_INET::default();
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    let status = unsafe {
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
    assert!(!succeeded(status), "{status:?}");
}
