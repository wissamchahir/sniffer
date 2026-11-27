use std::net::Ipv4Addr;
use std::sync::mpsc;
use std::time::SystemTime;

use super::label;
use crate::capturing::Command as CaptureCommand;
use crate::datagram::Datagram;
use crate::service::{Sink, Stopped};
use crate::sniffer::StopError;
use crate::storage::{Command, StorageReply, ask};
use crate::testing::{FRIEND, PATIENCE, Scratch, ScriptedPinger, TestCapture, TestEngine};
use crate::testing::{hold_storage_until_asked_to_stop, until};

const PEERS: [Ipv4Addr; 3] = [
    Ipv4Addr::new(203, 0, 113, 7),
    Ipv4Addr::new(203, 0, 113, 8),
    Ipv4Addr::new(203, 0, 113, 9),
];

fn datagrams() -> Vec<Datagram> {
    PEERS
        .iter()
        .map(|&peer| Datagram {
            bytes: 60,
            time: SystemTime::now(),
            ..Datagram::sample(peer.into())
        })
        .collect()
}

#[test]
fn a_stop_after_another_service_died_still_saves_the_history() {
    let scratch = Scratch::new();
    let sniffer = TestEngine::default()
        .capturing(TestCapture::delivering(datagrams()))
        .pinging(ScriptedPinger::broken())
        .keeping(&scratch)
        .build()
        .expect("the services start");
    let held = hold_storage_until_asked_to_stop(&sniffer);
    held.started
        .recv_timeout(PATIENCE)
        .expect("the storage is held");
    assert!(sniffer.capture_handle().has_sent(CaptureCommand::start()));
    assert!(until(&sniffer, || sniffer.died().is_some()));
    assert!(until(&sniffer, || sniffer.capture().peer_count == PEERS.len()));
    assert!(matches!(
        sniffer.stop(),
        Err(StopError::Service(Stopped { thread, .. })) if thread == "line"
    ));
    held.finished
        .recv_timeout(PATIENCE)
        .expect("the stop let the storage go");
    let again = TestEngine::default()
        .keeping(&scratch)
        .build()
        .expect("the services start again");
    let everyone = ask(again.storage_handle(), Command::Everyone).expect("history answers");
    assert_eq!(everyone.len(), PEERS.len());
    assert_eq!(again.stop(), Ok(()));
}

#[test]
fn a_stop_saves_a_label_sent_before_it() {
    let scratch = Scratch::new();
    let sniffer = TestEngine::default()
        .keeping(&scratch)
        .build()
        .expect("the services start");
    let held = hold_storage_until_asked_to_stop(&sniffer);
    held.started
        .recv_timeout(PATIENCE)
        .expect("the storage is held");
    let (answered, answer) = mpsc::channel();
    let reply = StorageReply::to(Sink::new(move |saved| answered.send(saved).is_ok()));
    assert!(
        sniffer
            .storage_handle()
            .has_sent(Command::Edit(label("Friend"), reply))
    );
    assert_eq!(sniffer.stop(), Ok(()));
    assert_eq!(answer.recv_timeout(PATIENCE), Ok(Ok(())));
    let again = TestEngine::default()
        .keeping(&scratch)
        .build()
        .expect("the services start again");
    assert_eq!(
        again.notes(FRIEND.into()).map(|notes| notes.label),
        Ok(Some("Friend".to_owned()))
    );
    assert_eq!(again.stop(), Ok(()));
}
