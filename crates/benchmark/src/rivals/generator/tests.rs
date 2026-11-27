use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use super::{Generator, PAYLOAD, PORT};

fn receiver() -> (UdpSocket, SocketAddrV4) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket on loopback");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    let port = socket.local_addr().expect("the bound address").port();
    (socket, SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
}

#[test]
fn sends_the_payload_at_a_slow_rate_and_counts_it() {
    let (socket, target) = receiver();
    let mut generator = Generator::start_to(target, 1000, 0.3).expect("a generator");
    let sent = generator.wait().expect("the sender finishes");
    assert!(sent >= 200, "sent {sent}");
    assert!(sent <= 400, "sent {sent}");
    let mut buffer = [0_u8; 128];
    let length = socket.recv(&mut buffer).expect("a datagram");
    assert_eq!(buffer.get(..length), Some(PAYLOAD.as_slice()));
    assert_eq!(length, 64);
    assert!(generator.first_sent().is_some());
}

#[test]
fn never_sends_ahead_of_its_rate_above_the_slow_rate_ceiling() {
    let (socket, target) = receiver();
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .expect("a short read timeout");
    let draining = thread::spawn(move || {
        let mut buffer = [0_u8; 128];
        let mut received = 0_u64;
        while socket.recv(&mut buffer).is_ok() {
            received += 1;
        }
        received
    });
    let mut generator = Generator::start_to(target, 20_000, 0.3).expect("a generator");
    let sent = generator.wait().expect("the sender finishes");
    let received = draining.join().expect("the receiver ends");
    assert!(sent >= 1, "sent {sent}");
    assert!(sent <= 6001, "sent {sent}");
    assert!(received <= sent, "received {received} of {sent}");
}

#[test]
fn stops_early_when_told_to_finish() {
    let (_socket, target) = receiver();
    let started = Instant::now();
    let mut generator = Generator::start_to(target, 1000, 60.0).expect("a generator");
    while generator.first_sent().is_none() {
        thread::sleep(Duration::from_millis(1));
    }
    let sent = generator.finish().expect("the sender stops");
    assert!(sent >= 1);
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(generator.wait().expect("a second wait"), sent);
}

#[test]
fn has_sent_nothing_before_the_first_datagram() {
    let (_socket, target) = receiver();
    let mut generator = Generator::start_to(target, 1000, 0.0).expect("a generator");
    assert_eq!(generator.wait().expect("the sender finishes"), 0);
    assert!(generator.first_sent().is_none());
}

#[test]
fn aims_at_the_fixed_port() {
    assert_eq!(PORT, 6672);
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, PORT)).expect("a socket on the fixed port");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    let mut generator = Generator::start(Ipv4Addr::LOCALHOST, 1000, 0.05).expect("a generator");
    let mut buffer = [0_u8; 128];
    let length = socket
        .recv(&mut buffer)
        .expect("a datagram on the fixed port");
    generator.wait().expect("the sender finishes");
    assert_eq!(buffer.get(..length), Some(PAYLOAD.as_slice()));
}
