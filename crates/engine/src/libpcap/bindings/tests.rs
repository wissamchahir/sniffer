use std::ffi::{CString, c_char, c_int, c_void};
use std::marker::PhantomData;
use std::net::{IpAddr, Ipv4Addr};
use std::panic::{self, AssertUnwindSafe};
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{
    Capture, Device, DeviceAddress, Error, Functions, Handler, Linktype, Offline, PacketHeader,
    PcapAddress, PcapInterface, PcapStat, Sockaddr, SockaddrIn, Stat, Timeval, devices_from,
    list_with,
};
#[cfg(windows)]
use crate::npcap;

static FREED: AtomicUsize = AtomicUsize::new(0);

static FOUR_BYTES: PacketHeader = PacketHeader {
    ts: Timeval {
        tv_sec: 1_793_999_534,
        tv_usec: 137_643,
    },
    caplen: 4,
    len: 1_000,
};

static EMPTY: PacketHeader = PacketHeader {
    ts: Timeval {
        tv_sec: 0,
        tv_usec: 0,
    },
    caplen: 0,
    len: 1_000,
};

static DATA: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

static READ_ERROR: [u8; 11] = *b"read error\0";

static CLOSED: AtomicUsize = AtomicUsize::new(0);

type Dispatched = (Vec<(u32, u32, Vec<u8>)>, Result<usize, Error>);

fn exported_functions() -> Functions {
    #[cfg(windows)]
    {
        npcap::detect()
            .expect("Npcap loads")
            .functions()
            .expect("wpcap.dll exports every function Sniffer binds")
    }
    #[cfg(not(windows))]
    {
        Functions::system()
    }
}

fn capture_with(functions: Functions) -> Capture<Offline> {
    Capture {
        handle: ptr::null_mut(),
        functions,
        _marker: PhantomData,
    }
}

fn sockaddr_in(address: [u8; 4]) -> SockaddrIn {
    #[cfg(windows)]
    let reported = SockaddrIn {
        _family: super::ADDRESS_FAMILY_INTERNET,
        _port: 0,
        address,
        _zero: [0; 8],
    };
    #[cfg(not(windows))]
    let reported = SockaddrIn {
        _length: 16,
        _family: super::ADDRESS_FAMILY_INTERNET,
        _port: 0,
        address,
        _zero: [0; 8],
    };
    reported
}

#[expect(
    clippy::used_underscore_binding,
    reason = "the family field is named for being unread outside this test"
)]
fn other_address() -> SockaddrIn {
    let mut reported = sockaddr_in([0; 4]);
    #[cfg(windows)]
    {
        reported._family = 23;
    }
    #[cfg(not(windows))]
    {
        reported._family = 30;
    }
    reported
}

#[test]
fn reads_a_listed_adapter_and_skips_addresses_it_cannot_read() {
    let name =
        CString::new("\\Device\\NPF_{00000000-0000-0000-0000-000000000000}").expect("a name");
    let description = CString::new("An adapter").expect("a description");
    let mut address = sockaddr_in([192, 168, 1, 17]);
    let mut netmask = sockaddr_in([255, 255, 255, 0]);
    let mut other = other_address();
    let mut missing = sockaddr_in([10, 0, 0, 2]);
    let mut addresses = [
        PcapAddress {
            next: ptr::null_mut(),
            address: (&raw mut address).cast::<Sockaddr>(),
            netmask: (&raw mut netmask).cast::<Sockaddr>(),
            _broadcast: ptr::null_mut(),
            _destination: ptr::null_mut(),
        },
        PcapAddress {
            next: ptr::null_mut(),
            address: (&raw mut other).cast::<Sockaddr>(),
            netmask: ptr::null_mut(),
            _broadcast: ptr::null_mut(),
            _destination: ptr::null_mut(),
        },
        PcapAddress {
            next: ptr::null_mut(),
            address: ptr::null_mut(),
            netmask: (&raw mut missing).cast::<Sockaddr>(),
            _broadcast: ptr::null_mut(),
            _destination: ptr::null_mut(),
        },
    ];
    addresses[0].next = &raw mut addresses[1];
    addresses[1].next = &raw mut addresses[2];
    let second_name = CString::new("\\Device\\NPF_Loopback").expect("a name");
    let mut interfaces = [
        PcapInterface {
            next: ptr::null_mut(),
            name: name.as_ptr().cast_mut(),
            description: description.as_ptr().cast_mut(),
            addresses: addresses.as_mut_ptr(),
            _flags: 0,
        },
        PcapInterface {
            next: ptr::null_mut(),
            name: second_name.as_ptr().cast_mut(),
            description: ptr::null_mut(),
            addresses: ptr::null_mut(),
            _flags: 0,
        },
    ];
    interfaces[0].next = &raw mut interfaces[1];
    let listed = unsafe { devices_from(interfaces.as_mut_ptr()) }.expect("the list reads");
    assert_eq!(
        listed,
        [
            Device {
                name: "\\Device\\NPF_{00000000-0000-0000-0000-000000000000}".to_owned(),
                description: Some("An adapter".to_owned()),
                addresses: vec![DeviceAddress {
                    address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 17)),
                    netmask: Some(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 0))),
                }],
            },
            Device {
                name: "\\Device\\NPF_Loopback".to_owned(),
                description: None,
                addresses: Vec::new(),
            },
        ]
    );
}

#[test]
fn refuses_an_adapter_without_a_name() {
    let mut interface = PcapInterface {
        next: ptr::null_mut(),
        name: ptr::null_mut(),
        description: ptr::null_mut(),
        addresses: ptr::null_mut(),
        _flags: 0,
    };
    assert_eq!(
        unsafe { devices_from(&raw mut interface) },
        Err(Error::InvalidString)
    );
}

unsafe extern "C" fn find_no_devices(head: *mut *mut PcapInterface, _error: *mut c_char) -> i32 {
    unsafe { *head = ptr::null_mut() };
    0
}

unsafe extern "C" fn free_no_devices(_head: *mut PcapInterface) {
    FREED.fetch_add(1, Ordering::Relaxed);
}

#[test]
fn frees_the_adapter_list_even_when_it_is_empty() {
    let mut functions = exported_functions();
    functions.find_devices = find_no_devices;
    functions.free_devices = free_no_devices;
    FREED.store(0, Ordering::Relaxed);
    assert_eq!(list_with(&functions), Ok(Vec::new()));
    assert_eq!(FREED.load(Ordering::Relaxed), 1);
}

unsafe extern "C" fn find_no_adapters(head: *mut *mut PcapInterface, error: *mut c_char) -> i32 {
    unsafe { *head = ptr::null_mut() };
    for (position, byte) in b"no adapters\0".iter().enumerate() {
        let slot = unsafe { error.add(position) };
        unsafe { *slot = c_char::from_ne_bytes([*byte]) };
    }
    -1
}

#[test]
fn reports_an_error_from_listing_adapters() {
    let mut functions = exported_functions();
    functions.find_devices = find_no_adapters;
    assert_eq!(
        list_with(&functions),
        Err(Error::PcapError("no adapters".to_owned()))
    );
}

unsafe extern "C" fn dispatch_four_bytes_twice(
    _handle: *mut c_void,
    count: c_int,
    handler: Handler,
    user: *mut c_void,
) -> c_int {
    assert_eq!(count, -1_i32, "one call reads every packet of a buffer");
    unsafe { handler(user, &raw const FOUR_BYTES, DATA.as_ptr()) };
    unsafe { handler(user, &raw const FOUR_BYTES, DATA.as_ptr().wrapping_add(4)) };
    2
}

unsafe extern "C" fn dispatch_without_header(
    _handle: *mut c_void,
    _count: c_int,
    handler: Handler,
    user: *mut c_void,
) -> c_int {
    unsafe { handler(user, ptr::null(), DATA.as_ptr()) };
    unsafe { handler(user, &raw const FOUR_BYTES, DATA.as_ptr()) };
    2
}

unsafe extern "C" fn dispatch_without_data(
    _handle: *mut c_void,
    _count: c_int,
    handler: Handler,
    user: *mut c_void,
) -> c_int {
    unsafe { handler(user, &raw const FOUR_BYTES, ptr::null()) };
    1
}

unsafe extern "C" fn dispatch_without_bytes(
    _handle: *mut c_void,
    _count: c_int,
    handler: Handler,
    user: *mut c_void,
) -> c_int {
    unsafe { handler(user, &raw const EMPTY, ptr::null()) };
    1
}

unsafe extern "C" fn dispatch_nothing(
    _handle: *mut c_void,
    _count: c_int,
    _handler: Handler,
    _user: *mut c_void,
) -> c_int {
    0
}

unsafe extern "C" fn dispatch_after_a_break(
    _handle: *mut c_void,
    _count: c_int,
    _handler: Handler,
    _user: *mut c_void,
) -> c_int {
    -2
}

unsafe extern "C" fn dispatch_with_an_error(
    _handle: *mut c_void,
    _count: c_int,
    _handler: Handler,
    _user: *mut c_void,
) -> c_int {
    -1
}

unsafe extern "C" fn read_error(_handle: *mut c_void) -> *mut c_char {
    READ_ERROR.as_ptr().cast_mut().cast()
}

unsafe extern "C" fn no_error_text(_handle: *mut c_void) -> *mut c_char {
    ptr::null_mut()
}

fn dispatched(functions: Functions) -> Dispatched {
    let mut packets = Vec::new();
    let read = capture_with(functions).dispatch(&mut |packet| {
        packets.push((
            packet.header.caplen,
            packet.header.len,
            packet.data.to_vec(),
        ));
    });
    (packets, read)
}

#[test]
fn reads_every_packet_of_a_buffer_in_order_by_its_captured_length() {
    let mut functions = exported_functions();
    functions.dispatch = dispatch_four_bytes_twice;
    let (packets, read) = dispatched(functions);
    assert_eq!(read, Ok(2));
    assert_eq!(
        packets,
        [(4, 1_000, vec![1, 2, 3, 4]), (4, 1_000, vec![5, 6, 7, 8])]
    );
}

#[test]
fn stops_at_a_packet_without_its_header() {
    let mut functions = exported_functions();
    functions.dispatch = dispatch_without_header;
    assert_eq!(dispatched(functions), (Vec::new(), Err(Error::NoHeader)));
}

#[test]
fn refuses_a_packet_without_its_data() {
    let mut functions = exported_functions();
    functions.dispatch = dispatch_without_data;
    assert_eq!(dispatched(functions), (Vec::new(), Err(Error::NoData)));
}

#[test]
fn reads_a_packet_with_no_captured_bytes_without_touching_its_data() {
    let mut functions = exported_functions();
    functions.dispatch = dispatch_without_bytes;
    assert_eq!(dispatched(functions), (vec![(0, 1_000, Vec::new())], Ok(1)));
}

#[test]
fn reads_the_end_of_a_file_a_break_and_an_error_from_reading() {
    let mut functions = exported_functions();
    functions.dispatch = dispatch_nothing;
    assert_eq!(dispatched(functions).1, Err(Error::NoMorePackets));
    let mut breaking_functions = exported_functions();
    breaking_functions.dispatch = dispatch_after_a_break;
    assert_eq!(dispatched(breaking_functions).1, Err(Error::NoMorePackets));
    let mut erroring_functions = exported_functions();
    erroring_functions.dispatch = dispatch_with_an_error;
    erroring_functions.error = read_error;
    assert_eq!(
        dispatched(erroring_functions).1,
        Err(Error::PcapError("read error".to_owned()))
    );
}

#[cfg(windows)]
#[test]
fn reads_an_empty_live_buffer_as_idle() {
    assert_eq!(
        <super::Active as super::State>::AFTER_AN_EMPTY_READ,
        Error::TimeoutExpired
    );
}

#[test]
fn hands_a_panic_in_the_reader_back_after_the_read() {
    let mut functions = exported_functions();
    functions.dispatch = dispatch_four_bytes_twice;
    let mut capture = capture_with(functions);
    let mut packets = 0_i32;
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        capture.dispatch(&mut |_| {
            packets += 1_i32;
            panic!("the reader gave up");
        })
    }));
    let payload = outcome.expect_err("the panic comes back");
    assert_eq!(payload.downcast_ref::<&str>(), Some(&"the reader gave up"));
    assert_eq!(packets, 1_i32);
}

#[test]
fn reports_an_error_without_text_as_a_libpcap_error() {
    let mut functions = exported_functions();
    functions.dispatch = dispatch_with_an_error;
    functions.error = no_error_text;
    assert_eq!(
        dispatched(functions).1,
        Err(Error::PcapError(String::new()))
    );
}

unsafe extern "C" fn statistics_with_numbers(
    _handle: *mut c_void,
    statistics: *mut PcapStat,
) -> i32 {
    let counted = PcapStat {
        received: 530_002,
        dropped: 3,
        interface_dropped: 7,
        #[cfg(windows)]
        captured: 0,
        #[cfg(windows)]
        sent: 0,
        #[cfg(windows)]
        network_dropped: 0,
    };
    unsafe { *statistics = counted };
    0
}

#[test]
fn reads_the_kernel_counts() {
    let mut functions = exported_functions();
    functions.statistics = statistics_with_numbers;
    assert_eq!(
        capture_with(functions).stats(),
        Ok(Stat {
            received: 530_002,
            dropped: 3,
            if_dropped: 7,
        })
    );
}

unsafe extern "C" fn statistics_with_an_error(
    _handle: *mut c_void,
    _statistics: *mut PcapStat,
) -> i32 {
    -1
}

#[test]
fn reports_an_error_from_the_kernel_counts() {
    let mut functions = exported_functions();
    functions.statistics = statistics_with_an_error;
    functions.error = read_error;
    assert_eq!(
        capture_with(functions).stats(),
        Err(Error::PcapError("read error".to_owned()))
    );
}

unsafe extern "C" fn datalink_raw_ip(_handle: *mut c_void) -> i32 {
    12
}

#[test]
fn reads_the_link_type() {
    let mut functions = exported_functions();
    functions.datalink = datalink_raw_ip;
    assert_eq!(capture_with(functions).get_datalink(), Linktype(12));
}

unsafe extern "C" fn close_counted(handle: *mut c_void) {
    CLOSED.fetch_add(handle.addr(), Ordering::Relaxed);
}

#[test]
fn closes_the_handle_of_a_dropped_capture_once_and_nothing_without_one() {
    let mut functions = exported_functions();
    functions.close = close_counted;
    CLOSED.store(0, Ordering::Relaxed);
    drop(capture_with(functions));
    assert_eq!(CLOSED.load(Ordering::Relaxed), 0);
    let mut capture = capture_with(functions);
    capture.handle = ptr::without_provenance_mut(0x5EED);
    drop(capture);
    assert_eq!(CLOSED.load(Ordering::Relaxed), 0x5EED);
}

#[test]
fn refuses_a_string_with_a_nul_byte() {
    let mut capture = capture_with(exported_functions());
    assert_eq!(capture.filter("udp\0"), Err(Error::InvalidInputString));
    #[cfg(windows)]
    let opened =
        Capture::<Offline>::from_file(&npcap::detect().expect("Npcap loads"), Path::new("a\0b"));
    #[cfg(not(windows))]
    let opened = Capture::<Offline>::from_file(Path::new("a\0b"));
    assert!(matches!(opened, Err(Error::InvalidInputString)));
}

#[test]
fn binds_no_function_that_sends_injects_or_redirects_a_packet() {
    let production = include_str!("../bindings.rs")
        .split("#[cfg(test)]\nmod tests;")
        .next()
        .expect("production code starts the file");
    for forbidden in [
        "pcap_sendpacket",
        "pcap_inject",
        "pcap_sendqueue_",
        "pcap_setmode",
    ] {
        assert!(
            !production.contains(forbidden),
            "{forbidden} is bound, but Sniffer only listens"
        );
    }
}

#[cfg(windows)]
#[test]
fn reports_the_missing_export_when_a_module_is_not_wpcap() {
    use sniffer_bindings::GetModuleHandleW;
    use sniffer_bindings::w;

    let module = unsafe { GetModuleHandleW(w!("kernel32.dll")) };
    assert!(!module.0.is_null(), "kernel32 is loaded");
    let loaded = unsafe { Functions::load(module) };
    assert_eq!(loaded.err(), Some(Error::NoExport("pcap_create")));
}

#[cfg(windows)]
#[test]
fn sets_npcap_to_utf_8_strings_when_it_loads() {
    use std::mem;

    use sniffer_bindings::{GetModuleHandleW, GetProcAddress, s, w};

    use super::{ErrorBuffer, Initialize};

    npcap::detect().expect("Npcap is installed");
    let module = unsafe { GetModuleHandleW(w!("wpcap.dll")) };
    let symbol = unsafe { GetProcAddress(module, s!("pcap_init")) }.expect("Npcap has pcap_init");
    let initialize =
        unsafe { mem::transmute::<unsafe extern "system" fn() -> isize, Initialize>(symbol) };
    let mut buffer = ErrorBuffer::new();
    let local_strings = 0;
    assert_eq!(
        unsafe { initialize(local_strings, buffer.pointer()) },
        -1_i32
    );
    assert_eq!(
        buffer.error(),
        Error::PcapError("Multiple pcap_init calls with different character encodings".to_owned())
    );
}
