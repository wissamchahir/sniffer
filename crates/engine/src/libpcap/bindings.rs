#[cfg(not(windows))]
#[link(name = "pcap")]
unsafe extern "C" {
    fn pcap_close(handle: *mut c_void);
    fn pcap_geterr(handle: *mut c_void) -> *mut c_char;
    fn pcap_compile(
        handle: *mut c_void,
        program: *mut BpfProgram,
        expression: *const c_char,
        optimize: c_int,
        netmask: u32,
    ) -> c_int;
    fn pcap_setfilter(handle: *mut c_void, program: *mut BpfProgram) -> c_int;
    fn pcap_freecode(program: *mut BpfProgram);
    fn pcap_dispatch(
        handle: *mut c_void,
        count: c_int,
        handler: Handler,
        user: *mut c_void,
    ) -> c_int;
    fn pcap_stats(handle: *mut c_void, statistics: *mut PcapStat) -> c_int;
    fn pcap_datalink(handle: *mut c_void) -> c_int;
    fn pcap_findalldevs(head: *mut *mut PcapInterface, error: *mut c_char) -> c_int;
    fn pcap_freealldevs(head: *mut PcapInterface);
    #[cfg(test)]
    fn pcap_open_offline(path: *const c_char, error: *mut c_char) -> *mut c_void;
}

#[cfg(test)]
mod tests;

use super::Linktype;
#[cfg(windows)]
use crate::npcap::NpcapLibrary;
use std::any::Any;
#[cfg(windows)]
use std::ffi::c_uint;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
#[cfg(all(windows, test))]
use std::fs::File;
use std::marker::PhantomData;
#[cfg(windows)]
use std::mem;
use std::net::{IpAddr, Ipv4Addr};
#[cfg(all(windows, test))]
use std::os::windows::io::IntoRawHandle as _;
use std::panic::{self, AssertUnwindSafe};
#[cfg(test)]
use std::path::Path;
use std::ptr::{self, NonNull};
use std::slice;
#[cfg(windows)]
use std::time::Duration;

const ERROR_BUFFER_BYTES: usize = 256;
#[cfg(windows)]
const UTF_8_STRINGS: c_uint = 1;
const OPTIMIZE_FILTER: i32 = 1;
const PCAP_ERROR_BREAK: c_int = -2;
const EVERY_PACKET_IN_ONE_BUFFER: c_int = -1;
#[cfg(windows)]
const BATCH_BYTES: c_int = 16_000;

#[cfg(windows)]
const ADDRESS_FAMILY_INTERNET: u16 = 2;
#[cfg(not(windows))]
const ADDRESS_FAMILY_INTERNET: u8 = 2;

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Timeval {
    pub tv_sec: i32,
    pub tv_usec: i32,
}

#[cfg(not(windows))]
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct Timeval {
    pub tv_sec: i64,
    pub tv_usec: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct PacketHeader {
    pub ts: Timeval,
    pub caplen: u32,
    pub len: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PcapStat {
    received: u32,
    dropped: u32,
    interface_dropped: u32,
    #[cfg(windows)]
    captured: u32,
    #[cfg(windows)]
    sent: u32,
    #[cfg(windows)]
    network_dropped: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub received: u32,
    pub dropped: u32,
    pub if_dropped: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidString,
    InvalidInputString,
    PcapError(String),
    TimeoutExpired,
    NoMorePackets,
    NoHeader,
    NoData,
    NoExport(&'static str),
}

#[cfg(windows)]
#[repr(C)]
struct Sockaddr {
    family: u16,
    _data: [u8; 14],
}

#[cfg(not(windows))]
#[repr(C)]
struct Sockaddr {
    _length: u8,
    family: u8,
    _data: [u8; 14],
}

#[cfg(windows)]
#[repr(C)]
struct SockaddrIn {
    _family: u16,
    _port: u16,
    address: [u8; 4],
    _zero: [u8; 8],
}

#[cfg(not(windows))]
#[repr(C)]
struct SockaddrIn {
    _length: u8,
    _family: u8,
    _port: u16,
    address: [u8; 4],
    _zero: [u8; 8],
}

#[repr(C)]
struct PcapAddress {
    next: *mut PcapAddress,
    address: *mut Sockaddr,
    netmask: *mut Sockaddr,
    _broadcast: *mut Sockaddr,
    _destination: *mut Sockaddr,
}

#[repr(C)]
struct PcapInterface {
    next: *mut PcapInterface,
    name: *mut c_char,
    description: *mut c_char,
    addresses: *mut PcapAddress,
    _flags: u32,
}

#[repr(C)]
struct BpfProgram {
    length: u32,
    instructions: *mut c_void,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeviceAddress {
    pub address: IpAddr,
    pub netmask: Option<IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Device {
    pub name: String,
    pub description: Option<String>,
    pub addresses: Vec<DeviceAddress>,
}

impl Device {
    #[cfg(windows)]
    pub(crate) fn list(library: &NpcapLibrary) -> Result<Vec<Self>, Error> {
        list_with(&library.functions()?)
    }

    #[cfg(not(windows))]
    pub(crate) fn list() -> Result<Vec<Self>, Error> {
        list_with(&Functions::system())
    }
}

struct ErrorBuffer([c_char; ERROR_BUFFER_BYTES]);

impl ErrorBuffer {
    fn new() -> Self {
        Self([0; ERROR_BUFFER_BYTES])
    }

    fn pointer(&mut self) -> *mut c_char {
        self.0.as_mut_ptr()
    }

    fn error(&mut self) -> Error {
        Error::PcapError(text(self.pointer()))
    }
}

#[repr(C)]
pub(crate) struct Packet<'frame> {
    pub header: &'frame PacketHeader,
    pub data: &'frame [u8],
}

struct Visit<'each> {
    each: &'each mut dyn FnMut(Packet<'_>),
    outcome: Outcome,
}

enum Outcome {
    Visiting,
    Failed(Error),
    Panicked(Box<dyn Any + Send>),
}

#[cfg(test)]
pub(crate) enum Offline {}

pub(crate) trait State {
    const AFTER_AN_EMPTY_READ: Error;
}

#[cfg(test)]
impl State for Offline {
    const AFTER_AN_EMPTY_READ: Error = Error::NoMorePackets;
}

#[cfg(windows)]
pub(crate) enum Active {}

#[cfg(windows)]
impl State for Active {
    const AFTER_AN_EMPTY_READ: Error = Error::TimeoutExpired;
}

pub(crate) trait Activated: State + Sized {
    fn copy_in_batches(capture: &mut Capture<Self>) -> Result<(), Error>;
}

#[cfg(test)]
impl Activated for Offline {
    fn copy_in_batches(_capture: &mut Capture<Self>) -> Result<(), Error> {
        Ok(())
    }
}

#[cfg(windows)]
impl Activated for Active {
    fn copy_in_batches(capture: &mut Capture<Self>) -> Result<(), Error> {
        if unsafe { (capture.functions.set_minimum_copy)(capture.handle, BATCH_BYTES) } != 0_i32 {
            return Err(error_of(&capture.functions, capture.handle));
        }
        Ok(())
    }
}

#[cfg(windows)]
pub(crate) struct Settings {
    handle: *mut c_void,
    functions: Functions,
}

#[cfg(windows)]
impl Settings {
    #[must_use]
    pub(crate) fn promiscuous(self, is_promiscuous: bool) -> Self {
        unsafe { (self.functions.set_promiscuous)(self.handle, i32::from(is_promiscuous)) };
        self
    }

    #[must_use]
    pub(crate) fn immediate_mode(self, is_immediate: bool) -> Self {
        unsafe { (self.functions.set_immediate)(self.handle, i32::from(is_immediate)) };
        self
    }

    #[must_use]
    pub(crate) fn timeout(self, timeout: Duration) -> Self {
        let milliseconds = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
        unsafe { (self.functions.set_timeout)(self.handle, milliseconds) };
        self
    }

    pub(crate) fn open(mut self) -> Result<Capture<Active>, Error> {
        if unsafe { (self.functions.activate)(self.handle) } < 0_i32 {
            let handle = mem::replace(&mut self.handle, ptr::null_mut());
            let error = error_of(&self.functions, handle);
            unsafe { close_open(&self.functions, handle) };
            return Err(error);
        }
        let handle = mem::replace(&mut self.handle, ptr::null_mut());
        Ok(Capture {
            handle,
            functions: self.functions,
            _marker: PhantomData,
        })
    }
}

#[cfg(windows)]
impl Drop for Settings {
    fn drop(&mut self) {
        unsafe { close_open(&self.functions, self.handle) };
    }
}

pub(crate) struct Capture<T: State> {
    handle: *mut c_void,
    functions: Functions,
    _marker: PhantomData<T>,
}

unsafe impl<T: State> Send for Capture<T> {}

impl<T: State> Drop for Capture<T> {
    fn drop(&mut self) {
        unsafe { close_open(&self.functions, self.handle) };
    }
}

#[cfg(windows)]
impl Capture<Active> {
    pub(crate) fn from_device(library: &NpcapLibrary, adapter: &str) -> Result<Settings, Error> {
        let name = c_string(adapter)?;
        let functions = library.functions()?;
        let mut buffer = ErrorBuffer::new();
        let handle = unsafe { (functions.create)(name.as_ptr(), buffer.pointer()) };
        if handle.is_null() {
            return Err(buffer.error());
        }
        Ok(Settings { handle, functions })
    }
}

#[cfg(test)]
impl Capture<Offline> {
    #[cfg(windows)]
    pub(crate) fn from_file(library: &NpcapLibrary, path: &Path) -> Result<Self, Error> {
        offline(library.functions()?, path)
    }

    #[cfg(not(windows))]
    pub(crate) fn from_file(path: &Path) -> Result<Self, Error> {
        offline(Functions::system(), path)
    }
}

impl<T: Activated> Capture<T> {
    pub(crate) fn filter(&mut self, expression: &str) -> Result<(), Error> {
        let expression_c_string = c_string(expression)?;
        let mut program = BpfProgram {
            length: 0,
            instructions: ptr::null_mut(),
        };
        if unsafe {
            (self.functions.compile)(
                self.handle,
                &raw mut program,
                expression_c_string.as_ptr(),
                OPTIMIZE_FILTER,
                0,
            )
        } != 0_i32
        {
            return Err(error_of(&self.functions, self.handle));
        }
        let applied = unsafe { (self.functions.set_filter)(self.handle, &raw mut program) };
        unsafe { (self.functions.free_compiled)(&raw mut program) };
        if applied != 0_i32 {
            return Err(error_of(&self.functions, self.handle));
        }
        Ok(())
    }

    pub(crate) fn get_datalink(&self) -> Linktype {
        Linktype(unsafe { (self.functions.datalink)(self.handle) })
    }

    pub(crate) fn dispatch(&mut self, each: &mut dyn FnMut(Packet<'_>)) -> Result<usize, Error> {
        let mut visit = Visit {
            each,
            outcome: Outcome::Visiting,
        };
        let status = unsafe {
            (self.functions.dispatch)(
                self.handle,
                EVERY_PACKET_IN_ONE_BUFFER,
                visit_packet,
                (&raw mut visit).cast(),
            )
        };
        match visit.outcome {
            Outcome::Visiting => {}
            Outcome::Failed(failure) => return Err(failure),
            Outcome::Panicked(payload) => panic::resume_unwind(payload),
        }
        match status {
            0 => Err(T::AFTER_AN_EMPTY_READ),
            PCAP_ERROR_BREAK => Err(Error::NoMorePackets),
            read => {
                usize::try_from(read).map_err(|_negative| error_of(&self.functions, self.handle))
            }
        }
    }

    pub(crate) fn stats(&mut self) -> Result<Stat, Error> {
        let mut statistics = PcapStat::default();
        if unsafe { (self.functions.statistics)(self.handle, &raw mut statistics) } != 0_i32 {
            return Err(error_of(&self.functions, self.handle));
        }
        Ok(Stat {
            received: statistics.received,
            dropped: statistics.dropped,
            if_dropped: statistics.interface_dropped,
        })
    }
}

#[cfg(windows)]
type Create = unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut c_void;
#[cfg(windows)]
type SetNumber = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
#[cfg(windows)]
type Activate = unsafe extern "C" fn(*mut c_void) -> c_int;
#[cfg(windows)]
type Initialize = unsafe extern "C" fn(c_uint, *mut c_char) -> c_int;
type Close = unsafe extern "C" fn(*mut c_void);
type ErrorText = unsafe extern "C" fn(*mut c_void) -> *mut c_char;
type Compile =
    unsafe extern "C" fn(*mut c_void, *mut BpfProgram, *const c_char, c_int, u32) -> c_int;
type SetFilter = unsafe extern "C" fn(*mut c_void, *mut BpfProgram) -> c_int;
type FreeCode = unsafe extern "C" fn(*mut BpfProgram);
type Handler = unsafe extern "C" fn(*mut c_void, *const PacketHeader, *const u8);
type Dispatch = unsafe extern "C" fn(*mut c_void, c_int, Handler, *mut c_void) -> c_int;
type Statistics = unsafe extern "C" fn(*mut c_void, *mut PcapStat) -> c_int;
type Datalink = unsafe extern "C" fn(*mut c_void) -> c_int;
type FindDevices = unsafe extern "C" fn(*mut *mut PcapInterface, *mut c_char) -> c_int;
type FreeDevices = unsafe extern "C" fn(*mut PcapInterface);
#[cfg(all(not(windows), test))]
type OpenOffline = unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut c_void;
#[cfg(all(windows, test))]
type OpenHandle = unsafe extern "C" fn(isize, *mut c_char) -> *mut c_void;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Functions {
    #[cfg(windows)]
    create: Create,
    #[cfg(windows)]
    set_promiscuous: SetNumber,
    #[cfg(windows)]
    set_immediate: SetNumber,
    #[cfg(windows)]
    set_timeout: SetNumber,
    #[cfg(windows)]
    set_minimum_copy: SetNumber,
    #[cfg(windows)]
    activate: Activate,
    close: Close,
    error: ErrorText,
    compile: Compile,
    set_filter: SetFilter,
    free_compiled: FreeCode,
    dispatch: Dispatch,
    statistics: Statistics,
    datalink: Datalink,
    find_devices: FindDevices,
    free_devices: FreeDevices,
    #[cfg(all(windows, test))]
    open_handle: OpenHandle,
    #[cfg(all(not(windows), test))]
    open_offline: OpenOffline,
}

#[cfg(windows)]
impl Functions {
    pub(crate) unsafe fn load(module: sniffer_bindings::HMODULE) -> Result<Self, Error> {
        use sniffer_bindings::GetProcAddress;
        use sniffer_bindings::s;

        macro_rules! export {
            ($name:literal, $type:ty) => {{
                let pointer =
                    unsafe { GetProcAddress(module, s!($name)) }.ok_or(Error::NoExport($name))?;
                unsafe {
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $type>(pointer)
                }
            }};
        }

        let functions = Self {
            create: export!("pcap_create", Create),
            set_promiscuous: export!("pcap_set_promisc", SetNumber),
            set_immediate: export!("pcap_set_immediate_mode", SetNumber),
            set_timeout: export!("pcap_set_timeout", SetNumber),
            set_minimum_copy: export!("pcap_setmintocopy", SetNumber),
            activate: export!("pcap_activate", Activate),
            close: export!("pcap_close", Close),
            error: export!("pcap_geterr", ErrorText),
            compile: export!("pcap_compile", Compile),
            set_filter: export!("pcap_setfilter", SetFilter),
            free_compiled: export!("pcap_freecode", FreeCode),
            dispatch: export!("pcap_dispatch", Dispatch),
            statistics: export!("pcap_stats", Statistics),
            datalink: export!("pcap_datalink", Datalink),
            find_devices: export!("pcap_findalldevs", FindDevices),
            free_devices: export!("pcap_freealldevs", FreeDevices),
            #[cfg(test)]
            open_handle: export!("pcap_hopen_offline", OpenHandle),
        };
        let initialize = export!("pcap_init", Initialize);
        let mut buffer = ErrorBuffer::new();
        if unsafe { initialize(UTF_8_STRINGS, buffer.pointer()) } != 0_i32 {
            return Err(buffer.error());
        }
        Ok(functions)
    }
}

#[cfg(not(windows))]
impl Functions {
    fn system() -> Self {
        Self {
            close: pcap_close,
            error: pcap_geterr,
            compile: pcap_compile,
            set_filter: pcap_setfilter,
            free_compiled: pcap_freecode,
            dispatch: pcap_dispatch,
            statistics: pcap_stats,
            datalink: pcap_datalink,
            find_devices: pcap_findalldevs,
            free_devices: pcap_freealldevs,
            #[cfg(test)]
            open_offline: pcap_open_offline,
        }
    }
}

fn list_with(functions: &Functions) -> Result<Vec<Device>, Error> {
    let mut head = ptr::null_mut();
    let mut buffer = ErrorBuffer::new();
    if unsafe { (functions.find_devices)(&raw mut head, buffer.pointer()) } != 0_i32 {
        return Err(buffer.error());
    }
    let listed = unsafe { devices_from(head) };
    unsafe { (functions.free_devices)(head) };
    listed
}

unsafe fn devices_from(mut current: *mut PcapInterface) -> Result<Vec<Device>, Error> {
    let mut devices = Vec::new();
    while let Some(entry) = unsafe { current.as_ref() } {
        if entry.name.is_null() {
            return Err(Error::InvalidString);
        }
        let name = text(entry.name);
        let description = (!entry.description.is_null()).then(|| text(entry.description));
        let mut addresses = Vec::new();
        let mut address = entry.addresses;
        while let Some(reported) = unsafe { address.as_ref() } {
            if let Some(reported_address) = ipv4(reported.address) {
                addresses.push(DeviceAddress {
                    address: IpAddr::V4(reported_address),
                    netmask: ipv4(reported.netmask).map(IpAddr::V4),
                });
            }
            address = reported.next;
        }
        devices.push(Device {
            name,
            description,
            addresses,
        });
        current = entry.next;
    }
    Ok(devices)
}

fn ipv4(address: *mut Sockaddr) -> Option<Ipv4Addr> {
    let address_reference = unsafe { address.as_ref() }?;
    if address_reference.family != ADDRESS_FAMILY_INTERNET {
        return None;
    }
    let address_in = unsafe {
        ptr::from_ref(address_reference)
            .cast::<SockaddrIn>()
            .read_unaligned()
    };
    Some(Ipv4Addr::from(address_in.address))
}

fn c_string(text: impl Into<Vec<u8>>) -> Result<CString, Error> {
    CString::new(text).ok().ok_or(Error::InvalidInputString)
}

fn text(pointer: *const c_char) -> String {
    if pointer.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(pointer) }
            .to_string_lossy()
            .into_owned()
    }
}

#[cfg(all(windows, test))]
fn offline(functions: Functions, path: &Path) -> Result<Capture<Offline>, Error> {
    if path.to_string_lossy().contains('\0') {
        return Err(Error::InvalidInputString);
    }
    let file = File::open(path).map_err(|error| Error::PcapError(error.to_string()))?;
    let handle = file.into_raw_handle();
    let mut buffer = ErrorBuffer::new();
    let capture = unsafe {
        (functions.open_handle)(handle.expose_provenance().cast_signed(), buffer.pointer())
    };
    if capture.is_null() {
        return Err(buffer.error());
    }
    Ok(Capture {
        handle: capture,
        functions,
        _marker: PhantomData,
    })
}

#[cfg(all(not(windows), test))]
fn offline(functions: Functions, path: &Path) -> Result<Capture<Offline>, Error> {
    let path_c_string = c_string(path.to_string_lossy().as_bytes())?;
    let mut buffer = ErrorBuffer::new();
    let handle = unsafe { (functions.open_offline)(path_c_string.as_ptr(), buffer.pointer()) };
    if handle.is_null() {
        return Err(buffer.error());
    }
    Ok(Capture {
        handle,
        functions,
        _marker: PhantomData,
    })
}

unsafe extern "C" fn visit_packet(user: *mut c_void, header: *const PacketHeader, data: *const u8) {
    let Some(visit) = (unsafe { user.cast::<Visit<'_>>().as_mut() }) else {
        return;
    };
    if !matches!(visit.outcome, Outcome::Visiting) {
        return;
    }
    match unsafe { packet_from(header, data) } {
        Ok(packet) => {
            let each = &mut visit.each;
            if let Err(payload) = panic::catch_unwind(AssertUnwindSafe(|| each(packet))) {
                visit.outcome = Outcome::Panicked(payload);
            }
        }
        Err(failure) => visit.outcome = Outcome::Failed(failure),
    }
}

unsafe fn packet_from<'frame>(
    header: *const PacketHeader,
    data: *const u8,
) -> Result<Packet<'frame>, Error> {
    let header_reference = unsafe { header.as_ref() }.ok_or(Error::NoHeader)?;
    if header_reference.caplen == 0 {
        return Ok(Packet {
            header: header_reference,
            data: &[],
        });
    }
    let data_pointer = NonNull::new(data.cast_mut()).ok_or(Error::NoData)?;
    let length = usize::try_from(header_reference.caplen)
        .ok()
        .ok_or(Error::NoData)?;
    Ok(Packet {
        header: header_reference,
        data: unsafe { slice::from_raw_parts(data_pointer.as_ptr(), length) },
    })
}

unsafe fn close_open(functions: &Functions, handle: *mut c_void) {
    if !handle.is_null() {
        unsafe { (functions.close)(handle) };
    }
}

fn error_of(functions: &Functions, handle: *mut c_void) -> Error {
    Error::PcapError(text(unsafe { (functions.error)(handle) }))
}
