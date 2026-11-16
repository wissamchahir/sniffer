#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Linktype(pub i32);

impl Linktype {
    pub const ETHERNET: Self = Self(1);
    pub const NULL: Self = Self(0);
    pub const LINUX_SLL: Self = Self(113);
}

#[cfg(any(windows, test))]
mod bindings {
    use super::Linktype;
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    #[cfg(all(windows, test))]
    use std::fs::File;
    use std::marker::PhantomData;
    use std::net::{IpAddr, Ipv4Addr};
    #[cfg(all(windows, test))]
    use std::os::windows::io::IntoRawHandle;
    #[cfg(test)]
    use std::path::Path;
    use std::ptr::{self, NonNull};
    use std::sync::OnceLock;
    #[cfg(windows)]
    use std::time::Duration;

    const ERROR_BUFFER_BYTES: usize = 256;
    const OPTIMIZE_FILTER: i32 = 1;
    const PCAP_ERROR_BREAK: c_int = -2;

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
        #[allow(dead_code, reason = "the captured length is the length Sniffer reads")]
        pub len: u32,
    }

    #[allow(
        dead_code,
        reason = "Npcap writes the whole Windows pcap_stat, which is longer than the three counts Sniffer reads"
    )]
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
        #[allow(dead_code, reason = "kept as Npcap reports it, and read by the test")]
        pub if_dropped: u32,
    }

    #[allow(
        clippy::enum_variant_names,
        reason = "libpcap's own name for the error"
    )]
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
    pub struct DeviceAddress {
        pub address: IpAddr,
        pub netmask: Option<IpAddr>,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Device {
        pub name: String,
        pub description: Option<String>,
        pub addresses: Vec<DeviceAddress>,
    }

    impl Device {
        #[cfg(windows)]
        pub fn list(library: &crate::npcap::NpcapLibrary) -> Result<Vec<Self>, Error> {
            list_with(functions(library)?)
        }

        #[cfg(not(windows))]
        pub fn list() -> Result<Vec<Self>, Error> {
            list_with(functions())
        }
    }

    fn list_with(functions: &Functions) -> Result<Vec<Device>, Error> {
        let mut head = ptr::null_mut();
        let mut error = [0 as c_char; ERROR_BUFFER_BYTES];
        if unsafe { (functions.find_devices)(&raw mut head, error.as_mut_ptr()) } != 0 {
            return Err(Error::PcapError(text(error.as_mut_ptr())));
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
        let address = unsafe { address.as_ref() }?;
        if address.family != ADDRESS_FAMILY_INTERNET {
            return None;
        }
        let address_in = unsafe { &*ptr::from_ref(address).cast::<SockaddrIn>() };
        Some(Ipv4Addr::from(address_in.address))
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

    #[repr(C)]
    pub(crate) struct Packet<'frame> {
        pub header: &'frame PacketHeader,
        pub data: &'frame [u8],
    }

    #[cfg(test)]
    pub(crate) enum Offline {}

    pub(crate) trait State {}

    #[cfg(test)]
    impl State for Offline {}

    #[cfg(windows)]
    pub(crate) enum Active {}

    #[cfg(windows)]
    impl State for Active {}

    pub(crate) trait Activated: State {}

    #[cfg(test)]
    impl Activated for Offline {}

    #[cfg(windows)]
    impl Activated for Active {}

    #[cfg(windows)]
    pub(crate) struct Settings {
        handle: *mut c_void,
        functions: &'static Functions,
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
            if unsafe { (self.functions.activate)(self.handle) } != 0 {
                let handle = std::mem::replace(&mut self.handle, ptr::null_mut());
                let error = error_of(self.functions, handle);
                unsafe { (self.functions.close)(handle) };
                return Err(error);
            }
            let handle = std::mem::replace(&mut self.handle, ptr::null_mut());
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
            if !self.handle.is_null() {
                unsafe { (self.functions.close)(self.handle) };
            }
        }
    }

    pub(crate) struct Capture<T: State> {
        handle: *mut c_void,
        functions: &'static Functions,
        _marker: PhantomData<T>,
    }

    unsafe impl<T: State> Send for Capture<T> {}

    impl<T: State> Drop for Capture<T> {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe { (self.functions.close)(self.handle) };
            }
        }
    }

    #[cfg(windows)]
    impl Capture<Active> {
        pub(crate) fn from_device(
            library: &crate::npcap::NpcapLibrary,
            adapter: &str,
        ) -> Result<Settings, Error> {
            let name = CString::new(adapter).map_err(|_| Error::InvalidInputString)?;
            let functions = functions(library)?;
            let mut error = [0 as c_char; ERROR_BUFFER_BYTES];
            let handle = unsafe { (functions.create)(name.as_ptr(), error.as_mut_ptr()) };
            if handle.is_null() {
                return Err(Error::PcapError(text(error.as_mut_ptr())));
            }
            Ok(Settings { handle, functions })
        }
    }

    #[cfg(test)]
    impl Capture<Offline> {
        #[cfg(windows)]
        pub(crate) fn from_file(
            library: &crate::npcap::NpcapLibrary,
            path: &Path,
        ) -> Result<Self, Error> {
            offline(functions(library)?, path)
        }

        #[cfg(not(windows))]
        pub(crate) fn from_file(path: &Path) -> Result<Self, Error> {
            offline(functions(), path)
        }
    }

    #[cfg(all(windows, test))]
    fn offline(functions: &'static Functions, path: &Path) -> Result<Capture<Offline>, Error> {
        if path.to_string_lossy().contains('\0') {
            return Err(Error::InvalidInputString);
        }
        let file = File::open(path).map_err(|error| Error::PcapError(error.to_string()))?;
        let handle = file.into_raw_handle();
        let mut error = [0 as c_char; ERROR_BUFFER_BYTES];
        let capture = unsafe { (functions.open_handle)(handle as isize, error.as_mut_ptr()) };
        if capture.is_null() {
            return Err(Error::PcapError(text(error.as_mut_ptr())));
        }
        Ok(Capture {
            handle: capture,
            functions,
            _marker: PhantomData,
        })
    }

    #[cfg(all(not(windows), test))]
    fn offline(functions: &'static Functions, path: &Path) -> Result<Capture<Offline>, Error> {
        let path = CString::new(path.to_string_lossy().as_bytes())
            .map_err(|_| Error::InvalidInputString)?;
        let mut error = [0 as c_char; ERROR_BUFFER_BYTES];
        let handle = unsafe { (functions.open_offline)(path.as_ptr(), error.as_mut_ptr()) };
        if handle.is_null() {
            return Err(Error::PcapError(text(error.as_mut_ptr())));
        }
        Ok(Capture {
            handle,
            functions,
            _marker: PhantomData,
        })
    }

    impl<T: Activated> Capture<T> {
        pub(crate) fn filter(&mut self, expression: &str) -> Result<(), Error> {
            let expression = CString::new(expression).map_err(|_| Error::InvalidInputString)?;
            let mut program = BpfProgram {
                length: 0,
                instructions: ptr::null_mut(),
            };
            if unsafe {
                (self.functions.compile)(
                    self.handle,
                    &raw mut program,
                    expression.as_ptr(),
                    OPTIMIZE_FILTER,
                    0,
                )
            } != 0
            {
                return Err(error_of(self.functions, self.handle));
            }
            let applied = unsafe { (self.functions.set_filter)(self.handle, &raw mut program) };
            unsafe { (self.functions.free_compiled)(&raw mut program) };
            if applied != 0 {
                return Err(error_of(self.functions, self.handle));
            }
            Ok(())
        }

        pub(crate) fn get_datalink(&self) -> Linktype {
            Linktype(unsafe { (self.functions.datalink)(self.handle) })
        }

        pub(crate) fn next_packet(&mut self) -> Result<Packet<'_>, Error> {
            let mut header = ptr::null_mut();
            let mut data = ptr::null();
            let read =
                unsafe { (self.functions.next)(self.handle, &raw mut header, &raw mut data) };
            match read {
                read if read >= 1 => unsafe { packet_from(header, data) },
                0 => Err(Error::TimeoutExpired),
                PCAP_ERROR_BREAK => Err(Error::NoMorePackets),
                _ => Err(error_of(self.functions, self.handle)),
            }
        }

        pub(crate) fn stats(&mut self) -> Result<Stat, Error> {
            let mut statistics = PcapStat::default();
            if unsafe { (self.functions.statistics)(self.handle, &raw mut statistics) } != 0 {
                return Err(error_of(self.functions, self.handle));
            }
            Ok(Stat {
                received: statistics.received,
                dropped: statistics.dropped,
                if_dropped: statistics.interface_dropped,
            })
        }
    }

    unsafe fn packet_from<'frame>(
        header: *mut PacketHeader,
        data: *const u8,
    ) -> Result<Packet<'frame>, Error> {
        let header = unsafe { header.as_ref() }.ok_or(Error::NoHeader)?;
        if header.caplen == 0 {
            return Ok(Packet { header, data: &[] });
        }
        let data = NonNull::new(data.cast_mut()).ok_or(Error::NoData)?;
        Ok(Packet {
            header,
            data: unsafe { std::slice::from_raw_parts(data.as_ptr(), header.caplen as usize) },
        })
    }

    fn error_of(functions: &Functions, handle: *mut c_void) -> Error {
        Error::PcapError(text(unsafe { (functions.error)(handle) }))
    }

    #[cfg(windows)]
    type Create = unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut c_void;
    #[cfg(windows)]
    type SetNumber = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
    #[cfg(windows)]
    type Activate = unsafe extern "C" fn(*mut c_void) -> c_int;
    type Close = unsafe extern "C" fn(*mut c_void);
    type ErrorText = unsafe extern "C" fn(*mut c_void) -> *mut c_char;
    type Compile =
        unsafe extern "C" fn(*mut c_void, *mut BpfProgram, *const c_char, c_int, u32) -> c_int;
    type SetFilter = unsafe extern "C" fn(*mut c_void, *mut BpfProgram) -> c_int;
    type FreeCode = unsafe extern "C" fn(*mut BpfProgram);
    type Next = unsafe extern "C" fn(*mut c_void, *mut *mut PacketHeader, *mut *const u8) -> c_int;
    type Statistics = unsafe extern "C" fn(*mut c_void, *mut PcapStat) -> c_int;
    type Datalink = unsafe extern "C" fn(*mut c_void) -> c_int;
    type FindDevices = unsafe extern "C" fn(*mut *mut PcapInterface, *mut c_char) -> c_int;
    type FreeDevices = unsafe extern "C" fn(*mut PcapInterface);
    #[cfg(all(not(windows), test))]
    type OpenOffline = unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut c_void;
    #[cfg(all(windows, test))]
    type OpenHandle = unsafe extern "C" fn(isize, *mut c_char) -> *mut c_void;

    #[derive(Clone, Copy)]
    struct Functions {
        #[cfg(windows)]
        create: Create,
        #[cfg(windows)]
        set_promiscuous: SetNumber,
        #[cfg(windows)]
        set_immediate: SetNumber,
        #[cfg(windows)]
        set_timeout: SetNumber,
        #[cfg(windows)]
        activate: Activate,
        close: Close,
        error: ErrorText,
        compile: Compile,
        set_filter: SetFilter,
        free_compiled: FreeCode,
        next: Next,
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
    fn functions(library: &crate::npcap::NpcapLibrary) -> Result<&'static Functions, Error> {
        static FUNCTIONS: OnceLock<Result<Functions, Error>> = OnceLock::new();
        FUNCTIONS
            .get_or_init(|| unsafe { Functions::load(library.module()) })
            .as_ref()
            .map_err(Clone::clone)
    }

    #[cfg(not(windows))]
    fn functions() -> &'static Functions {
        static FUNCTIONS: OnceLock<Functions> = OnceLock::new();
        FUNCTIONS.get_or_init(Functions::system)
    }

    #[cfg(windows)]
    impl Functions {
        unsafe fn load(module: sniffer_bindings::HMODULE) -> Result<Self, Error> {
            use sniffer_bindings::GetProcAddress;
            use sniffer_bindings::s;

            macro_rules! export {
                ($name:literal, $type:ty) => {{
                    let pointer = unsafe { GetProcAddress(module, s!($name)) }
                        .ok_or(Error::NoExport($name))?;
                    unsafe {
                        std::mem::transmute::<unsafe extern "system" fn() -> isize, $type>(pointer)
                    }
                }};
            }

            Ok(Self {
                create: export!("pcap_create", Create),
                set_promiscuous: export!("pcap_set_promisc", SetNumber),
                set_immediate: export!("pcap_set_immediate_mode", SetNumber),
                set_timeout: export!("pcap_set_timeout", SetNumber),
                activate: export!("pcap_activate", Activate),
                close: export!("pcap_close", Close),
                error: export!("pcap_geterr", ErrorText),
                compile: export!("pcap_compile", Compile),
                set_filter: export!("pcap_setfilter", SetFilter),
                free_compiled: export!("pcap_freecode", FreeCode),
                next: export!("pcap_next_ex", Next),
                statistics: export!("pcap_stats", Statistics),
                datalink: export!("pcap_datalink", Datalink),
                find_devices: export!("pcap_findalldevs", FindDevices),
                free_devices: export!("pcap_freealldevs", FreeDevices),
                #[cfg(test)]
                open_handle: export!("pcap_hopen_offline", OpenHandle),
            })
        }
    }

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
        fn pcap_next_ex(
            handle: *mut c_void,
            header: *mut *mut PacketHeader,
            data: *mut *const u8,
        ) -> c_int;
        fn pcap_stats(handle: *mut c_void, statistics: *mut PcapStat) -> c_int;
        fn pcap_datalink(handle: *mut c_void) -> c_int;
        fn pcap_findalldevs(head: *mut *mut PcapInterface, error: *mut c_char) -> c_int;
        fn pcap_freealldevs(head: *mut PcapInterface);
        #[cfg(test)]
        fn pcap_open_offline(path: *const c_char, error: *mut c_char) -> *mut c_void;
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
                next: pcap_next_ex,
                statistics: pcap_stats,
                datalink: pcap_datalink,
                find_devices: pcap_findalldevs,
                free_devices: pcap_freealldevs,
                #[cfg(test)]
                open_offline: pcap_open_offline,
            }
        }
    }

    #[cfg(test)]
    mod tests;
}

#[cfg(windows)]
pub(crate) use bindings::Active;
#[cfg(test)]
#[allow(
    unused_imports,
    reason = "the capture tests name the offline link type"
)]
pub(crate) use bindings::Offline;
#[cfg(any(windows, test))]
pub(crate) use bindings::{Activated, Capture, Device, Error, PacketHeader, Stat};
