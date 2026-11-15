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

    const ERROR_BUFFER_BYTES: usize = 256;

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
    #[derive(Debug, PartialEq, Eq)]
    pub enum Error {
        InvalidString,
        InvalidInputString,
        PcapError(String),
        TimeoutExpired,
        NoMorePackets,
    }

    impl std::fmt::Display for Error {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::InvalidString => formatter.write_str("libpcap returned a null string"),
                Self::InvalidInputString => {
                    formatter.write_str("invalid input string (internal null)")
                }
                Self::PcapError(message) => write!(formatter, "libpcap error: {message}"),
                Self::TimeoutExpired => {
                    formatter.write_str("timeout expired while reading from a live capture")
                }
                Self::NoMorePackets => formatter.write_str("no more packets to read from the file"),
            }
        }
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
        pub(crate) fn timeout(self, milliseconds: i32) -> Self {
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
        pub(crate) fn filter(&mut self, expression: &str, is_optimized: bool) -> Result<(), Error> {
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
                    i32::from(is_optimized),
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
                -2 => Err(Error::NoMorePackets),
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
        let header = unsafe { header.as_ref() }.ok_or_else(|| {
            Error::PcapError("wpcap.dll reported a packet without its header".to_owned())
        })?;
        if header.caplen == 0 {
            return Ok(Packet { header, data: &[] });
        }
        let data = NonNull::new(data.cast_mut()).ok_or_else(|| {
            Error::PcapError("wpcap.dll reported a packet without its data".to_owned())
        })?;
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
        static FUNCTIONS: OnceLock<Result<Functions, String>> = OnceLock::new();
        FUNCTIONS
            .get_or_init(|| unsafe { Functions::load(library.module()) })
            .as_ref()
            .map_err(|message| Error::PcapError(message.clone()))
    }

    #[cfg(not(windows))]
    fn functions() -> &'static Functions {
        static FUNCTIONS: OnceLock<Functions> = OnceLock::new();
        FUNCTIONS.get_or_init(Functions::system)
    }

    #[cfg(windows)]
    impl Functions {
        unsafe fn load(module: sniffer_bindings::HMODULE) -> Result<Self, String> {
            use sniffer_bindings::GetProcAddress;
            use sniffer_bindings::s;

            macro_rules! export {
                ($name:literal, $type:ty) => {{
                    let pointer = unsafe { GetProcAddress(module, s!($name)) }
                        .ok_or_else(|| format!("wpcap.dll has no {}", $name))?;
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
    mod tests {
        use std::ffi::{CString, c_char, c_void};
        use std::net::{IpAddr, Ipv4Addr};
        use std::path::Path;
        use std::ptr;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use super::{
            Capture, Device, DeviceAddress, Error, Functions, Linktype, Offline, PacketHeader,
            PcapAddress, PcapInterface, PcapStat, Sockaddr, SockaddrIn, Stat, Timeval,
            devices_from, list_with,
        };

        fn exported_functions() -> &'static Functions {
            #[cfg(windows)]
            {
                super::functions(&crate::npcap::detect().expect("Npcap loads"))
                    .expect("wpcap.dll exports every function Sniffer binds")
            }
            #[cfg(not(windows))]
            {
                super::functions()
            }
        }

        fn capture_with(functions: Functions) -> Capture<Offline> {
            let functions = Box::leak(Box::new(functions));
            Capture {
                handle: ptr::null_mut(),
                functions,
                _marker: std::marker::PhantomData,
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
            let name = CString::new("\\Device\\NPF_{00000000-0000-0000-0000-000000000000}")
                .expect("a name");
            let description = CString::new("An adapter").expect("a description");
            let mut address = sockaddr_in([192, 168, 18, 17]);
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
                            address: IpAddr::V4(Ipv4Addr::new(192, 168, 18, 17)),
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

        static FREED: AtomicUsize = AtomicUsize::new(0);

        unsafe extern "C" fn find_no_devices(
            head: *mut *mut PcapInterface,
            _error: *mut c_char,
        ) -> i32 {
            unsafe { *head = ptr::null_mut() };
            0
        }

        unsafe extern "C" fn free_no_devices(_head: *mut PcapInterface) {
            FREED.fetch_add(1, Ordering::Relaxed);
        }

        #[test]
        fn frees_the_adapter_list_even_when_it_is_empty() {
            let mut functions = *exported_functions();
            functions.find_devices = find_no_devices;
            functions.free_devices = free_no_devices;
            FREED.store(0, Ordering::Relaxed);
            assert_eq!(list_with(&functions), Ok(Vec::new()));
            assert_eq!(FREED.load(Ordering::Relaxed), 1);
        }

        unsafe extern "C" fn find_no_adapters(
            head: *mut *mut PcapInterface,
            error: *mut c_char,
        ) -> i32 {
            unsafe { *head = ptr::null_mut() };
            for (position, byte) in b"no adapters\0".iter().enumerate() {
                unsafe { *error.add(position) = *byte as c_char };
            }
            -1
        }

        #[test]
        fn reports_an_error_from_listing_adapters() {
            let mut functions = *exported_functions();
            functions.find_devices = find_no_adapters;
            assert_eq!(
                list_with(&functions),
                Err(Error::PcapError("no adapters".to_owned()))
            );
        }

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

        unsafe extern "C" fn next_with_four_bytes(
            _handle: *mut c_void,
            header: *mut *mut PacketHeader,
            data: *mut *const u8,
        ) -> i32 {
            unsafe { *header = (&raw const FOUR_BYTES).cast_mut() };
            unsafe { *data = DATA.as_ptr() };
            1
        }

        unsafe extern "C" fn next_without_header(
            _handle: *mut c_void,
            _header: *mut *mut PacketHeader,
            _data: *mut *const u8,
        ) -> i32 {
            1
        }

        unsafe extern "C" fn next_without_data(
            _handle: *mut c_void,
            header: *mut *mut PacketHeader,
            _data: *mut *const u8,
        ) -> i32 {
            unsafe { *header = (&raw const FOUR_BYTES).cast_mut() };
            1
        }

        unsafe extern "C" fn next_without_bytes(
            _handle: *mut c_void,
            header: *mut *mut PacketHeader,
            data: *mut *const u8,
        ) -> i32 {
            unsafe { *header = (&raw const EMPTY).cast_mut() };
            unsafe { *data = ptr::null() };
            1
        }

        unsafe extern "C" fn next_at_idle(
            _handle: *mut c_void,
            _header: *mut *mut PacketHeader,
            _data: *mut *const u8,
        ) -> i32 {
            0
        }

        unsafe extern "C" fn next_at_the_end(
            _handle: *mut c_void,
            _header: *mut *mut PacketHeader,
            _data: *mut *const u8,
        ) -> i32 {
            -2
        }

        static READ_ERROR: [u8; 11] = *b"read error\0";

        unsafe extern "C" fn read_error(_handle: *mut c_void) -> *mut c_char {
            READ_ERROR.as_ptr().cast_mut().cast()
        }

        unsafe extern "C" fn next_with_an_error(
            _handle: *mut c_void,
            _header: *mut *mut PacketHeader,
            _data: *mut *const u8,
        ) -> i32 {
            -1
        }

        unsafe extern "C" fn no_error_text(_handle: *mut c_void) -> *mut c_char {
            ptr::null_mut()
        }

        #[test]
        fn reads_the_captured_length_and_never_the_wire_length() {
            let mut functions = *exported_functions();
            functions.next = next_with_four_bytes;
            let mut capture = capture_with(functions);
            let packet = capture.next_packet().expect("a packet");
            assert_eq!(packet.header.caplen, 4);
            assert_eq!(packet.header.len, 1_000);
            assert_eq!(packet.data, [1, 2, 3, 4]);
            assert_eq!(packet.header.ts.tv_sec, 1_793_999_534);
            assert_eq!(packet.header.ts.tv_usec, 137_643);
        }

        #[test]
        fn refuses_a_packet_without_its_header() {
            let mut functions = *exported_functions();
            functions.next = next_without_header;
            assert_eq!(
                capture_with(functions)
                    .next_packet()
                    .map(|packet| packet.data.len()),
                Err(Error::PcapError(
                    "wpcap.dll reported a packet without its header".to_owned()
                ))
            );
        }

        #[test]
        fn refuses_a_packet_without_its_data() {
            let mut functions = *exported_functions();
            functions.next = next_without_data;
            assert_eq!(
                capture_with(functions)
                    .next_packet()
                    .map(|packet| packet.data.len()),
                Err(Error::PcapError(
                    "wpcap.dll reported a packet without its data".to_owned()
                ))
            );
        }

        #[test]
        fn reads_a_packet_with_no_captured_bytes_without_touching_its_data() {
            let mut functions = *exported_functions();
            functions.next = next_without_bytes;
            let mut capture = capture_with(functions);
            let packet = capture.next_packet().expect("a packet");
            assert_eq!(packet.header.caplen, 0);
            assert!(packet.data.is_empty());
        }

        #[test]
        fn reads_idle_the_end_and_an_error_from_reading() {
            let mut functions = *exported_functions();
            functions.next = next_at_idle;
            assert_eq!(
                capture_with(functions)
                    .next_packet()
                    .map(|packet| packet.data.len()),
                Err(Error::TimeoutExpired)
            );
            let mut functions = *exported_functions();
            functions.next = next_at_the_end;
            assert_eq!(
                capture_with(functions)
                    .next_packet()
                    .map(|packet| packet.data.len()),
                Err(Error::NoMorePackets)
            );
            let mut functions = *exported_functions();
            functions.next = next_with_an_error;
            functions.error = read_error;
            assert_eq!(
                capture_with(functions)
                    .next_packet()
                    .map(|packet| packet.data.len()),
                Err(Error::PcapError("read error".to_owned()))
            );
        }

        #[test]
        fn reports_an_error_without_text_as_a_libpcap_error() {
            let mut functions = *exported_functions();
            functions.next = next_with_an_error;
            functions.error = no_error_text;
            let error = capture_with(functions)
                .next_packet()
                .map(|packet| packet.data.len())
                .expect_err("an error");
            assert_eq!(error, Error::PcapError(String::new()));
            assert_eq!(error.to_string(), "libpcap error: ");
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
            let mut functions = *exported_functions();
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
            let mut functions = *exported_functions();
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
            let mut functions = *exported_functions();
            functions.datalink = datalink_raw_ip;
            assert_eq!(capture_with(functions).get_datalink(), Linktype(12));
        }

        static CLOSED: AtomicUsize = AtomicUsize::new(0);

        unsafe extern "C" fn close_counted(handle: *mut c_void) {
            CLOSED.fetch_add(handle.addr(), Ordering::Relaxed);
        }

        #[test]
        fn closes_the_handle_of_a_dropped_capture_once_and_nothing_without_one() {
            let mut functions = *exported_functions();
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
            let mut capture = capture_with(*exported_functions());
            assert_eq!(
                capture.filter("udp\0", true),
                Err(Error::InvalidInputString)
            );
            #[cfg(windows)]
            let opened = Capture::<Offline>::from_file(
                &crate::npcap::detect().expect("Npcap loads"),
                Path::new("a\0b"),
            );
            #[cfg(not(windows))]
            let opened = Capture::<Offline>::from_file(Path::new("a\0b"));
            assert!(matches!(opened, Err(Error::InvalidInputString)));
        }

        #[test]
        fn writes_what_went_wrong_the_way_the_capture_reports_it() {
            assert_eq!(
                Error::InvalidString.to_string(),
                "libpcap returned a null string"
            );
            assert_eq!(
                Error::InvalidInputString.to_string(),
                "invalid input string (internal null)"
            );
            assert_eq!(
                Error::TimeoutExpired.to_string(),
                "timeout expired while reading from a live capture"
            );
            assert_eq!(
                Error::NoMorePackets.to_string(),
                "no more packets to read from the file"
            );
            assert_eq!(
                Error::PcapError("read error".to_owned()).to_string(),
                "libpcap error: read error"
            );
        }

        #[test]
        fn binds_no_function_that_sends_injects_or_redirects_a_packet() {
            let production = include_str!("libpcap.rs")
                .split("#[cfg(test)]")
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
            let message = loaded.err().expect("kernel32 exports no pcap function");
            assert!(message.contains("pcap_create"), "{message}");
        }
    }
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
