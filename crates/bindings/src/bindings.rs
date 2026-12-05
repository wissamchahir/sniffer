#[inline]
pub unsafe fn BCryptHash(
    halgorithm: BCRYPT_ALG_HANDLE,
    pbsecret: Option<PUCHAR>,
    cbsecret: ULONG,
    pbinput: PUCHAR,
    cbinput: ULONG,
    pboutput: PUCHAR,
    cboutput: ULONG,
) -> windows_core::NTSTATUS {
    windows_core::link!("bcrypt.dll" "system" fn BCryptHash(halgorithm : BCRYPT_ALG_HANDLE, pbsecret : PUCHAR, cbsecret : ULONG, pbinput : PUCHAR, cbinput : ULONG, pboutput : PUCHAR, cboutput : ULONG) -> windows_core::NTSTATUS);
    unsafe {
        BCryptHash(
            halgorithm as _,
            pbsecret.unwrap_or(core::mem::zeroed()) as _,
            cbsecret,
            pbinput,
            cbinput,
            pboutput as _,
            cboutput,
        )
    }
}
#[inline]
pub unsafe fn CancelMibChangeNotify2(notificationhandle: HANDLE) -> windows_core::NTSTATUS {
    windows_core::link!("iphlpapi.dll" "system" fn CancelMibChangeNotify2(notificationhandle : HANDLE) -> windows_core::NTSTATUS);
    unsafe { CancelMibChangeNotify2(notificationhandle) }
}
#[inline]
pub unsafe fn CloseHandle(hobject: HANDLE) -> windows_core::BOOL {
    windows_core::link!("kernel32.dll" "system" fn CloseHandle(hobject : HANDLE) -> windows_core::BOOL);
    unsafe { CloseHandle(hobject) }
}
#[inline]
pub unsafe fn CoCreateInstance<P1, T>(
    rclsid: *const IID,
    punkouter: P1,
    dwclscontext: DWORD,
) -> windows_core::Result<T>
where
    P1: windows_core::Param<LPUNKNOWN>,
    T: windows_core::Interface,
{
    windows_core::link!("ole32.dll" "system" fn CoCreateInstance(rclsid : *const IID, punkouter : *mut core::ffi::c_void, dwclscontext : DWORD, riid : *const IID, ppv : *mut LPVOID) -> windows_core::HRESULT);
    let mut result__ = core::ptr::null_mut();
    unsafe {
        CoCreateInstance(
            rclsid,
            punkouter.param().abi(),
            dwclscontext,
            &T::IID,
            &mut result__,
        )
        .and_then(|| windows_core::imp::from_abi(result__))
    }
}
#[inline]
pub unsafe fn CoTaskMemFree(pv: LPVOID) {
    windows_core::link!("ole32.dll" "system" fn CoTaskMemFree(pv : LPVOID));
    unsafe { CoTaskMemFree(pv as _) }
}
#[inline]
pub unsafe fn CreateBitmap(
    nwidth: i32,
    nheight: i32,
    nplanes: UINT,
    nbitcount: UINT,
    lpbits: Option<*const core::ffi::c_void>,
) -> HBITMAP {
    windows_core::link!("gdi32.dll" "system" fn CreateBitmap(nwidth : i32, nheight : i32, nplanes : UINT, nbitcount : UINT, lpbits : *const core::ffi::c_void) -> HBITMAP);
    unsafe {
        CreateBitmap(
            nwidth,
            nheight,
            nplanes,
            nbitcount,
            lpbits.unwrap_or(core::mem::zeroed()) as _,
        )
    }
}
#[inline]
pub unsafe fn CreateIconIndirect(piconinfo: PICONINFO) -> HICON {
    windows_core::link!("user32.dll" "system" fn CreateIconIndirect(piconinfo : PICONINFO) -> HICON);
    unsafe { CreateIconIndirect(piconinfo) }
}
#[inline]
pub unsafe fn CreateToolhelp32Snapshot(dwflags: DWORD, th32processid: DWORD) -> HANDLE {
    windows_core::link!("kernel32.dll" "system" fn CreateToolhelp32Snapshot(dwflags : DWORD, th32processid : DWORD) -> HANDLE);
    unsafe { CreateToolhelp32Snapshot(dwflags, th32processid) }
}
#[inline]
pub unsafe fn DeleteObject(ho: HGDIOBJ) -> windows_core::BOOL {
    windows_core::link!("gdi32.dll" "system" fn DeleteObject(ho : HGDIOBJ) -> windows_core::BOOL);
    unsafe { DeleteObject(ho) }
}
#[inline]
pub unsafe fn DestroyIcon(hicon: HICON) -> windows_core::BOOL {
    windows_core::link!("user32.dll" "system" fn DestroyIcon(hicon : HICON) -> windows_core::BOOL);
    unsafe { DestroyIcon(hicon) }
}
#[inline]
pub unsafe fn DnsCancelQueryRaw(cancelhandle: *const DNS_QUERY_RAW_CANCEL) -> DNS_STATUS {
    windows_core::link!("dnsapi.dll" "system" fn DnsCancelQueryRaw(cancelhandle : *const DNS_QUERY_RAW_CANCEL) -> DNS_STATUS);
    unsafe { DnsCancelQueryRaw(cancelhandle) }
}
#[inline]
pub unsafe fn DnsQueryRaw(
    queryrequest: *const DNS_QUERY_RAW_REQUEST,
    cancelhandle: *mut DNS_QUERY_RAW_CANCEL,
) -> DNS_STATUS {
    windows_core::link!("dnsapi.dll" "system" fn DnsQueryRaw(queryrequest : *const DNS_QUERY_RAW_REQUEST, cancelhandle : *mut DNS_QUERY_RAW_CANCEL) -> DNS_STATUS);
    unsafe { DnsQueryRaw(queryrequest, cancelhandle as _) }
}
#[inline]
pub unsafe fn DnsQueryRawResultFree(queryresults: *mut DNS_QUERY_RAW_RESULT) {
    windows_core::link!("dnsapi.dll" "system" fn DnsQueryRawResultFree(queryresults : *mut DNS_QUERY_RAW_RESULT));
    unsafe { DnsQueryRawResultFree(queryresults as _) }
}
#[inline]
pub unsafe fn FileTimeToSystemTime(
    lpfiletime: *const FILETIME,
    lpsystemtime: LPSYSTEMTIME,
) -> windows_core::BOOL {
    windows_core::link!("kernel32.dll" "system" fn FileTimeToSystemTime(lpfiletime : *const FILETIME, lpsystemtime : LPSYSTEMTIME) -> windows_core::BOOL);
    unsafe { FileTimeToSystemTime(lpfiletime, lpsystemtime as _) }
}
#[inline]
pub unsafe fn FindResourceW<P1, P2>(hmodule: Option<HMODULE>, lpname: P1, lptype: P2) -> HRSRC
where
    P1: windows_core::Param<windows_core::PCWSTR>,
    P2: windows_core::Param<windows_core::PCWSTR>,
{
    windows_core::link!("kernel32.dll" "system" fn FindResourceW(hmodule : HMODULE, lpname : windows_core::PCWSTR, lptype : windows_core::PCWSTR) -> HRSRC);
    unsafe {
        FindResourceW(
            hmodule.unwrap_or(core::mem::zeroed()) as _,
            lpname.param().abi(),
            lptype.param().abi(),
        )
    }
}
#[inline]
pub unsafe fn FreeLibrary(hlibmodule: HMODULE) -> windows_core::BOOL {
    windows_core::link!("kernel32.dll" "system" fn FreeLibrary(hlibmodule : HMODULE) -> windows_core::BOOL);
    unsafe { FreeLibrary(hlibmodule) }
}
#[inline]
pub unsafe fn FreeMibTable(memory: PVOID) {
    windows_core::link!("iphlpapi.dll" "system" fn FreeMibTable(memory : PVOID));
    unsafe { FreeMibTable(memory) }
}
#[inline]
pub unsafe fn GetAdaptersAddresses(
    family: ULONG,
    flags: ULONG,
    reserved: Option<PVOID>,
    adapteraddresses: Option<PIP_ADAPTER_ADDRESSES>,
    sizepointer: PULONG,
) -> ULONG {
    windows_core::link!("iphlpapi.dll" "system" fn GetAdaptersAddresses(family : ULONG, flags : ULONG, reserved : PVOID, adapteraddresses : PIP_ADAPTER_ADDRESSES, sizepointer : PULONG) -> ULONG);
    unsafe {
        GetAdaptersAddresses(
            family,
            flags,
            reserved.unwrap_or(core::mem::zeroed()) as _,
            adapteraddresses.unwrap_or(core::mem::zeroed()) as _,
            sizepointer as _,
        )
    }
}
#[inline]
pub unsafe fn GetBestRoute2(
    interfaceluid: Option<*const NET_LUID>,
    interfaceindex: NET_IFINDEX,
    sourceaddress: Option<*const SOCKADDR_INET>,
    destinationaddress: *const SOCKADDR_INET,
    addresssortoptions: ULONG,
    bestroute: PMIB_IPFORWARD_ROW2,
    bestsourceaddress: *mut SOCKADDR_INET,
) -> windows_core::NTSTATUS {
    windows_core::link!("iphlpapi.dll" "system" fn GetBestRoute2(interfaceluid : *const NET_LUID, interfaceindex : NET_IFINDEX, sourceaddress : *const SOCKADDR_INET, destinationaddress : *const SOCKADDR_INET, addresssortoptions : ULONG, bestroute : PMIB_IPFORWARD_ROW2, bestsourceaddress : *mut SOCKADDR_INET) -> windows_core::NTSTATUS);
    unsafe {
        GetBestRoute2(
            interfaceluid.unwrap_or(core::mem::zeroed()) as _,
            interfaceindex,
            sourceaddress.unwrap_or(core::mem::zeroed()) as _,
            destinationaddress,
            addresssortoptions,
            bestroute as _,
            bestsourceaddress as _,
        )
    }
}
#[inline]
pub unsafe fn GetConsoleMode(hconsolehandle: HANDLE, lpmode: LPDWORD) -> windows_core::BOOL {
    windows_core::link!("kernel32.dll" "system" fn GetConsoleMode(hconsolehandle : HANDLE, lpmode : LPDWORD) -> windows_core::BOOL);
    unsafe { GetConsoleMode(hconsolehandle, lpmode as _) }
}
#[inline]
pub unsafe fn GetConsoleScreenBufferInfo(
    hconsoleoutput: HANDLE,
    lpconsolescreenbufferinfo: PCONSOLE_SCREEN_BUFFER_INFO,
) -> windows_core::BOOL {
    windows_core::link!("kernel32.dll" "system" fn GetConsoleScreenBufferInfo(hconsoleoutput : HANDLE, lpconsolescreenbufferinfo : PCONSOLE_SCREEN_BUFFER_INFO) -> windows_core::BOOL);
    unsafe { GetConsoleScreenBufferInfo(hconsoleoutput, lpconsolescreenbufferinfo as _) }
}
#[inline]
pub unsafe fn GetCurrentProcess() -> HANDLE {
    windows_core::link!("kernel32.dll" "system" fn GetCurrentProcess() -> HANDLE);
    unsafe { GetCurrentProcess() }
}
#[inline]
pub unsafe fn GetCurrentProcessId() -> DWORD {
    windows_core::link!("kernel32.dll" "system" fn GetCurrentProcessId() -> DWORD);
    unsafe { GetCurrentProcessId() }
}
#[inline]
pub unsafe fn GetExtendedUdpTable(
    pudptable: Option<PVOID>,
    pdwsize: PDWORD,
    border: bool,
    ulaf: ULONG,
    tableclass: UDP_TABLE_CLASS,
    reserved: ULONG,
) -> DWORD {
    windows_core::link!("iphlpapi.dll" "system" fn GetExtendedUdpTable(pudptable : PVOID, pdwsize : PDWORD, border : windows_core::BOOL, ulaf : ULONG, tableclass : UDP_TABLE_CLASS, reserved : ULONG) -> DWORD);
    unsafe {
        GetExtendedUdpTable(
            pudptable.unwrap_or(core::mem::zeroed()) as _,
            pdwsize as _,
            border.into(),
            ulaf,
            tableclass,
            reserved,
        )
    }
}
#[inline]
pub unsafe fn GetFileVersionInfoSizeW<P0>(lptstrfilename: P0, lpdwhandle: Option<LPDWORD>) -> DWORD
where
    P0: windows_core::Param<windows_core::PCWSTR>,
{
    windows_core::link!("version.dll" "system" fn GetFileVersionInfoSizeW(lptstrfilename : windows_core::PCWSTR, lpdwhandle : LPDWORD) -> DWORD);
    unsafe {
        GetFileVersionInfoSizeW(
            lptstrfilename.param().abi(),
            lpdwhandle.unwrap_or(core::mem::zeroed()) as _,
        )
    }
}
#[inline]
pub unsafe fn GetFileVersionInfoW<P0>(
    lptstrfilename: P0,
    dwhandle: Option<DWORD>,
    dwlen: DWORD,
    lpdata: LPVOID,
) -> windows_core::BOOL
where
    P0: windows_core::Param<windows_core::PCWSTR>,
{
    windows_core::link!("version.dll" "system" fn GetFileVersionInfoW(lptstrfilename : windows_core::PCWSTR, dwhandle : DWORD, dwlen : DWORD, lpdata : LPVOID) -> windows_core::BOOL);
    unsafe {
        GetFileVersionInfoW(
            lptstrfilename.param().abi(),
            dwhandle.unwrap_or(core::mem::zeroed()) as _,
            dwlen,
            lpdata as _,
        )
    }
}
#[inline]
pub unsafe fn GetIfTable2(table: *mut PMIB_IF_TABLE2) -> windows_core::NTSTATUS {
    windows_core::link!("iphlpapi.dll" "system" fn GetIfTable2(table : *mut PMIB_IF_TABLE2) -> windows_core::NTSTATUS);
    unsafe { GetIfTable2(table as _) }
}
#[inline]
pub unsafe fn GetIpInterfaceTable(
    family: ADDRESS_FAMILY,
    table: *mut PMIB_IPINTERFACE_TABLE,
) -> windows_core::NTSTATUS {
    windows_core::link!("iphlpapi.dll" "system" fn GetIpInterfaceTable(family : ADDRESS_FAMILY, table : *mut PMIB_IPINTERFACE_TABLE) -> windows_core::NTSTATUS);
    unsafe { GetIpInterfaceTable(family, table as _) }
}
#[inline]
pub unsafe fn GetIpNetTable2(
    family: ADDRESS_FAMILY,
    table: *mut PMIB_IPNET_TABLE2,
) -> windows_core::NTSTATUS {
    windows_core::link!("iphlpapi.dll" "system" fn GetIpNetTable2(family : ADDRESS_FAMILY, table : *mut PMIB_IPNET_TABLE2) -> windows_core::NTSTATUS);
    unsafe { GetIpNetTable2(family, table as _) }
}
#[inline]
pub unsafe fn GetLocaleInfoEx<P0>(
    lplocalename: P0,
    lctype: LCTYPE,
    lplcdata: Option<windows_core::PWSTR>,
    cchdata: i32,
) -> i32
where
    P0: windows_core::Param<windows_core::PCWSTR>,
{
    windows_core::link!("kernel32.dll" "system" fn GetLocaleInfoEx(lplocalename : windows_core::PCWSTR, lctype : LCTYPE, lplcdata : windows_core::PWSTR, cchdata : i32) -> i32);
    unsafe {
        GetLocaleInfoEx(
            lplocalename.param().abi(),
            lctype,
            lplcdata.unwrap_or(core::mem::zeroed()) as _,
            cchdata,
        )
    }
}
#[inline]
pub unsafe fn GetModuleFileNameW(
    hmodule: Option<HMODULE>,
    lpfilename: windows_core::PWSTR,
    nsize: DWORD,
) -> DWORD {
    windows_core::link!("kernel32.dll" "system" fn GetModuleFileNameW(hmodule : HMODULE, lpfilename : windows_core::PWSTR, nsize : DWORD) -> DWORD);
    unsafe {
        GetModuleFileNameW(
            hmodule.unwrap_or(core::mem::zeroed()) as _,
            lpfilename,
            nsize,
        )
    }
}
#[inline]
pub unsafe fn GetModuleHandleW<P0>(lpmodulename: P0) -> HMODULE
where
    P0: windows_core::Param<windows_core::PCWSTR>,
{
    windows_core::link!("kernel32.dll" "system" fn GetModuleHandleW(lpmodulename : windows_core::PCWSTR) -> HMODULE);
    unsafe { GetModuleHandleW(lpmodulename.param().abi()) }
}
#[inline]
pub unsafe fn GetProcAddress<P1>(hmodule: HMODULE, lpprocname: P1) -> FARPROC
where
    P1: windows_core::Param<windows_core::PCSTR>,
{
    windows_core::link!("kernel32.dll" "system" fn GetProcAddress(hmodule : HMODULE, lpprocname : windows_core::PCSTR) -> FARPROC);
    unsafe { GetProcAddress(hmodule, lpprocname.param().abi()) }
}
#[inline]
pub unsafe fn GetProcessMemoryInfo(
    process: HANDLE,
    ppsmemcounters: PPROCESS_MEMORY_COUNTERS,
    cb: DWORD,
) -> windows_core::BOOL {
    windows_core::link!("kernel32.dll" "system" "K32GetProcessMemoryInfo" fn GetProcessMemoryInfo(process : HANDLE, ppsmemcounters : PPROCESS_MEMORY_COUNTERS, cb : DWORD) -> windows_core::BOOL);
    unsafe { GetProcessMemoryInfo(process, ppsmemcounters as _, cb) }
}
#[inline]
pub unsafe fn GetProcessTimes(
    hprocess: HANDLE,
    lpcreationtime: LPFILETIME,
    lpexittime: LPFILETIME,
    lpkerneltime: LPFILETIME,
    lpusertime: LPFILETIME,
) -> windows_core::BOOL {
    windows_core::link!("kernel32.dll" "system" fn GetProcessTimes(hprocess : HANDLE, lpcreationtime : LPFILETIME, lpexittime : LPFILETIME, lpkerneltime : LPFILETIME, lpusertime : LPFILETIME) -> windows_core::BOOL);
    unsafe {
        GetProcessTimes(
            hprocess,
            lpcreationtime as _,
            lpexittime as _,
            lpkerneltime as _,
            lpusertime as _,
        )
    }
}
#[inline]
pub unsafe fn GetStdHandle(nstdhandle: DWORD) -> HANDLE {
    windows_core::link!("kernel32.dll" "system" fn GetStdHandle(nstdhandle : DWORD) -> HANDLE);
    unsafe { GetStdHandle(nstdhandle) }
}
#[inline]
pub unsafe fn GetThreadDescription(
    hthread: HANDLE,
    ppszthreaddescription: *mut windows_core::PWSTR,
) -> windows_core::HRESULT {
    windows_core::link!("kernel32.dll" "system" fn GetThreadDescription(hthread : HANDLE, ppszthreaddescription : *mut windows_core::PWSTR) -> windows_core::HRESULT);
    unsafe { GetThreadDescription(hthread, ppszthreaddescription as _) }
}
#[inline]
pub unsafe fn Icmp6CreateFile() -> HANDLE {
    windows_core::link!("iphlpapi.dll" "system" fn Icmp6CreateFile() -> HANDLE);
    unsafe { Icmp6CreateFile() }
}
#[inline]
pub unsafe fn Icmp6SendEcho2(
    icmphandle: HANDLE,
    event: Option<HANDLE>,
    apcroutine: FARPROC,
    apccontext: Option<PVOID>,
    sourceaddress: *const SOCKADDR_IN6_LH,
    destinationaddress: *const SOCKADDR_IN6_LH,
    requestdata: LPVOID,
    requestsize: WORD,
    requestoptions: Option<PIP_OPTION_INFORMATION>,
    replybuffer: LPVOID,
    replysize: DWORD,
    timeout: DWORD,
) -> DWORD {
    windows_core::link!("iphlpapi.dll" "system" fn Icmp6SendEcho2(icmphandle : HANDLE, event : HANDLE, apcroutine : FARPROC, apccontext : PVOID, sourceaddress : *const SOCKADDR_IN6_LH, destinationaddress : *const SOCKADDR_IN6_LH, requestdata : LPVOID, requestsize : WORD, requestoptions : PIP_OPTION_INFORMATION, replybuffer : LPVOID, replysize : DWORD, timeout : DWORD) -> DWORD);
    unsafe {
        Icmp6SendEcho2(
            icmphandle,
            event.unwrap_or(core::mem::zeroed()) as _,
            apcroutine,
            apccontext.unwrap_or(core::mem::zeroed()) as _,
            sourceaddress,
            destinationaddress,
            requestdata,
            requestsize,
            requestoptions.unwrap_or(core::mem::zeroed()) as _,
            replybuffer as _,
            replysize,
            timeout,
        )
    }
}
#[inline]
pub unsafe fn IcmpCloseHandle(icmphandle: HANDLE) -> windows_core::BOOL {
    windows_core::link!("iphlpapi.dll" "system" fn IcmpCloseHandle(icmphandle : HANDLE) -> windows_core::BOOL);
    unsafe { IcmpCloseHandle(icmphandle) }
}
#[inline]
pub unsafe fn IcmpCreateFile() -> HANDLE {
    windows_core::link!("iphlpapi.dll" "system" fn IcmpCreateFile() -> HANDLE);
    unsafe { IcmpCreateFile() }
}
#[inline]
pub unsafe fn IcmpSendEcho2Ex(
    icmphandle: HANDLE,
    event: Option<HANDLE>,
    apcroutine: FARPROC,
    apccontext: Option<PVOID>,
    sourceaddress: IPAddr,
    destinationaddress: IPAddr,
    requestdata: LPVOID,
    requestsize: WORD,
    requestoptions: Option<PIP_OPTION_INFORMATION>,
    replybuffer: LPVOID,
    replysize: DWORD,
    timeout: DWORD,
) -> DWORD {
    windows_core::link!("iphlpapi.dll" "system" fn IcmpSendEcho2Ex(icmphandle : HANDLE, event : HANDLE, apcroutine : FARPROC, apccontext : PVOID, sourceaddress : IPAddr, destinationaddress : IPAddr, requestdata : LPVOID, requestsize : WORD, requestoptions : PIP_OPTION_INFORMATION, replybuffer : LPVOID, replysize : DWORD, timeout : DWORD) -> DWORD);
    unsafe {
        IcmpSendEcho2Ex(
            icmphandle,
            event.unwrap_or(core::mem::zeroed()) as _,
            apcroutine,
            apccontext.unwrap_or(core::mem::zeroed()) as _,
            sourceaddress,
            destinationaddress,
            requestdata,
            requestsize,
            requestoptions.unwrap_or(core::mem::zeroed()) as _,
            replybuffer as _,
            replysize,
            timeout,
        )
    }
}
#[inline]
pub unsafe fn LoadLibraryExW<P0>(
    lplibfilename: P0,
    hfile: Option<HANDLE>,
    dwflags: DWORD,
) -> HMODULE
where
    P0: windows_core::Param<windows_core::PCWSTR>,
{
    windows_core::link!("kernel32.dll" "system" fn LoadLibraryExW(lplibfilename : windows_core::PCWSTR, hfile : HANDLE, dwflags : DWORD) -> HMODULE);
    unsafe {
        LoadLibraryExW(
            lplibfilename.param().abi(),
            hfile.unwrap_or(core::mem::zeroed()) as _,
            dwflags,
        )
    }
}
#[inline]
pub unsafe fn LoadResource(hmodule: Option<HMODULE>, hresinfo: HRSRC) -> HGLOBAL {
    windows_core::link!("kernel32.dll" "system" fn LoadResource(hmodule : HMODULE, hresinfo : HRSRC) -> HGLOBAL);
    unsafe { LoadResource(hmodule.unwrap_or(core::mem::zeroed()) as _, hresinfo) }
}
#[inline]
pub unsafe fn LocalFree(hmem: HLOCAL) -> HLOCAL {
    windows_core::link!("kernel32.dll" "system" fn LocalFree(hmem : HLOCAL) -> HLOCAL);
    unsafe { LocalFree(hmem as _) }
}
#[inline]
pub unsafe fn LockResource(hresdata: HGLOBAL) -> LPVOID {
    windows_core::link!("kernel32.dll" "system" fn LockResource(hresdata : HGLOBAL) -> LPVOID);
    unsafe { LockResource(hresdata) }
}
#[inline]
pub unsafe fn NotifyNetworkConnectivityHintChange(
    callback: PNETWORK_CONNECTIVITY_HINT_CHANGE_CALLBACK,
    callercontext: Option<PVOID>,
    initialnotification: BOOLEAN,
    notificationhandle: PHANDLE,
) -> windows_core::NTSTATUS {
    windows_core::link!("iphlpapi.dll" "system" fn NotifyNetworkConnectivityHintChange(callback : PNETWORK_CONNECTIVITY_HINT_CHANGE_CALLBACK, callercontext : PVOID, initialnotification : BOOLEAN, notificationhandle : PHANDLE) -> windows_core::NTSTATUS);
    unsafe {
        NotifyNetworkConnectivityHintChange(
            callback,
            callercontext.unwrap_or(core::mem::zeroed()) as _,
            initialnotification,
            notificationhandle as _,
        )
    }
}
#[inline]
pub unsafe fn NotifyUnicastIpAddressChange(
    family: ADDRESS_FAMILY,
    callback: PUNICAST_IPADDRESS_CHANGE_CALLBACK,
    callercontext: Option<PVOID>,
    initialnotification: BOOLEAN,
    notificationhandle: *mut HANDLE,
) -> windows_core::NTSTATUS {
    windows_core::link!("iphlpapi.dll" "system" fn NotifyUnicastIpAddressChange(family : ADDRESS_FAMILY, callback : PUNICAST_IPADDRESS_CHANGE_CALLBACK, callercontext : PVOID, initialnotification : BOOLEAN, notificationhandle : *mut HANDLE) -> windows_core::NTSTATUS);
    unsafe {
        NotifyUnicastIpAddressChange(
            family,
            callback,
            callercontext.unwrap_or(core::mem::zeroed()) as _,
            initialnotification,
            notificationhandle as _,
        )
    }
}
#[inline]
pub unsafe fn OpenProcess(
    dwdesiredaccess: DWORD,
    binherithandle: bool,
    dwprocessid: DWORD,
) -> HANDLE {
    windows_core::link!("kernel32.dll" "system" fn OpenProcess(dwdesiredaccess : DWORD, binherithandle : windows_core::BOOL, dwprocessid : DWORD) -> HANDLE);
    unsafe { OpenProcess(dwdesiredaccess, binherithandle.into(), dwprocessid) }
}
#[inline]
pub unsafe fn OpenThread(
    dwdesiredaccess: DWORD,
    binherithandle: bool,
    dwthreadid: DWORD,
) -> HANDLE {
    windows_core::link!("kernel32.dll" "system" fn OpenThread(dwdesiredaccess : DWORD, binherithandle : windows_core::BOOL, dwthreadid : DWORD) -> HANDLE);
    unsafe { OpenThread(dwdesiredaccess, binherithandle.into(), dwthreadid) }
}
#[inline]
pub unsafe fn PlaySoundW<P0>(
    pszsound: P0,
    hmod: Option<HMODULE>,
    fdwsound: DWORD,
) -> windows_core::BOOL
where
    P0: windows_core::Param<windows_core::PCWSTR>,
{
    windows_core::link!("winmm.dll" "system" fn PlaySoundW(pszsound : windows_core::PCWSTR, hmod : HMODULE, fdwsound : DWORD) -> windows_core::BOOL);
    unsafe {
        PlaySoundW(
            pszsound.param().abi(),
            hmod.unwrap_or(core::mem::zeroed()) as _,
            fdwsound,
        )
    }
}
#[inline]
pub unsafe fn Process32FirstW(hsnapshot: HANDLE, lppe: LPPROCESSENTRY32W) -> windows_core::BOOL {
    windows_core::link!("kernel32.dll" "system" fn Process32FirstW(hsnapshot : HANDLE, lppe : LPPROCESSENTRY32W) -> windows_core::BOOL);
    unsafe { Process32FirstW(hsnapshot as _, lppe as _) }
}
#[inline]
pub unsafe fn Process32NextW(hsnapshot: HANDLE, lppe: LPPROCESSENTRY32W) -> windows_core::BOOL {
    windows_core::link!("kernel32.dll" "system" fn Process32NextW(hsnapshot : HANDLE, lppe : LPPROCESSENTRY32W) -> windows_core::BOOL);
    unsafe { Process32NextW(hsnapshot as _, lppe as _) }
}
#[inline]
pub unsafe fn QueryProcessCycleTime(
    processhandle: HANDLE,
    cycletime: PULONG64,
) -> windows_core::BOOL {
    windows_core::link!("kernel32.dll" "system" fn QueryProcessCycleTime(processhandle : HANDLE, cycletime : PULONG64) -> windows_core::BOOL);
    unsafe { QueryProcessCycleTime(processhandle, cycletime as _) }
}
#[inline]
pub unsafe fn RegCloseKey(hkey: HKEY) -> LSTATUS {
    windows_core::link!("advapi32.dll" "system" fn RegCloseKey(hkey : HKEY) -> LSTATUS);
    unsafe { RegCloseKey(hkey) }
}
#[inline]
pub unsafe fn RegCreateKeyExW<P1, P3>(
    hkey: HKEY,
    lpsubkey: P1,
    reserved: Option<DWORD>,
    lpclass: P3,
    dwoptions: DWORD,
    samdesired: REGSAM,
    lpsecurityattributes: Option<LPSECURITY_ATTRIBUTES>,
    phkresult: PHKEY,
    lpdwdisposition: Option<LPDWORD>,
) -> LSTATUS
where
    P1: windows_core::Param<windows_core::PCWSTR>,
    P3: windows_core::Param<windows_core::PCWSTR>,
{
    windows_core::link!("advapi32.dll" "system" fn RegCreateKeyExW(hkey : HKEY, lpsubkey : windows_core::PCWSTR, reserved : DWORD, lpclass : windows_core::PCWSTR, dwoptions : DWORD, samdesired : REGSAM, lpsecurityattributes : LPSECURITY_ATTRIBUTES, phkresult : PHKEY, lpdwdisposition : LPDWORD) -> LSTATUS);
    unsafe {
        RegCreateKeyExW(
            hkey,
            lpsubkey.param().abi(),
            reserved.unwrap_or(core::mem::zeroed()) as _,
            lpclass.param().abi(),
            dwoptions,
            samdesired,
            lpsecurityattributes.unwrap_or(core::mem::zeroed()) as _,
            phkresult as _,
            lpdwdisposition.unwrap_or(core::mem::zeroed()) as _,
        )
    }
}
#[inline]
pub unsafe fn RegGetValueW<P1, P2>(
    hkey: HKEY,
    lpsubkey: P1,
    lpvalue: P2,
    dwflags: DWORD,
    pdwtype: Option<LPDWORD>,
    pvdata: Option<PVOID>,
    pcbdata: Option<LPDWORD>,
) -> LSTATUS
where
    P1: windows_core::Param<windows_core::PCWSTR>,
    P2: windows_core::Param<windows_core::PCWSTR>,
{
    windows_core::link!("advapi32.dll" "system" fn RegGetValueW(hkey : HKEY, lpsubkey : windows_core::PCWSTR, lpvalue : windows_core::PCWSTR, dwflags : DWORD, pdwtype : LPDWORD, pvdata : PVOID, pcbdata : LPDWORD) -> LSTATUS);
    unsafe {
        RegGetValueW(
            hkey,
            lpsubkey.param().abi(),
            lpvalue.param().abi(),
            dwflags,
            pdwtype.unwrap_or(core::mem::zeroed()) as _,
            pvdata.unwrap_or(core::mem::zeroed()) as _,
            pcbdata.unwrap_or(core::mem::zeroed()) as _,
        )
    }
}
#[inline]
pub unsafe fn RegOpenKeyExW<P1>(
    hkey: HKEY,
    lpsubkey: P1,
    uloptions: Option<DWORD>,
    samdesired: REGSAM,
    phkresult: PHKEY,
) -> LSTATUS
where
    P1: windows_core::Param<windows_core::PCWSTR>,
{
    windows_core::link!("advapi32.dll" "system" fn RegOpenKeyExW(hkey : HKEY, lpsubkey : windows_core::PCWSTR, uloptions : DWORD, samdesired : REGSAM, phkresult : PHKEY) -> LSTATUS);
    unsafe {
        RegOpenKeyExW(
            hkey,
            lpsubkey.param().abi(),
            uloptions.unwrap_or(core::mem::zeroed()) as _,
            samdesired,
            phkresult as _,
        )
    }
}
#[inline]
pub unsafe fn RegSetValueExW<P1>(
    hkey: HKEY,
    lpvaluename: P1,
    reserved: Option<DWORD>,
    dwtype: DWORD,
    lpdata: Option<*const BYTE>,
    cbdata: DWORD,
) -> LSTATUS
where
    P1: windows_core::Param<windows_core::PCWSTR>,
{
    windows_core::link!("advapi32.dll" "system" fn RegSetValueExW(hkey : HKEY, lpvaluename : windows_core::PCWSTR, reserved : DWORD, dwtype : DWORD, lpdata : *const BYTE, cbdata : DWORD) -> LSTATUS);
    unsafe {
        RegSetValueExW(
            hkey,
            lpvaluename.param().abi(),
            reserved.unwrap_or(core::mem::zeroed()) as _,
            dwtype,
            lpdata.unwrap_or(core::mem::zeroed()) as _,
            cbdata,
        )
    }
}
#[inline]
pub unsafe fn SetConsoleCtrlHandler(
    handlerroutine: PHANDLER_ROUTINE,
    add: bool,
) -> windows_core::BOOL {
    windows_core::link!("kernel32.dll" "system" fn SetConsoleCtrlHandler(handlerroutine : PHANDLER_ROUTINE, add : windows_core::BOOL) -> windows_core::BOOL);
    unsafe { SetConsoleCtrlHandler(handlerroutine, add.into()) }
}
#[inline]
pub unsafe fn SetConsoleMode(hconsolehandle: HANDLE, dwmode: DWORD) -> windows_core::BOOL {
    windows_core::link!("kernel32.dll" "system" fn SetConsoleMode(hconsolehandle : HANDLE, dwmode : DWORD) -> windows_core::BOOL);
    unsafe { SetConsoleMode(hconsolehandle, dwmode) }
}
#[inline]
pub unsafe fn SetFileInformationByHandle(
    hfile: HANDLE,
    fileinformationclass: FILE_INFO_BY_HANDLE_CLASS,
    lpfileinformation: LPVOID,
    dwbuffersize: DWORD,
) -> windows_core::BOOL {
    windows_core::link!("kernel32.dll" "system" fn SetFileInformationByHandle(hfile : HANDLE, fileinformationclass : FILE_INFO_BY_HANDLE_CLASS, lpfileinformation : LPVOID, dwbuffersize : DWORD) -> windows_core::BOOL);
    unsafe {
        SetFileInformationByHandle(hfile, fileinformationclass, lpfileinformation, dwbuffersize)
    }
}
#[inline]
pub unsafe fn SizeofResource(hmodule: Option<HMODULE>, hresinfo: HRSRC) -> DWORD {
    windows_core::link!("kernel32.dll" "system" fn SizeofResource(hmodule : HMODULE, hresinfo : HRSRC) -> DWORD);
    unsafe { SizeofResource(hmodule.unwrap_or(core::mem::zeroed()) as _, hresinfo) }
}
#[inline]
pub unsafe fn SystemParametersInfoW(
    uiaction: UINT,
    uiparam: UINT,
    pvparam: PVOID,
    fwinini: UINT,
) -> windows_core::BOOL {
    windows_core::link!("user32.dll" "system" fn SystemParametersInfoW(uiaction : UINT, uiparam : UINT, pvparam : PVOID, fwinini : UINT) -> windows_core::BOOL);
    unsafe { SystemParametersInfoW(uiaction, uiparam, pvparam as _, fwinini) }
}
#[inline]
pub unsafe fn SystemTimeToTzSpecificLocalTime(
    lptimezoneinformation: Option<*const TIME_ZONE_INFORMATION>,
    lpuniversaltime: *const SYSTEMTIME,
    lplocaltime: LPSYSTEMTIME,
) -> windows_core::BOOL {
    windows_core::link!("kernel32.dll" "system" fn SystemTimeToTzSpecificLocalTime(lptimezoneinformation : *const TIME_ZONE_INFORMATION, lpuniversaltime : *const SYSTEMTIME, lplocaltime : LPSYSTEMTIME) -> windows_core::BOOL);
    unsafe {
        SystemTimeToTzSpecificLocalTime(
            lptimezoneinformation.unwrap_or(core::mem::zeroed()) as _,
            lpuniversaltime,
            lplocaltime as _,
        )
    }
}
#[inline]
pub unsafe fn Thread32First(hsnapshot: HANDLE, lpte: LPTHREADENTRY32) -> windows_core::BOOL {
    windows_core::link!("kernel32.dll" "system" fn Thread32First(hsnapshot : HANDLE, lpte : LPTHREADENTRY32) -> windows_core::BOOL);
    unsafe { Thread32First(hsnapshot as _, lpte as _) }
}
#[inline]
pub unsafe fn Thread32Next(hsnapshot: HANDLE, lpte: LPTHREADENTRY32) -> windows_core::BOOL {
    windows_core::link!("kernel32.dll" "system" fn Thread32Next(hsnapshot : HANDLE, lpte : LPTHREADENTRY32) -> windows_core::BOOL);
    unsafe { Thread32Next(hsnapshot as _, lpte as _) }
}
#[inline]
pub unsafe fn VerQueryValueW<P1>(
    pblock: LPCVOID,
    lpsubblock: P1,
    lplpbuffer: *mut LPVOID,
    pulen: PUINT,
) -> windows_core::BOOL
where
    P1: windows_core::Param<windows_core::PCWSTR>,
{
    windows_core::link!("version.dll" "system" fn VerQueryValueW(pblock : LPCVOID, lpsubblock : windows_core::PCWSTR, lplpbuffer : *mut LPVOID, pulen : PUINT) -> windows_core::BOOL);
    unsafe {
        VerQueryValueW(
            pblock,
            lpsubblock.param().abi(),
            lplpbuffer as _,
            pulen as _,
        )
    }
}
#[inline]
pub unsafe fn WinHttpCloseHandle(hinternet: HINTERNET) -> windows_core::BOOL {
    windows_core::link!("winhttp.dll" "system" fn WinHttpCloseHandle(hinternet : HINTERNET) -> windows_core::BOOL);
    unsafe { WinHttpCloseHandle(hinternet) }
}
#[inline]
pub unsafe fn WinHttpConnect<P1>(
    hsession: HINTERNET,
    pswzservername: P1,
    nserverport: INTERNET_PORT,
    dwreserved: DWORD,
) -> HINTERNET
where
    P1: windows_core::Param<windows_core::PCWSTR>,
{
    windows_core::link!("winhttp.dll" "system" fn WinHttpConnect(hsession : HINTERNET, pswzservername : windows_core::PCWSTR, nserverport : INTERNET_PORT, dwreserved : DWORD) -> HINTERNET);
    unsafe {
        WinHttpConnect(
            hsession,
            pswzservername.param().abi(),
            nserverport,
            dwreserved,
        )
    }
}
#[inline]
pub unsafe fn WinHttpOpen<P0, P2, P3>(
    pszagentw: P0,
    dwaccesstype: DWORD,
    pszproxyw: P2,
    pszproxybypassw: P3,
    dwflags: DWORD,
) -> HINTERNET
where
    P0: windows_core::Param<windows_core::PCWSTR>,
    P2: windows_core::Param<windows_core::PCWSTR>,
    P3: windows_core::Param<windows_core::PCWSTR>,
{
    windows_core::link!("winhttp.dll" "system" fn WinHttpOpen(pszagentw : windows_core::PCWSTR, dwaccesstype : DWORD, pszproxyw : windows_core::PCWSTR, pszproxybypassw : windows_core::PCWSTR, dwflags : DWORD) -> HINTERNET);
    unsafe {
        WinHttpOpen(
            pszagentw.param().abi(),
            dwaccesstype,
            pszproxyw.param().abi(),
            pszproxybypassw.param().abi(),
            dwflags,
        )
    }
}
#[inline]
pub unsafe fn WinHttpOpenRequest<P1, P2, P3, P4>(
    hconnect: HINTERNET,
    pwszverb: P1,
    pwszobjectname: P2,
    pwszversion: P3,
    pwszreferrer: P4,
    ppwszaccepttypes: Option<*mut windows_core::PCWSTR>,
    dwflags: DWORD,
) -> HINTERNET
where
    P1: windows_core::Param<windows_core::PCWSTR>,
    P2: windows_core::Param<windows_core::PCWSTR>,
    P3: windows_core::Param<windows_core::PCWSTR>,
    P4: windows_core::Param<windows_core::PCWSTR>,
{
    windows_core::link!("winhttp.dll" "system" fn WinHttpOpenRequest(hconnect : HINTERNET, pwszverb : windows_core::PCWSTR, pwszobjectname : windows_core::PCWSTR, pwszversion : windows_core::PCWSTR, pwszreferrer : windows_core::PCWSTR, ppwszaccepttypes : *mut windows_core::PCWSTR, dwflags : DWORD) -> HINTERNET);
    unsafe {
        WinHttpOpenRequest(
            hconnect,
            pwszverb.param().abi(),
            pwszobjectname.param().abi(),
            pwszversion.param().abi(),
            pwszreferrer.param().abi(),
            ppwszaccepttypes.unwrap_or(core::mem::zeroed()) as _,
            dwflags,
        )
    }
}
#[inline]
pub unsafe fn WinHttpQueryHeaders<P2>(
    hrequest: HINTERNET,
    dwinfolevel: DWORD,
    pwszname: P2,
    lpbuffer: Option<LPVOID>,
    lpdwbufferlength: LPDWORD,
    lpdwindex: Option<LPDWORD>,
) -> windows_core::BOOL
where
    P2: windows_core::Param<windows_core::PCWSTR>,
{
    windows_core::link!("winhttp.dll" "system" fn WinHttpQueryHeaders(hrequest : HINTERNET, dwinfolevel : DWORD, pwszname : windows_core::PCWSTR, lpbuffer : LPVOID, lpdwbufferlength : LPDWORD, lpdwindex : LPDWORD) -> windows_core::BOOL);
    unsafe {
        WinHttpQueryHeaders(
            hrequest,
            dwinfolevel,
            pwszname.param().abi(),
            lpbuffer.unwrap_or(core::mem::zeroed()) as _,
            lpdwbufferlength as _,
            lpdwindex.unwrap_or(core::mem::zeroed()) as _,
        )
    }
}
#[inline]
pub unsafe fn WinHttpQueryOption(
    hinternet: HINTERNET,
    dwoption: DWORD,
    lpbuffer: Option<LPVOID>,
    lpdwbufferlength: LPDWORD,
) -> windows_core::BOOL {
    windows_core::link!("winhttp.dll" "system" fn WinHttpQueryOption(hinternet : HINTERNET, dwoption : DWORD, lpbuffer : LPVOID, lpdwbufferlength : LPDWORD) -> windows_core::BOOL);
    unsafe {
        WinHttpQueryOption(
            hinternet,
            dwoption,
            lpbuffer.unwrap_or(core::mem::zeroed()) as _,
            lpdwbufferlength as _,
        )
    }
}
#[inline]
pub unsafe fn WinHttpReadData(
    hrequest: HINTERNET,
    lpbuffer: LPVOID,
    dwnumberofbytestoread: DWORD,
    lpdwnumberofbytesread: LPDWORD,
) -> windows_core::BOOL {
    windows_core::link!("winhttp.dll" "system" fn WinHttpReadData(hrequest : HINTERNET, lpbuffer : LPVOID, dwnumberofbytestoread : DWORD, lpdwnumberofbytesread : LPDWORD) -> windows_core::BOOL);
    unsafe {
        WinHttpReadData(
            hrequest,
            lpbuffer as _,
            dwnumberofbytestoread,
            lpdwnumberofbytesread as _,
        )
    }
}
#[inline]
pub unsafe fn WinHttpReceiveResponse(
    hrequest: HINTERNET,
    lpreserved: LPVOID,
) -> windows_core::BOOL {
    windows_core::link!("winhttp.dll" "system" fn WinHttpReceiveResponse(hrequest : HINTERNET, lpreserved : LPVOID) -> windows_core::BOOL);
    unsafe { WinHttpReceiveResponse(hrequest, lpreserved) }
}
#[inline]
pub unsafe fn WinHttpSendRequest(
    hrequest: HINTERNET,
    lpszheaders: Option<windows_core::PCWSTR>,
    dwheaderslength: DWORD,
    lpoptional: Option<LPVOID>,
    dwoptionallength: DWORD,
    dwtotallength: DWORD,
    dwcontext: DWORD_PTR,
) -> windows_core::BOOL {
    windows_core::link!("winhttp.dll" "system" fn WinHttpSendRequest(hrequest : HINTERNET, lpszheaders : windows_core::PCWSTR, dwheaderslength : DWORD, lpoptional : LPVOID, dwoptionallength : DWORD, dwtotallength : DWORD, dwcontext : DWORD_PTR) -> windows_core::BOOL);
    unsafe {
        WinHttpSendRequest(
            hrequest,
            lpszheaders.unwrap_or(core::mem::zeroed()) as _,
            dwheaderslength,
            lpoptional.unwrap_or(core::mem::zeroed()) as _,
            dwoptionallength,
            dwtotallength,
            dwcontext,
        )
    }
}
#[inline]
pub unsafe fn WinHttpSetOption(
    hinternet: Option<HINTERNET>,
    dwoption: DWORD,
    lpbuffer: LPVOID,
    dwbufferlength: DWORD,
) -> windows_core::BOOL {
    windows_core::link!("winhttp.dll" "system" fn WinHttpSetOption(hinternet : HINTERNET, dwoption : DWORD, lpbuffer : LPVOID, dwbufferlength : DWORD) -> windows_core::BOOL);
    unsafe {
        WinHttpSetOption(
            hinternet.unwrap_or(core::mem::zeroed()) as _,
            dwoption,
            lpbuffer as _,
            dwbufferlength,
        )
    }
}
#[inline]
pub unsafe fn WinHttpSetStatusCallback(
    hinternet: HINTERNET,
    lpfninternetcallback: WINHTTP_STATUS_CALLBACK,
    dwnotificationflags: DWORD,
    dwreserved: DWORD_PTR,
) -> WINHTTP_STATUS_CALLBACK {
    windows_core::link!("winhttp.dll" "system" fn WinHttpSetStatusCallback(hinternet : HINTERNET, lpfninternetcallback : WINHTTP_STATUS_CALLBACK, dwnotificationflags : DWORD, dwreserved : DWORD_PTR) -> WINHTTP_STATUS_CALLBACK);
    unsafe {
        WinHttpSetStatusCallback(
            hinternet,
            lpfninternetcallback,
            dwnotificationflags,
            dwreserved,
        )
    }
}
#[inline]
pub unsafe fn WinHttpSetTimeouts(
    hinternet: HINTERNET,
    nresolvetimeout: i32,
    nconnecttimeout: i32,
    nsendtimeout: i32,
    nreceivetimeout: i32,
) -> windows_core::BOOL {
    windows_core::link!("winhttp.dll" "system" fn WinHttpSetTimeouts(hinternet : HINTERNET, nresolvetimeout : i32, nconnecttimeout : i32, nsendtimeout : i32, nreceivetimeout : i32) -> windows_core::BOOL);
    unsafe {
        WinHttpSetTimeouts(
            hinternet,
            nresolvetimeout,
            nconnecttimeout,
            nsendtimeout,
            nreceivetimeout,
        )
    }
}
#[inline]
pub unsafe fn WlanCloseHandle(hclienthandle: HANDLE, preserved: Option<PVOID>) -> DWORD {
    windows_core::link!("wlanapi.dll" "system" fn WlanCloseHandle(hclienthandle : HANDLE, preserved : PVOID) -> DWORD);
    unsafe { WlanCloseHandle(hclienthandle, preserved.unwrap_or(core::mem::zeroed()) as _) }
}
#[inline]
pub unsafe fn WlanFreeMemory(pmemory: PVOID) {
    windows_core::link!("wlanapi.dll" "system" fn WlanFreeMemory(pmemory : PVOID));
    unsafe { WlanFreeMemory(pmemory) }
}
#[inline]
pub unsafe fn WlanOpenHandle(
    dwclientversion: DWORD,
    preserved: Option<PVOID>,
    pdwnegotiatedversion: PDWORD,
    phclienthandle: PHANDLE,
) -> DWORD {
    windows_core::link!("wlanapi.dll" "system" fn WlanOpenHandle(dwclientversion : DWORD, preserved : PVOID, pdwnegotiatedversion : PDWORD, phclienthandle : PHANDLE) -> DWORD);
    unsafe {
        WlanOpenHandle(
            dwclientversion,
            preserved.unwrap_or(core::mem::zeroed()) as _,
            pdwnegotiatedversion as _,
            phclienthandle as _,
        )
    }
}
#[inline]
pub unsafe fn WlanQueryInterface(
    hclienthandle: HANDLE,
    pinterfaceguid: *const windows_core::GUID,
    opcode: WLAN_INTF_OPCODE,
    preserved: Option<PVOID>,
    pdwdatasize: PDWORD,
    ppdata: *mut PVOID,
    pwlanopcodevaluetype: Option<PWLAN_OPCODE_VALUE_TYPE>,
) -> DWORD {
    windows_core::link!("wlanapi.dll" "system" fn WlanQueryInterface(hclienthandle : HANDLE, pinterfaceguid : *const windows_core::GUID, opcode : WLAN_INTF_OPCODE, preserved : PVOID, pdwdatasize : PDWORD, ppdata : *mut PVOID, pwlanopcodevaluetype : PWLAN_OPCODE_VALUE_TYPE) -> DWORD);
    unsafe {
        WlanQueryInterface(
            hclienthandle,
            pinterfaceguid,
            opcode,
            preserved.unwrap_or(core::mem::zeroed()) as _,
            pdwdatasize as _,
            ppdata as _,
            pwlanopcodevaluetype.unwrap_or(core::mem::zeroed()) as _,
        )
    }
}
pub type ADDRESS_FAMILY = u16;
pub const AF_APPLETALK: i32 = 16;
pub const AF_INET: i32 = 2;
pub const AF_INET6: i32 = 23;
pub const AF_UNSPEC: i32 = 0;
pub type BCRYPT_ALG_HANDLE = *mut core::ffi::c_void;
pub const BCRYPT_SHA256_ALG_HANDLE: BCRYPT_ALG_HANDLE = 65 as _;
pub type BOOLEAN = u8;
pub type BYTE = u8;
pub type CHAR = i8;
pub type CLSCTX = i32;
pub const CLSCTX_INPROC_SERVER: CLSCTX = 1;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CONSOLE_SCREEN_BUFFER_INFO {
    pub dwSize: COORD,
    pub dwCursorPosition: COORD,
    pub wAttributes: WORD,
    pub srWindow: SMALL_RECT,
    pub dwMaximumWindowSize: COORD,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct COORD {
    pub X: SHORT,
    pub Y: SHORT,
}
pub const CTRL_BREAK_EVENT: i32 = 1;
pub const CTRL_CLOSE_EVENT: i32 = 2;
pub const CTRL_C_EVENT: i32 = 0;
pub const CTRL_LOGOFF_EVENT: i32 = 5;
pub const CTRL_SHUTDOWN_EVENT: i32 = 6;
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectionProfile(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    ConnectionProfile,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl ConnectionProfile {
    pub fn NetworkAdapter(&self) -> windows_core::Result<NetworkAdapter> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).NetworkAdapter)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
    pub fn IsWlanConnectionProfile(&self) -> windows_core::Result<bool> {
        let this = &windows_core::Interface::cast::<IConnectionProfile2>(self)?;
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(this).IsWlanConnectionProfile)(
                windows_core::Interface::as_raw(this),
                &mut result__,
            )
            .map(|| result__)
        }
    }
}
impl windows_core::RuntimeType for ConnectionProfile {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, IConnectionProfile>();
}
unsafe impl windows_core::Interface for ConnectionProfile {
    type Vtable = <IConnectionProfile as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID = <IConnectionProfile as windows_core::Interface>::IID;
    const INSPECTABLE: bool = true;
}
impl windows_core::RuntimeName for ConnectionProfile {
    const NAME: &'static str = "Windows.Networking.Connectivity.ConnectionProfile";
}
unsafe impl Send for ConnectionProfile {}
unsafe impl Sync for ConnectionProfile {}
pub const DELETE: i32 = 65536;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DNS_AAAA_DATA {
    pub Ip6Address: IP6_ADDRESS,
}
impl Default for DNS_AAAA_DATA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_ATMA_DATA {
    pub AddressType: BYTE,
    pub Address: [BYTE; 20],
}
impl Default for DNS_ATMA_DATA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DNS_A_DATA {
    pub IpAddress: IP4_ADDRESS,
}
pub type DNS_CHARSET = i32;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DNS_CUSTOM_SERVER {
    pub dwServerType: DWORD,
    pub ullFlags: ULONG64,
    pub Anonymous: DNS_CUSTOM_SERVER_0,
    pub Anonymous2: DNS_CUSTOM_SERVER_1,
}
impl Default for DNS_CUSTOM_SERVER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union DNS_CUSTOM_SERVER_0 {
    pub pwszTemplate: windows_core::PWSTR,
    pub pwszHostname: windows_core::PWSTR,
}
impl Default for DNS_CUSTOM_SERVER_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union DNS_CUSTOM_SERVER_1 {
    pub ServerAddr: SOCKADDR_INET,
    pub MaxSa: [CHAR; 32],
}
impl Default for DNS_CUSTOM_SERVER_1 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_DHCID_DATA {
    pub dwByteCount: DWORD,
    pub DHCID: [BYTE; 1],
}
impl Default for DNS_DHCID_DATA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type DNS_DNSKEY_DATA = DNS_KEY_DATA;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_DS_DATA {
    pub wKeyTag: WORD,
    pub chAlgorithm: BYTE,
    pub chDigestType: BYTE,
    pub wDigestLength: WORD,
    pub wPad: WORD,
    pub Digest: [BYTE; 1],
}
impl Default for DNS_DS_DATA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const DNS_ERROR_RCODE_NAME_ERROR: i32 = 9003;
pub const DNS_INFO_NO_RECORDS: i32 = 9501;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_KEY_DATA {
    pub wFlags: WORD,
    pub chProtocol: BYTE,
    pub chAlgorithm: BYTE,
    pub wKeyLength: WORD,
    pub wPad: WORD,
    pub Key: [BYTE; 1],
}
impl Default for DNS_KEY_DATA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DNS_MINFO_DATAA {
    pub pNameMailbox: windows_core::PSTR,
    pub pNameErrorsMailbox: windows_core::PSTR,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DNS_MX_DATAA {
    pub pNameExchange: windows_core::PSTR,
    pub wPreference: WORD,
    pub Pad: WORD,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DNS_NAPTR_DATAA {
    pub wOrder: WORD,
    pub wPreference: WORD,
    pub pFlags: windows_core::PSTR,
    pub pService: windows_core::PSTR,
    pub pRegularExpression: windows_core::PSTR,
    pub pReplacement: windows_core::PSTR,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_NSEC3PARAM_DATA {
    pub chAlgorithm: BYTE,
    pub bFlags: BYTE,
    pub wIterations: WORD,
    pub bSaltLength: BYTE,
    pub bPad: [BYTE; 3],
    pub pbSalt: [BYTE; 1],
}
impl Default for DNS_NSEC3PARAM_DATA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_NSEC3_DATA {
    pub chAlgorithm: BYTE,
    pub bFlags: BYTE,
    pub wIterations: WORD,
    pub bSaltLength: BYTE,
    pub bHashLength: BYTE,
    pub wTypeBitMapsLength: WORD,
    pub chData: [BYTE; 1],
}
impl Default for DNS_NSEC3_DATA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_NSEC_DATAA {
    pub pNextDomainName: windows_core::PSTR,
    pub wTypeBitMapsLength: WORD,
    pub wPad: WORD,
    pub TypeBitMaps: [BYTE; 1],
}
impl Default for DNS_NSEC_DATAA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_NULL_DATA {
    pub dwByteCount: DWORD,
    pub Data: [BYTE; 1],
}
impl Default for DNS_NULL_DATA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_NXT_DATAA {
    pub pNameNext: windows_core::PSTR,
    pub wNumTypes: WORD,
    pub wTypes: [WORD; 1],
}
impl Default for DNS_NXT_DATAA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_OPT_DATA {
    pub wDataLength: WORD,
    pub wPad: WORD,
    pub Data: [BYTE; 1],
}
impl Default for DNS_OPT_DATA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const DNS_PROTOCOL_TCP: i32 = 2;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DNS_PTR_DATAA {
    pub pNameHost: windows_core::PSTR,
}
pub const DNS_QUERY_NO_MULTICAST: i32 = 2048;
pub const DNS_QUERY_NO_NETBT: i32 = 128;
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_QUERY_RAW_CANCEL {
    pub reserved: [CHAR; 32],
}
impl Default for DNS_QUERY_RAW_CANCEL {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type DNS_QUERY_RAW_COMPLETION_ROUTINE = Option<
    unsafe extern "system" fn(
        querycontext: *const core::ffi::c_void,
        queryresults: *const DNS_QUERY_RAW_RESULT,
    ),
>;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DNS_QUERY_RAW_REQUEST {
    pub version: ULONG,
    pub resultsVersion: ULONG,
    pub dnsQueryRawSize: ULONG,
    pub dnsQueryRaw: *mut BYTE,
    pub dnsQueryName: windows_core::PWSTR,
    pub dnsQueryType: USHORT,
    pub queryOptions: ULONG64,
    pub interfaceIndex: ULONG,
    pub queryCompletionCallback: DNS_QUERY_RAW_COMPLETION_ROUTINE,
    pub queryContext: *mut core::ffi::c_void,
    pub queryRawOptions: ULONG64,
    pub customServersSize: ULONG,
    pub customServers: *mut DNS_CUSTOM_SERVER,
    pub protocol: ULONG,
    pub Anonymous: DNS_QUERY_RAW_REQUEST_0,
}
impl Default for DNS_QUERY_RAW_REQUEST {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union DNS_QUERY_RAW_REQUEST_0 {
    pub sourceAddr: SOCKADDR_INET,
    pub maxSa: [CHAR; 32],
}
impl Default for DNS_QUERY_RAW_REQUEST_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const DNS_QUERY_RAW_REQUEST_VERSION1: i32 = 1;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DNS_QUERY_RAW_RESULT {
    pub version: ULONG,
    pub queryStatus: DNS_STATUS,
    pub queryOptions: ULONG64,
    pub queryRawOptions: ULONG64,
    pub responseFlags: ULONG64,
    pub queryRawResponseSize: ULONG,
    pub queryRawResponse: *mut BYTE,
    pub queryRecords: PDNS_RECORD,
    pub protocol: ULONG,
    pub Anonymous: DNS_QUERY_RAW_RESULT_0,
}
impl Default for DNS_QUERY_RAW_RESULT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union DNS_QUERY_RAW_RESULT_0 {
    pub sourceAddr: SOCKADDR_INET,
    pub maxSa: [CHAR; 32],
}
impl Default for DNS_QUERY_RAW_RESULT_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const DNS_QUERY_RAW_RESULTS_VERSION1: i32 = 1;
pub const DNS_QUERY_TREAT_AS_FQDN: i32 = 4096;
pub const DNS_QUERY_WIRE_ONLY: i32 = 256;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DNS_RECORDA {
    pub pNext: *mut Self,
    pub pName: windows_core::PSTR,
    pub wType: WORD,
    pub wDataLength: WORD,
    pub Flags: DNS_RECORDA_0,
    pub dwTtl: DWORD,
    pub dwReserved: DWORD,
    pub Data: DNS_RECORDA_1,
}
impl Default for DNS_RECORDA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union DNS_RECORDA_0 {
    pub DW: DWORD,
    pub S: DNS_RECORD_FLAGS,
}
impl Default for DNS_RECORDA_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union DNS_RECORDA_1 {
    pub A: DNS_A_DATA,
    pub SOA: DNS_SOA_DATAA,
    pub Soa: DNS_SOA_DATAA,
    pub PTR: DNS_PTR_DATAA,
    pub Ptr: DNS_PTR_DATAA,
    pub NS: DNS_PTR_DATAA,
    pub Ns: DNS_PTR_DATAA,
    pub CNAME: DNS_PTR_DATAA,
    pub Cname: DNS_PTR_DATAA,
    pub DNAME: DNS_PTR_DATAA,
    pub Dname: DNS_PTR_DATAA,
    pub MB: DNS_PTR_DATAA,
    pub Mb: DNS_PTR_DATAA,
    pub MD: DNS_PTR_DATAA,
    pub Md: DNS_PTR_DATAA,
    pub MF: DNS_PTR_DATAA,
    pub Mf: DNS_PTR_DATAA,
    pub MG: DNS_PTR_DATAA,
    pub Mg: DNS_PTR_DATAA,
    pub MR: DNS_PTR_DATAA,
    pub Mr: DNS_PTR_DATAA,
    pub MINFO: DNS_MINFO_DATAA,
    pub Minfo: DNS_MINFO_DATAA,
    pub RP: DNS_MINFO_DATAA,
    pub Rp: DNS_MINFO_DATAA,
    pub MX: DNS_MX_DATAA,
    pub Mx: DNS_MX_DATAA,
    pub AFSDB: DNS_MX_DATAA,
    pub Afsdb: DNS_MX_DATAA,
    pub RT: DNS_MX_DATAA,
    pub Rt: DNS_MX_DATAA,
    pub HINFO: DNS_TXT_DATAA,
    pub Hinfo: DNS_TXT_DATAA,
    pub ISDN: DNS_TXT_DATAA,
    pub Isdn: DNS_TXT_DATAA,
    pub TXT: DNS_TXT_DATAA,
    pub Txt: DNS_TXT_DATAA,
    pub X25: DNS_TXT_DATAA,
    pub Null: DNS_NULL_DATA,
    pub WKS: DNS_WKS_DATA,
    pub Wks: DNS_WKS_DATA,
    pub AAAA: DNS_AAAA_DATA,
    pub KEY: DNS_KEY_DATA,
    pub Key: DNS_KEY_DATA,
    pub SIG: DNS_SIG_DATAA,
    pub Sig: DNS_SIG_DATAA,
    pub ATMA: DNS_ATMA_DATA,
    pub Atma: DNS_ATMA_DATA,
    pub NXT: DNS_NXT_DATAA,
    pub Nxt: DNS_NXT_DATAA,
    pub SRV: DNS_SRV_DATAA,
    pub Srv: DNS_SRV_DATAA,
    pub NAPTR: DNS_NAPTR_DATAA,
    pub Naptr: DNS_NAPTR_DATAA,
    pub OPT: DNS_OPT_DATA,
    pub Opt: DNS_OPT_DATA,
    pub DS: DNS_DS_DATA,
    pub Ds: DNS_DS_DATA,
    pub RRSIG: DNS_RRSIG_DATAA,
    pub Rrsig: DNS_RRSIG_DATAA,
    pub NSEC: DNS_NSEC_DATAA,
    pub Nsec: DNS_NSEC_DATAA,
    pub DNSKEY: DNS_DNSKEY_DATA,
    pub Dnskey: DNS_DNSKEY_DATA,
    pub TKEY: DNS_TKEY_DATAA,
    pub Tkey: DNS_TKEY_DATAA,
    pub TSIG: DNS_TSIG_DATAA,
    pub Tsig: DNS_TSIG_DATAA,
    pub WINS: DNS_WINS_DATA,
    pub Wins: DNS_WINS_DATA,
    pub WINSR: DNS_WINSR_DATAA,
    pub WinsR: DNS_WINSR_DATAA,
    pub NBSTAT: DNS_WINSR_DATAA,
    pub Nbstat: DNS_WINSR_DATAA,
    pub DHCID: DNS_DHCID_DATA,
    pub NSEC3: DNS_NSEC3_DATA,
    pub Nsec3: DNS_NSEC3_DATA,
    pub NSEC3PARAM: DNS_NSEC3PARAM_DATA,
    pub Nsec3Param: DNS_NSEC3PARAM_DATA,
    pub TLSA: DNS_TLSA_DATA,
    pub Tlsa: DNS_TLSA_DATA,
    pub SVCB: DNS_SVCB_DATA,
    pub Svcb: DNS_SVCB_DATA,
    pub UNKNOWN: DNS_UNKNOWN_DATA,
    pub Unknown: DNS_UNKNOWN_DATA,
    pub pDataPtr: PBYTE,
}
impl Default for DNS_RECORDA_1 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DNS_RECORD_FLAGS {
    pub _bitfield: u32,
}
impl DNS_RECORD_FLAGS {
    pub fn Section(&self) -> DWORD {
        (self._bitfield) & 3
    }
    pub fn set_Section(&mut self, value: DWORD) {
        self._bitfield = (self._bitfield & !3) | (value & 3);
    }
    pub fn Delete(&self) -> DWORD {
        (self._bitfield >> 2) & 1
    }
    pub fn set_Delete(&mut self, value: DWORD) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn CharSet(&self) -> DWORD {
        (self._bitfield >> 3) & 3
    }
    pub fn set_CharSet(&mut self, value: DWORD) {
        self._bitfield = (self._bitfield & !(3 << 3)) | ((value & 3) << 3);
    }
    pub fn Unused(&self) -> DWORD {
        (self._bitfield >> 5) & 7
    }
    pub fn set_Unused(&mut self, value: DWORD) {
        self._bitfield = (self._bitfield & !(7 << 5)) | ((value & 7) << 5);
    }
    pub fn Reserved(&self) -> DWORD {
        self._bitfield >> 8
    }
    pub fn set_Reserved(&mut self, value: DWORD) {
        self._bitfield = (self._bitfield & !(16777215 << 8)) | ((value & 16777215) << 8);
    }
}
pub const DNS_REQUEST_PENDING: i32 = 9506;
pub type DNS_RRSIG_DATAA = DNS_SIG_DATAA;
pub type DNS_SECTION = i32;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_SIG_DATAA {
    pub wTypeCovered: WORD,
    pub chAlgorithm: BYTE,
    pub chLabelCount: BYTE,
    pub dwOriginalTtl: DWORD,
    pub dwExpiration: DWORD,
    pub dwTimeSigned: DWORD,
    pub wKeyTag: WORD,
    pub wSignatureLength: WORD,
    pub pNameSigner: windows_core::PSTR,
    pub Signature: [BYTE; 1],
}
impl Default for DNS_SIG_DATAA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DNS_SOA_DATAA {
    pub pNamePrimaryServer: windows_core::PSTR,
    pub pNameAdministrator: windows_core::PSTR,
    pub dwSerialNo: DWORD,
    pub dwRefresh: DWORD,
    pub dwRetry: DWORD,
    pub dwExpire: DWORD,
    pub dwDefaultTtl: DWORD,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DNS_SRV_DATAA {
    pub pNameTarget: windows_core::PSTR,
    pub wPriority: WORD,
    pub wWeight: WORD,
    pub wPort: WORD,
    pub Pad: WORD,
}
pub type DNS_STATUS = i32;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_SVCB_DATA {
    pub wSvcPriority: WORD,
    pub pszTargetName: windows_core::PSTR,
    pub cSvcParams: WORD,
    pub pSvcParams: *mut DNS_SVCB_PARAM,
}
impl Default for DNS_SVCB_DATA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DNS_SVCB_PARAM {
    pub wSvcParamKey: WORD,
    pub Anonymous: DNS_SVCB_PARAM_0,
}
impl Default for DNS_SVCB_PARAM {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union DNS_SVCB_PARAM_0 {
    pub pIpv4Hints: *mut DNS_SVCB_PARAM_IPV4,
    pub pIpv6Hints: *mut DNS_SVCB_PARAM_IPV6,
    pub pMandatory: *mut DNS_SVCB_PARAM_MANDATORY,
    pub pAlpn: *mut DNS_SVCB_PARAM_ALPN,
    pub wPort: WORD,
    pub pUnknown: *mut DNS_SVCB_PARAM_UNKNOWN,
    pub pszDohPath: windows_core::PSTR,
    pub pReserved: PVOID,
}
impl Default for DNS_SVCB_PARAM_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_SVCB_PARAM_ALPN {
    pub cIds: WORD,
    pub rgIds: [DNS_SVCB_PARAM_ALPN_ID; 1],
}
impl Default for DNS_SVCB_PARAM_ALPN {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_SVCB_PARAM_ALPN_ID {
    pub cBytes: BYTE,
    pub pbId: *mut BYTE,
}
impl Default for DNS_SVCB_PARAM_ALPN_ID {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_SVCB_PARAM_IPV4 {
    pub cIps: WORD,
    pub rgIps: [IP4_ADDRESS; 1],
}
impl Default for DNS_SVCB_PARAM_IPV4 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DNS_SVCB_PARAM_IPV6 {
    pub cIps: WORD,
    pub rgIps: [IP6_ADDRESS; 1],
}
impl Default for DNS_SVCB_PARAM_IPV6 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_SVCB_PARAM_MANDATORY {
    pub cMandatoryKeys: WORD,
    pub rgwMandatoryKeys: [WORD; 1],
}
impl Default for DNS_SVCB_PARAM_MANDATORY {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_SVCB_PARAM_UNKNOWN {
    pub cBytes: WORD,
    pub pbSvcParamValue: [BYTE; 1],
}
impl Default for DNS_SVCB_PARAM_UNKNOWN {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_TKEY_DATAA {
    pub pNameAlgorithm: windows_core::PSTR,
    pub pAlgorithmPacket: PBYTE,
    pub pKey: PBYTE,
    pub pOtherData: PBYTE,
    pub dwCreateTime: DWORD,
    pub dwExpireTime: DWORD,
    pub wMode: WORD,
    pub wError: WORD,
    pub wKeyLength: WORD,
    pub wOtherLength: WORD,
    pub cAlgNameLength: UCHAR,
    pub bPacketPointers: windows_core::BOOL,
}
impl Default for DNS_TKEY_DATAA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_TLSA_DATA {
    pub bCertUsage: BYTE,
    pub bSelector: BYTE,
    pub bMatchingType: BYTE,
    pub bCertificateAssociationDataLength: WORD,
    pub bPad: [BYTE; 3],
    pub bCertificateAssociationData: [BYTE; 1],
}
impl Default for DNS_TLSA_DATA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_TSIG_DATAA {
    pub pNameAlgorithm: windows_core::PSTR,
    pub pAlgorithmPacket: PBYTE,
    pub pSignature: PBYTE,
    pub pOtherData: PBYTE,
    pub i64CreateTime: LONGLONG,
    pub wFudgeTime: WORD,
    pub wOriginalXid: WORD,
    pub wError: WORD,
    pub wSigLength: WORD,
    pub wOtherLength: WORD,
    pub cAlgNameLength: UCHAR,
    pub bPacketPointers: windows_core::BOOL,
}
impl Default for DNS_TSIG_DATAA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_TXT_DATAA {
    pub dwStringCount: DWORD,
    pub pStringArray: [windows_core::PSTR; 1],
}
impl Default for DNS_TXT_DATAA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const DNS_TYPE_A: i32 = 1;
pub const DNS_TYPE_AAAA: i32 = 28;
pub const DNS_TYPE_MX: i32 = 15;
pub const DNS_TYPE_PTR: i32 = 12;
pub const DNS_TYPE_SOA: i32 = 6;
pub const DNS_TYPE_TEXT: i32 = 16;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_UNKNOWN_DATA {
    pub dwByteCount: DWORD,
    pub bData: [BYTE; 1],
}
impl Default for DNS_UNKNOWN_DATA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DNS_WINSR_DATAA {
    pub dwMappingFlag: DWORD,
    pub dwLookupTimeout: DWORD,
    pub dwCacheTimeout: DWORD,
    pub pNameResultDomain: windows_core::PSTR,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_WINS_DATA {
    pub dwMappingFlag: DWORD,
    pub dwLookupTimeout: DWORD,
    pub dwCacheTimeout: DWORD,
    pub cWinsServerCount: DWORD,
    pub WinsServers: [IP4_ADDRESS; 1],
}
impl Default for DNS_WINS_DATA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DNS_WKS_DATA {
    pub IpAddress: IP4_ADDRESS,
    pub chProtocol: UCHAR,
    pub BitMask: [BYTE; 1],
}
impl Default for DNS_WKS_DATA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type DOT11_AUTH_ALGORITHM = i32;
pub type DOT11_BSS_TYPE = i32;
pub type DOT11_CIPHER_ALGORITHM = i32;
pub type DOT11_MAC_ADDRESS = [u8; 6];
pub type DOT11_PHY_TYPE = i32;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DOT11_SSID {
    pub uSSIDLength: ULONG,
    pub ucSSID: [UCHAR; 32],
}
impl Default for DOT11_SSID {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type DWORD = u32;
pub type DWORD_PTR = usize;
pub const DnsCharSetAnsi: DNS_CHARSET = 3;
pub const DnsCharSetUnicode: DNS_CHARSET = 1;
pub const DnsSectionAnswer: DNS_SECTION = 1;
pub const DnsSectionAuthority: DNS_SECTION = 2;
pub const DnsSectionQuestion: DNS_SECTION = 0;
pub const ENABLE_PROCESSED_OUTPUT: i32 = 1;
pub const ENABLE_VIRTUAL_TERMINAL_PROCESSING: i32 = 4;
pub const ERROR_ACCESS_DENIED: i32 = 5;
pub const ERROR_BUFFER_OVERFLOW: i32 = 111;
pub const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
pub const ERROR_INVALID_FUNCTION: i32 = 1;
pub const ERROR_INVALID_PARAMETER: i32 = 87;
pub const ERROR_NOT_FOUND: i32 = 1168;
pub const ERROR_NOT_SUPPORTED: i32 = 50;
pub const ERROR_SUCCESS: i32 = 0;
pub const E_INVALIDARG: windows_core::HRESULT = windows_core::HRESULT(0x80070057_u32 as _);
pub const E_NOTIMPL: windows_core::HRESULT = windows_core::HRESULT(0x80004001_u32 as _);
pub const E_POINTER: windows_core::HRESULT = windows_core::HRESULT(0x80004003_u32 as _);
#[cfg(target_arch = "x86")]
pub type FARPROC = Option<unsafe extern "system" fn() -> i32>;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub type FARPROC = Option<unsafe extern "system" fn() -> INT_PTR>;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FILETIME {
    pub dwLowDateTime: DWORD,
    pub dwHighDateTime: DWORD,
}
pub const FILE_DISPOSITION_FLAG_DELETE: i32 = 1;
pub const FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE: i32 = 16;
pub const FILE_DISPOSITION_FLAG_POSIX_SEMANTICS: i32 = 2;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FILE_DISPOSITION_INFO_EX {
    pub Flags: DWORD,
}
pub const FILE_FLAG_BACKUP_SEMANTICS: i32 = 33554432;
pub const FILE_FLAG_OPEN_REPARSE_POINT: i32 = 2097152;
pub type FILE_INFO_BY_HANDLE_CLASS = i32;
pub const FILE_RENAME_IGNORE_READONLY_ATTRIBUTE: i32 = 64;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FILE_RENAME_INFO {
    pub Anonymous: FILE_RENAME_INFO_0,
    pub RootDirectory: HANDLE,
    pub FileNameLength: DWORD,
    pub FileName: [WCHAR; 1],
}
impl Default for FILE_RENAME_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union FILE_RENAME_INFO_0 {
    pub ReplaceIfExists: BOOLEAN,
    pub Flags: DWORD,
}
impl Default for FILE_RENAME_INFO_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const FILE_RENAME_POSIX_SEMANTICS: i32 = 2;
pub const FILE_RENAME_REPLACE_IF_EXISTS: i32 = 1;
pub const FileDispositionInfoEx: FILE_INFO_BY_HANDLE_CLASS = 21;
pub const FileRenameInfoEx: FILE_INFO_BY_HANDLE_CLASS = 22;
pub const GAA_FLAG_SKIP_ANYCAST: i32 = 2;
pub const GAA_FLAG_SKIP_DNS_SERVER: i32 = 8;
pub const GAA_FLAG_SKIP_MULTICAST: i32 = 4;
pub type HANDLE = *mut core::ffi::c_void;
pub type HBITMAP = *mut HBITMAP__;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HBITMAP__ {
    pub unused: i32,
}
pub type HGDIOBJ = *mut core::ffi::c_void;
pub type HGLOBAL = *mut core::ffi::c_void;
pub type HICON = *mut HICON__;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HICON__ {
    pub unused: i32,
}
pub type HIMAGELIST = *mut _IMAGELIST;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HINSTANCE__ {
    pub unused: i32,
}
pub type HINTERNET = *mut core::ffi::c_void;
pub type HKEY = *mut HKEY__;
pub const HKEY_CURRENT_USER: HKEY = -2147483647 as _;
pub const HKEY_LOCAL_MACHINE: HKEY = -2147483646 as _;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HKEY__ {
    pub unused: i32,
}
pub type HLOCAL = *mut core::ffi::c_void;
pub type HMODULE = *mut HINSTANCE__;
pub type HRSRC = *mut HRSRC__;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HRSRC__ {
    pub unused: i32,
}
pub type HWND = *mut HWND__;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HWND__ {
    pub unused: i32,
}
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostName(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    HostName,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl HostName {
    pub fn DisplayName(&self) -> windows_core::Result<windows_core::HSTRING> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).DisplayName)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| core::mem::transmute(result__))
        }
    }
    pub fn CanonicalName(&self) -> windows_core::Result<windows_core::HSTRING> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).CanonicalName)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| core::mem::transmute(result__))
        }
    }
}
impl windows_core::RuntimeType for HostName {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, IHostName>();
}
unsafe impl windows_core::Interface for HostName {
    type Vtable = <IHostName as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID = <IHostName as windows_core::Interface>::IID;
    const INSPECTABLE: bool = true;
}
impl windows_core::RuntimeName for HostName {
    const NAME: &'static str = "Windows.Networking.HostName";
}
unsafe impl Send for HostName {}
unsafe impl Sync for HostName {}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ICMPV6_ECHO_REPLY_LH {
    pub Address: IPV6_ADDRESS_EX,
    pub Status: ULONG,
    pub RoundTripTime: u32,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ICMP_ECHO_REPLY {
    pub Address: IPAddr,
    pub Status: ULONG,
    pub RoundTripTime: ULONG,
    pub DataSize: USHORT,
    pub Reserved: USHORT,
    pub Data: PVOID,
    pub Options: IP_OPTION_INFORMATION,
}
impl Default for ICMP_ECHO_REPLY {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ICONINFO {
    pub fIcon: windows_core::BOOL,
    pub xHotspot: DWORD,
    pub yHotspot: DWORD,
    pub hbmMask: HBITMAP,
    pub hbmColor: HBITMAP,
}
impl Default for ICONINFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
windows_core::imp::define_winrt_interface!(
    IConnectionProfile,
    IConnectionProfile_Vtbl,
    0x71BA143C_598E_49D0_84EB_8FEBAEDCC195,
    b"Windows.Networking.Connectivity.IConnectionProfile"
);
#[repr(C)]
pub struct IConnectionProfile_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    ProfileName: usize,
    GetNetworkConnectivityLevel: usize,
    GetNetworkNames: usize,
    GetConnectionCost: usize,
    GetDataPlanStatus: usize,
    pub NetworkAdapter: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IConnectionProfile2,
    IConnectionProfile2_Vtbl,
    0xE2045145_4C9F_400C_9150_7EC7D6E2888A,
    b"Windows.Networking.Connectivity.IConnectionProfile2"
);
#[repr(C)]
pub struct IConnectionProfile2_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    IsWwanConnectionProfile: usize,
    pub IsWlanConnectionProfile:
        unsafe extern "system" fn(*mut core::ffi::c_void, *mut bool) -> windows_core::HRESULT,
}
pub type IFTYPE = u32;
pub type IF_INDEX = u32;
pub type IF_LUID = NET_LUID_LH;
pub type IF_OPER_STATUS = i32;
windows_core::imp::define_winrt_interface!(
    IHostName,
    IHostName_Vtbl,
    0xBF8ECAAD_ED96_49A7_9084_D416CAE88DCB,
    b"Windows.Networking.IHostName"
);
#[repr(C)]
pub struct IHostName_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    IPInformation: usize,
    RawName: usize,
    pub DisplayName: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub CanonicalName: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IHostNameFactory,
    IHostNameFactory_Vtbl,
    0x458C23ED_712F_4576_ADF1_C20B2C643558,
    b"Windows.Networking.IHostNameFactory"
);
#[repr(C)]
pub struct IHostNameFactory_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub CreateHostName: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IHostNameStatics,
    IHostNameStatics_Vtbl,
    0xF68CD4BF_A388_4E8B_91EA_54DD6DD901C0,
    b"Windows.Networking.IHostNameStatics"
);
#[repr(C)]
pub struct IHostNameStatics_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub Compare: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut i32,
    ) -> windows_core::HRESULT,
}
pub type IID = windows_core::GUID;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IN6_ADDR {
    pub u: IN6_ADDR_0,
}
impl Default for IN6_ADDR {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union IN6_ADDR_0 {
    pub Byte: [UCHAR; 16],
    pub Word: [USHORT; 8],
}
impl Default for IN6_ADDR_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type INT = i32;
pub type INTERNET_PORT = u16;
pub type INT_PTR = isize;
pub const INVALID_HANDLE_VALUE: HANDLE = -1 as _;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IN_ADDR {
    pub S_un: IN_ADDR_0,
}
impl Default for IN_ADDR {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union IN_ADDR_0 {
    pub S_un_b: IN_ADDR_0_0,
    pub S_un_w: IN_ADDR_0_1,
    pub S_addr: ULONG,
}
impl Default for IN_ADDR_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IN_ADDR_0_0 {
    pub s_b1: UCHAR,
    pub s_b2: UCHAR,
    pub s_b3: UCHAR,
    pub s_b4: UCHAR,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IN_ADDR_0_1 {
    pub s_w1: USHORT,
    pub s_w2: USHORT,
}
windows_core::imp::define_winrt_interface!(
    INetworkAdapter,
    INetworkAdapter_Vtbl,
    0x3B542E03_5388_496C_A8A3_AFFD39AEC2E6,
    b"Windows.Networking.Connectivity.INetworkAdapter"
);
#[repr(C)]
pub struct INetworkAdapter_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    OutboundMaxBitsPerSecond: usize,
    InboundMaxBitsPerSecond: usize,
    IanaInterfaceType: usize,
    NetworkItem: usize,
    pub NetworkAdapterId: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut windows_core::GUID,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    INetworkInformationStatics,
    INetworkInformationStatics_Vtbl,
    0x5074F851_950D_4165_9C15_365619481EEA,
    b"Windows.Networking.Connectivity.INetworkInformationStatics"
);
#[repr(C)]
pub struct INetworkInformationStatics_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    GetConnectionProfiles: usize,
    pub GetInternetConnectionProfile: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    INetworkInformationStatics2,
    INetworkInformationStatics2_Vtbl,
    0x459CED14_2832_49B6_BA6E_E265F04786A8,
    b"Windows.Networking.Connectivity.INetworkInformationStatics2"
);
#[repr(C)]
pub struct INetworkInformationStatics2_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
}
windows_core::imp::define_winrt_interface!(
    INetworkOperatorTetheringClient,
    INetworkOperatorTetheringClient_Vtbl,
    0x709D254C_595F_4847_BB30_646935542918,
    b"Windows.Networking.NetworkOperators.INetworkOperatorTetheringClient"
);
#[repr(C)]
pub struct INetworkOperatorTetheringClient_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub MacAddress: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub HostNames: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    INetworkOperatorTetheringClientManager,
    INetworkOperatorTetheringClientManager_Vtbl,
    0x91B14016_8DCA_4225_BBED_EEF8B8D718D7,
    b"Windows.Networking.NetworkOperators.INetworkOperatorTetheringClientManager"
);
#[repr(C)]
pub struct INetworkOperatorTetheringClientManager_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub GetTetheringClients: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    INetworkOperatorTetheringManager,
    INetworkOperatorTetheringManager_Vtbl,
    0xD45A8DA0_0E86_4D98_8BA4_DD70D4B764D3,
    b"Windows.Networking.NetworkOperators.INetworkOperatorTetheringManager"
);
#[repr(C)]
pub struct INetworkOperatorTetheringManager_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    MaxClientCount: usize,
    ClientCount: usize,
    pub TetheringOperationalState: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut TetheringOperationalState,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    INetworkOperatorTetheringManagerStatics,
    INetworkOperatorTetheringManagerStatics_Vtbl,
    0x3EBCBACC_F8C3_405C_9964_70A1EEABE194,
    b"Windows.Networking.NetworkOperators.INetworkOperatorTetheringManagerStatics"
);
#[repr(C)]
pub struct INetworkOperatorTetheringManagerStatics_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub GetTetheringCapability: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut TetheringCapability,
    ) -> windows_core::HRESULT,
    pub CreateFromNetworkAccountId: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    INetworkOperatorTetheringManagerStatics2,
    INetworkOperatorTetheringManagerStatics2_Vtbl,
    0x5B235412_35F0_49E7_9B08_16D278FBAA42,
    b"Windows.Networking.NetworkOperators.INetworkOperatorTetheringManagerStatics2"
);
#[repr(C)]
pub struct INetworkOperatorTetheringManagerStatics2_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub GetTetheringCapabilityFromConnectionProfile:
        unsafe extern "system" fn(
            *mut core::ffi::c_void,
            *mut core::ffi::c_void,
            *mut TetheringCapability,
        ) -> windows_core::HRESULT,
    pub CreateFromConnectionProfile: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    INetworkOperatorTetheringManagerStatics3,
    INetworkOperatorTetheringManagerStatics3_Vtbl,
    0x8FDAADB6_4AF9_4F21_9B58_D53E9F24231E,
    b"Windows.Networking.NetworkOperators.INetworkOperatorTetheringManagerStatics3"
);
#[repr(C)]
pub struct INetworkOperatorTetheringManagerStatics3_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub CreateFromConnectionProfileWithTargetAdapter:
        unsafe extern "system" fn(
            *mut core::ffi::c_void,
            *mut core::ffi::c_void,
            *mut core::ffi::c_void,
            *mut *mut core::ffi::c_void,
        ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    INetworkOperatorTetheringManagerStatics4,
    INetworkOperatorTetheringManagerStatics4_Vtbl,
    0xB3B9F9D0_EBFF_46A4_A847_D663D8B0977E,
    b"Windows.Networking.NetworkOperators.INetworkOperatorTetheringManagerStatics4"
);
#[repr(C)]
pub struct INetworkOperatorTetheringManagerStatics4_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub IsNoConnectionsTimeoutEnabled:
        unsafe extern "system" fn(*mut core::ffi::c_void, *mut bool) -> windows_core::HRESULT,
    pub EnableNoConnectionsTimeout:
        unsafe extern "system" fn(*mut core::ffi::c_void) -> windows_core::HRESULT,
    EnableNoConnectionsTimeoutAsync: usize,
    pub DisableNoConnectionsTimeout:
        unsafe extern "system" fn(*mut core::ffi::c_void) -> windows_core::HRESULT,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IO_STATUS_BLOCK {
    pub Anonymous: IO_STATUS_BLOCK_0,
    pub Information: ULONG_PTR,
}
impl Default for IO_STATUS_BLOCK {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union IO_STATUS_BLOCK_0 {
    pub Status: windows_core::NTSTATUS,
    pub Pointer: PVOID,
}
impl Default for IO_STATUS_BLOCK_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type IP4_ADDRESS = u32;
#[repr(C)]
#[cfg(target_arch = "x86")]
#[derive(Clone, Copy)]
pub union IP6_ADDRESS {
    pub IP6Dword: [DWORD; 4],
    pub IP6Word: [WORD; 8],
    pub IP6Byte: [BYTE; 16],
}
#[cfg(target_arch = "x86")]
impl Default for IP6_ADDRESS {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy)]
pub union IP6_ADDRESS {
    pub IP6Qword: [QWORD; 2],
    pub IP6Dword: [DWORD; 4],
    pub IP6Word: [WORD; 8],
    pub IP6Byte: [BYTE; 16],
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
impl Default for IP6_ADDRESS {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type IPAddr = u32;
#[repr(C, packed(1))]
#[derive(Clone, Copy)]
pub struct IPV6_ADDRESS_EX {
    pub sin6_port: USHORT,
    pub sin6_flowinfo: ULONG,
    pub sin6_addr: [USHORT; 8],
    pub sin6_scope_id: ULONG,
}
impl Default for IPV6_ADDRESS_EX {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IP_ADAPTER_ADDRESSES_LH {
    pub Anonymous: IP_ADAPTER_ADDRESSES_LH_0,
    pub Next: *mut Self,
    pub AdapterName: PCHAR,
    pub FirstUnicastAddress: PIP_ADAPTER_UNICAST_ADDRESS_LH,
    pub FirstAnycastAddress: PIP_ADAPTER_ANYCAST_ADDRESS_XP,
    pub FirstMulticastAddress: PIP_ADAPTER_MULTICAST_ADDRESS_XP,
    pub FirstDnsServerAddress: PIP_ADAPTER_DNS_SERVER_ADDRESS_XP,
    pub DnsSuffix: PWCHAR,
    pub Description: PWCHAR,
    pub FriendlyName: PWCHAR,
    pub PhysicalAddress: [BYTE; 8],
    pub PhysicalAddressLength: ULONG,
    pub Anonymous2: IP_ADAPTER_ADDRESSES_LH_1,
    pub Mtu: ULONG,
    pub IfType: IFTYPE,
    pub OperStatus: IF_OPER_STATUS,
    pub Ipv6IfIndex: IF_INDEX,
    pub ZoneIndices: [ULONG; 16],
    pub FirstPrefix: PIP_ADAPTER_PREFIX_XP,
    pub TransmitLinkSpeed: ULONG64,
    pub ReceiveLinkSpeed: ULONG64,
    pub FirstWinsServerAddress: PIP_ADAPTER_WINS_SERVER_ADDRESS_LH,
    pub FirstGatewayAddress: PIP_ADAPTER_GATEWAY_ADDRESS_LH,
    pub Ipv4Metric: ULONG,
    pub Ipv6Metric: ULONG,
    pub Luid: IF_LUID,
    pub Dhcpv4Server: SOCKET_ADDRESS,
    pub CompartmentId: NET_IF_COMPARTMENT_ID,
    pub NetworkGuid: NET_IF_NETWORK_GUID,
    pub ConnectionType: NET_IF_CONNECTION_TYPE,
    pub TunnelType: TUNNEL_TYPE,
    pub Dhcpv6Server: SOCKET_ADDRESS,
    pub Dhcpv6ClientDuid: [BYTE; 130],
    pub Dhcpv6ClientDuidLength: ULONG,
    pub Dhcpv6Iaid: ULONG,
    pub FirstDnsSuffix: PIP_ADAPTER_DNS_SUFFIX,
}
impl Default for IP_ADAPTER_ADDRESSES_LH {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union IP_ADAPTER_ADDRESSES_LH_0 {
    pub Alignment: ULONGLONG,
    pub Anonymous: IP_ADAPTER_ADDRESSES_LH_0_0,
}
impl Default for IP_ADAPTER_ADDRESSES_LH_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IP_ADAPTER_ADDRESSES_LH_0_0 {
    pub Length: ULONG,
    pub IfIndex: IF_INDEX,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union IP_ADAPTER_ADDRESSES_LH_1 {
    pub Flags: ULONG,
    pub Anonymous: IP_ADAPTER_ADDRESSES_LH_1_0,
}
impl Default for IP_ADAPTER_ADDRESSES_LH_1 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IP_ADAPTER_ADDRESSES_LH_1_0 {
    pub _bitfield: u32,
}
impl IP_ADAPTER_ADDRESSES_LH_1_0 {
    pub fn DdnsEnabled(&self) -> ULONG {
        (self._bitfield) & 1
    }
    pub fn set_DdnsEnabled(&mut self, value: ULONG) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn RegisterAdapterSuffix(&self) -> ULONG {
        (self._bitfield >> 1) & 1
    }
    pub fn set_RegisterAdapterSuffix(&mut self, value: ULONG) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn Dhcpv4Enabled(&self) -> ULONG {
        (self._bitfield >> 2) & 1
    }
    pub fn set_Dhcpv4Enabled(&mut self, value: ULONG) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn ReceiveOnly(&self) -> ULONG {
        (self._bitfield >> 3) & 1
    }
    pub fn set_ReceiveOnly(&mut self, value: ULONG) {
        self._bitfield = (self._bitfield & !(1 << 3)) | ((value & 1) << 3);
    }
    pub fn NoMulticast(&self) -> ULONG {
        (self._bitfield >> 4) & 1
    }
    pub fn set_NoMulticast(&mut self, value: ULONG) {
        self._bitfield = (self._bitfield & !(1 << 4)) | ((value & 1) << 4);
    }
    pub fn Ipv6OtherStatefulConfig(&self) -> ULONG {
        (self._bitfield >> 5) & 1
    }
    pub fn set_Ipv6OtherStatefulConfig(&mut self, value: ULONG) {
        self._bitfield = (self._bitfield & !(1 << 5)) | ((value & 1) << 5);
    }
    pub fn NetbiosOverTcpipEnabled(&self) -> ULONG {
        (self._bitfield >> 6) & 1
    }
    pub fn set_NetbiosOverTcpipEnabled(&mut self, value: ULONG) {
        self._bitfield = (self._bitfield & !(1 << 6)) | ((value & 1) << 6);
    }
    pub fn Ipv4Enabled(&self) -> ULONG {
        (self._bitfield >> 7) & 1
    }
    pub fn set_Ipv4Enabled(&mut self, value: ULONG) {
        self._bitfield = (self._bitfield & !(1 << 7)) | ((value & 1) << 7);
    }
    pub fn Ipv6Enabled(&self) -> ULONG {
        (self._bitfield >> 8) & 1
    }
    pub fn set_Ipv6Enabled(&mut self, value: ULONG) {
        self._bitfield = (self._bitfield & !(1 << 8)) | ((value & 1) << 8);
    }
    pub fn Ipv6ManagedAddressConfigurationSupported(&self) -> ULONG {
        (self._bitfield >> 9) & 1
    }
    pub fn set_Ipv6ManagedAddressConfigurationSupported(&mut self, value: ULONG) {
        self._bitfield = (self._bitfield & !(1 << 9)) | ((value & 1) << 9);
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IP_ADAPTER_ANYCAST_ADDRESS_XP {
    pub Anonymous: IP_ADAPTER_ANYCAST_ADDRESS_XP_0,
    pub Next: *mut Self,
    pub Address: SOCKET_ADDRESS,
}
impl Default for IP_ADAPTER_ANYCAST_ADDRESS_XP {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union IP_ADAPTER_ANYCAST_ADDRESS_XP_0 {
    pub Alignment: ULONGLONG,
    pub Anonymous: IP_ADAPTER_ANYCAST_ADDRESS_XP_0_0,
}
impl Default for IP_ADAPTER_ANYCAST_ADDRESS_XP_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IP_ADAPTER_ANYCAST_ADDRESS_XP_0_0 {
    pub Length: ULONG,
    pub Flags: DWORD,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IP_ADAPTER_DNS_SERVER_ADDRESS_XP {
    pub Anonymous: IP_ADAPTER_DNS_SERVER_ADDRESS_XP_0,
    pub Next: *mut Self,
    pub Address: SOCKET_ADDRESS,
}
impl Default for IP_ADAPTER_DNS_SERVER_ADDRESS_XP {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union IP_ADAPTER_DNS_SERVER_ADDRESS_XP_0 {
    pub Alignment: ULONGLONG,
    pub Anonymous: IP_ADAPTER_DNS_SERVER_ADDRESS_XP_0_0,
}
impl Default for IP_ADAPTER_DNS_SERVER_ADDRESS_XP_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IP_ADAPTER_DNS_SERVER_ADDRESS_XP_0_0 {
    pub Length: ULONG,
    pub Reserved: DWORD,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IP_ADAPTER_DNS_SUFFIX {
    pub Next: *mut Self,
    pub String: [WCHAR; 256],
}
impl Default for IP_ADAPTER_DNS_SUFFIX {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IP_ADAPTER_GATEWAY_ADDRESS_LH {
    pub Anonymous: IP_ADAPTER_GATEWAY_ADDRESS_LH_0,
    pub Next: *mut Self,
    pub Address: SOCKET_ADDRESS,
}
impl Default for IP_ADAPTER_GATEWAY_ADDRESS_LH {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union IP_ADAPTER_GATEWAY_ADDRESS_LH_0 {
    pub Alignment: ULONGLONG,
    pub Anonymous: IP_ADAPTER_GATEWAY_ADDRESS_LH_0_0,
}
impl Default for IP_ADAPTER_GATEWAY_ADDRESS_LH_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IP_ADAPTER_GATEWAY_ADDRESS_LH_0_0 {
    pub Length: ULONG,
    pub Reserved: DWORD,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IP_ADAPTER_MULTICAST_ADDRESS_XP {
    pub Anonymous: IP_ADAPTER_MULTICAST_ADDRESS_XP_0,
    pub Next: *mut Self,
    pub Address: SOCKET_ADDRESS,
}
impl Default for IP_ADAPTER_MULTICAST_ADDRESS_XP {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union IP_ADAPTER_MULTICAST_ADDRESS_XP_0 {
    pub Alignment: ULONGLONG,
    pub Anonymous: IP_ADAPTER_MULTICAST_ADDRESS_XP_0_0,
}
impl Default for IP_ADAPTER_MULTICAST_ADDRESS_XP_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IP_ADAPTER_MULTICAST_ADDRESS_XP_0_0 {
    pub Length: ULONG,
    pub Flags: DWORD,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IP_ADAPTER_PREFIX_XP {
    pub Anonymous: IP_ADAPTER_PREFIX_XP_0,
    pub Next: *mut Self,
    pub Address: SOCKET_ADDRESS,
    pub PrefixLength: ULONG,
}
impl Default for IP_ADAPTER_PREFIX_XP {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union IP_ADAPTER_PREFIX_XP_0 {
    pub Alignment: ULONGLONG,
    pub Anonymous: IP_ADAPTER_PREFIX_XP_0_0,
}
impl Default for IP_ADAPTER_PREFIX_XP_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IP_ADAPTER_PREFIX_XP_0_0 {
    pub Length: ULONG,
    pub Flags: DWORD,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IP_ADAPTER_UNICAST_ADDRESS_LH {
    pub Anonymous: IP_ADAPTER_UNICAST_ADDRESS_LH_0,
    pub Next: *mut Self,
    pub Address: SOCKET_ADDRESS,
    pub PrefixOrigin: IP_PREFIX_ORIGIN,
    pub SuffixOrigin: IP_SUFFIX_ORIGIN,
    pub DadState: IP_DAD_STATE,
    pub ValidLifetime: ULONG,
    pub PreferredLifetime: ULONG,
    pub LeaseLifetime: ULONG,
    pub OnLinkPrefixLength: UINT8,
}
impl Default for IP_ADAPTER_UNICAST_ADDRESS_LH {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union IP_ADAPTER_UNICAST_ADDRESS_LH_0 {
    pub Alignment: ULONGLONG,
    pub Anonymous: IP_ADAPTER_UNICAST_ADDRESS_LH_0_0,
}
impl Default for IP_ADAPTER_UNICAST_ADDRESS_LH_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IP_ADAPTER_UNICAST_ADDRESS_LH_0_0 {
    pub Length: ULONG,
    pub Flags: DWORD,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IP_ADAPTER_WINS_SERVER_ADDRESS_LH {
    pub Anonymous: IP_ADAPTER_WINS_SERVER_ADDRESS_LH_0,
    pub Next: *mut Self,
    pub Address: SOCKET_ADDRESS,
}
impl Default for IP_ADAPTER_WINS_SERVER_ADDRESS_LH {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union IP_ADAPTER_WINS_SERVER_ADDRESS_LH_0 {
    pub Alignment: ULONGLONG,
    pub Anonymous: IP_ADAPTER_WINS_SERVER_ADDRESS_LH_0_0,
}
impl Default for IP_ADAPTER_WINS_SERVER_ADDRESS_LH_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IP_ADAPTER_WINS_SERVER_ADDRESS_LH_0_0 {
    pub Length: ULONG,
    pub Reserved: DWORD,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IP_ADDRESS_PREFIX {
    pub Prefix: SOCKADDR_INET,
    pub PrefixLength: UINT8,
}
impl Default for IP_ADDRESS_PREFIX {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type IP_DAD_STATE = NL_DAD_STATE;
pub const IP_DEST_HOST_UNREACHABLE: i32 = 11003;
pub const IP_DEST_NET_UNREACHABLE: i32 = 11002;
pub const IP_DEST_PORT_UNREACHABLE: i32 = 11005;
pub const IP_DEST_PROT_UNREACHABLE: i32 = 11004;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IP_OPTION_INFORMATION {
    pub Ttl: UCHAR,
    pub Tos: UCHAR,
    pub Flags: UCHAR,
    pub OptionsSize: UCHAR,
    pub OptionsData: PUCHAR,
}
impl Default for IP_OPTION_INFORMATION {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type IP_PREFIX_ORIGIN = NL_PREFIX_ORIGIN;
pub const IP_REQ_TIMED_OUT: i32 = 11010;
pub const IP_SUCCESS: i32 = 0;
pub type IP_SUFFIX_ORIGIN = NL_SUFFIX_ORIGIN;
pub const IP_TTL_EXPIRED_TRANSIT: i32 = 11013;
windows_core::imp::define_interface!(
    ITaskbarList,
    ITaskbarList_Vtbl,
    0x56FDF342_FD6D_11D0_958A_006097C9A090
);
windows_core::imp::interface_hierarchy!(ITaskbarList, windows_core::IUnknown);
impl ITaskbarList {
    pub unsafe fn HrInit(&self) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).HrInit)(windows_core::Interface::as_raw(self))
        }
    }
    pub unsafe fn AddTab(&self, hwnd: HWND) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).AddTab)(
                windows_core::Interface::as_raw(self),
                hwnd,
            )
        }
    }
    pub unsafe fn DeleteTab(&self, hwnd: HWND) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).DeleteTab)(
                windows_core::Interface::as_raw(self),
                hwnd,
            )
        }
    }
    pub unsafe fn ActivateTab(&self, hwnd: HWND) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).ActivateTab)(
                windows_core::Interface::as_raw(self),
                hwnd,
            )
        }
    }
    pub unsafe fn SetActiveAlt(&self, hwnd: HWND) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).SetActiveAlt)(
                windows_core::Interface::as_raw(self),
                hwnd,
            )
        }
    }
}
#[repr(C)]
pub struct ITaskbarList_Vtbl {
    pub base__: windows_core::IUnknown_Vtbl,
    pub HrInit: unsafe extern "system" fn(*mut core::ffi::c_void) -> windows_core::HRESULT,
    pub AddTab: unsafe extern "system" fn(*mut core::ffi::c_void, HWND) -> windows_core::HRESULT,
    pub DeleteTab: unsafe extern "system" fn(*mut core::ffi::c_void, HWND) -> windows_core::HRESULT,
    pub ActivateTab:
        unsafe extern "system" fn(*mut core::ffi::c_void, HWND) -> windows_core::HRESULT,
    pub SetActiveAlt:
        unsafe extern "system" fn(*mut core::ffi::c_void, HWND) -> windows_core::HRESULT,
}
pub trait ITaskbarList_Impl: windows_core::IUnknownImpl {
    fn HrInit(&self) -> windows_core::HRESULT;
    fn AddTab(&self, hwnd: HWND) -> windows_core::HRESULT;
    fn DeleteTab(&self, hwnd: HWND) -> windows_core::HRESULT;
    fn ActivateTab(&self, hwnd: HWND) -> windows_core::HRESULT;
    fn SetActiveAlt(&self, hwnd: HWND) -> windows_core::HRESULT;
}
impl ITaskbarList_Vtbl {
    pub const fn new<Identity: ITaskbarList_Impl, const OFFSET: isize>() -> Self {
        unsafe extern "system" fn HrInit<Identity: ITaskbarList_Impl, const OFFSET: isize>(
            this: *mut core::ffi::c_void,
        ) -> windows_core::HRESULT {
            unsafe {
                let this: &Identity =
                    &*((this as *const *const ()).offset(OFFSET) as *const Identity);
                ITaskbarList_Impl::HrInit(this)
            }
        }
        unsafe extern "system" fn AddTab<Identity: ITaskbarList_Impl, const OFFSET: isize>(
            this: *mut core::ffi::c_void,
            hwnd: HWND,
        ) -> windows_core::HRESULT {
            unsafe {
                let this: &Identity =
                    &*((this as *const *const ()).offset(OFFSET) as *const Identity);
                ITaskbarList_Impl::AddTab(this, core::mem::transmute_copy(&hwnd))
            }
        }
        unsafe extern "system" fn DeleteTab<Identity: ITaskbarList_Impl, const OFFSET: isize>(
            this: *mut core::ffi::c_void,
            hwnd: HWND,
        ) -> windows_core::HRESULT {
            unsafe {
                let this: &Identity =
                    &*((this as *const *const ()).offset(OFFSET) as *const Identity);
                ITaskbarList_Impl::DeleteTab(this, core::mem::transmute_copy(&hwnd))
            }
        }
        unsafe extern "system" fn ActivateTab<Identity: ITaskbarList_Impl, const OFFSET: isize>(
            this: *mut core::ffi::c_void,
            hwnd: HWND,
        ) -> windows_core::HRESULT {
            unsafe {
                let this: &Identity =
                    &*((this as *const *const ()).offset(OFFSET) as *const Identity);
                ITaskbarList_Impl::ActivateTab(this, core::mem::transmute_copy(&hwnd))
            }
        }
        unsafe extern "system" fn SetActiveAlt<Identity: ITaskbarList_Impl, const OFFSET: isize>(
            this: *mut core::ffi::c_void,
            hwnd: HWND,
        ) -> windows_core::HRESULT {
            unsafe {
                let this: &Identity =
                    &*((this as *const *const ()).offset(OFFSET) as *const Identity);
                ITaskbarList_Impl::SetActiveAlt(this, core::mem::transmute_copy(&hwnd))
            }
        }
        Self {
            base__: windows_core::IUnknown_Vtbl::new::<Identity, OFFSET>(),
            HrInit: HrInit::<Identity, OFFSET>,
            AddTab: AddTab::<Identity, OFFSET>,
            DeleteTab: DeleteTab::<Identity, OFFSET>,
            ActivateTab: ActivateTab::<Identity, OFFSET>,
            SetActiveAlt: SetActiveAlt::<Identity, OFFSET>,
        }
    }
    pub fn matches(iid: &windows_core::GUID) -> bool {
        iid == &<ITaskbarList as windows_core::Interface>::IID
    }
}
impl windows_core::RuntimeName for ITaskbarList {}
windows_core::imp::define_interface!(
    ITaskbarList2,
    ITaskbarList2_Vtbl,
    0x602D4995_B13A_429B_A66E_1935E44F4317
);
impl core::ops::Deref for ITaskbarList2 {
    type Target = ITaskbarList;
    fn deref(&self) -> &Self::Target {
        unsafe { core::mem::transmute(self) }
    }
}
windows_core::imp::interface_hierarchy!(ITaskbarList2, windows_core::IUnknown, ITaskbarList);
#[repr(C)]
pub struct ITaskbarList2_Vtbl {
    pub base__: ITaskbarList_Vtbl,
    MarkFullscreenWindow: usize,
}
impl windows_core::RuntimeName for ITaskbarList2 {}
windows_core::imp::define_interface!(
    ITaskbarList3,
    ITaskbarList3_Vtbl,
    0xEA1AFB91_9E28_4B86_90E9_9E9F8A5EEFAF
);
impl core::ops::Deref for ITaskbarList3 {
    type Target = ITaskbarList2;
    fn deref(&self) -> &Self::Target {
        unsafe { core::mem::transmute(self) }
    }
}
windows_core::imp::interface_hierarchy!(
    ITaskbarList3,
    windows_core::IUnknown,
    ITaskbarList,
    ITaskbarList2
);
impl ITaskbarList3 {
    pub unsafe fn SetProgressValue(
        &self,
        hwnd: HWND,
        ullcompleted: ULONGLONG,
        ulltotal: ULONGLONG,
    ) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).SetProgressValue)(
                windows_core::Interface::as_raw(self),
                hwnd,
                ullcompleted,
                ulltotal,
            )
        }
    }
    pub unsafe fn SetProgressState(&self, hwnd: HWND, tbpflags: TBPFLAG) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).SetProgressState)(
                windows_core::Interface::as_raw(self),
                hwnd,
                tbpflags,
            )
        }
    }
    pub unsafe fn RegisterTab(&self, hwndtab: HWND, hwndmdi: HWND) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).RegisterTab)(
                windows_core::Interface::as_raw(self),
                hwndtab,
                hwndmdi,
            )
        }
    }
    pub unsafe fn UnregisterTab(&self, hwndtab: HWND) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).UnregisterTab)(
                windows_core::Interface::as_raw(self),
                hwndtab,
            )
        }
    }
    pub unsafe fn SetTabOrder(
        &self,
        hwndtab: HWND,
        hwndinsertbefore: HWND,
    ) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).SetTabOrder)(
                windows_core::Interface::as_raw(self),
                hwndtab,
                hwndinsertbefore,
            )
        }
    }
    pub unsafe fn SetTabActive(
        &self,
        hwndtab: HWND,
        hwndmdi: HWND,
        dwreserved: DWORD,
    ) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).SetTabActive)(
                windows_core::Interface::as_raw(self),
                hwndtab,
                hwndmdi,
                dwreserved,
            )
        }
    }
    pub unsafe fn ThumbBarAddButtons(
        &self,
        hwnd: HWND,
        cbuttons: UINT,
        pbutton: LPTHUMBBUTTON,
    ) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).ThumbBarAddButtons)(
                windows_core::Interface::as_raw(self),
                hwnd,
                cbuttons,
                pbutton,
            )
        }
    }
    pub unsafe fn ThumbBarUpdateButtons(
        &self,
        hwnd: HWND,
        cbuttons: UINT,
        pbutton: LPTHUMBBUTTON,
    ) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).ThumbBarUpdateButtons)(
                windows_core::Interface::as_raw(self),
                hwnd,
                cbuttons,
                pbutton,
            )
        }
    }
    pub unsafe fn ThumbBarSetImageList(
        &self,
        hwnd: HWND,
        himl: Option<HIMAGELIST>,
    ) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).ThumbBarSetImageList)(
                windows_core::Interface::as_raw(self),
                hwnd,
                himl.unwrap_or(core::mem::zeroed()) as _,
            )
        }
    }
    pub unsafe fn SetOverlayIcon<P2>(
        &self,
        hwnd: HWND,
        hicon: HICON,
        pszdescription: P2,
    ) -> windows_core::HRESULT
    where
        P2: windows_core::Param<windows_core::PCWSTR>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).SetOverlayIcon)(
                windows_core::Interface::as_raw(self),
                hwnd,
                hicon,
                pszdescription.param().abi(),
            )
        }
    }
    pub unsafe fn SetThumbnailTooltip<P1>(&self, hwnd: HWND, psztip: P1) -> windows_core::HRESULT
    where
        P1: windows_core::Param<windows_core::PCWSTR>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).SetThumbnailTooltip)(
                windows_core::Interface::as_raw(self),
                hwnd,
                psztip.param().abi(),
            )
        }
    }
    pub unsafe fn SetThumbnailClip(&self, hwnd: HWND, prcclip: *mut RECT) -> windows_core::HRESULT {
        unsafe {
            (windows_core::Interface::vtable(self).SetThumbnailClip)(
                windows_core::Interface::as_raw(self),
                hwnd,
                prcclip,
            )
        }
    }
}
#[repr(C)]
pub struct ITaskbarList3_Vtbl {
    pub base__: ITaskbarList2_Vtbl,
    pub SetProgressValue: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        HWND,
        ULONGLONG,
        ULONGLONG,
    ) -> windows_core::HRESULT,
    pub SetProgressState:
        unsafe extern "system" fn(*mut core::ffi::c_void, HWND, TBPFLAG) -> windows_core::HRESULT,
    pub RegisterTab:
        unsafe extern "system" fn(*mut core::ffi::c_void, HWND, HWND) -> windows_core::HRESULT,
    pub UnregisterTab:
        unsafe extern "system" fn(*mut core::ffi::c_void, HWND) -> windows_core::HRESULT,
    pub SetTabOrder:
        unsafe extern "system" fn(*mut core::ffi::c_void, HWND, HWND) -> windows_core::HRESULT,
    pub SetTabActive: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        HWND,
        HWND,
        DWORD,
    ) -> windows_core::HRESULT,
    pub ThumbBarAddButtons: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        HWND,
        UINT,
        LPTHUMBBUTTON,
    ) -> windows_core::HRESULT,
    pub ThumbBarUpdateButtons: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        HWND,
        UINT,
        LPTHUMBBUTTON,
    ) -> windows_core::HRESULT,
    pub ThumbBarSetImageList: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        HWND,
        HIMAGELIST,
    ) -> windows_core::HRESULT,
    pub SetOverlayIcon: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        HWND,
        HICON,
        windows_core::PCWSTR,
    ) -> windows_core::HRESULT,
    pub SetThumbnailTooltip: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        HWND,
        windows_core::PCWSTR,
    ) -> windows_core::HRESULT,
    pub SetThumbnailClip:
        unsafe extern "system" fn(*mut core::ffi::c_void, HWND, *mut RECT) -> windows_core::HRESULT,
}
impl windows_core::RuntimeName for ITaskbarList3 {}
windows_core::imp::define_winrt_interface!(
    IToastActivatedEventArgs,
    IToastActivatedEventArgs_Vtbl,
    0xE3BF92F3_C197_436F_8265_0625824F8DAC,
    b"Windows.UI.Notifications.IToastActivatedEventArgs"
);
#[repr(C)]
pub struct IToastActivatedEventArgs_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub Arguments: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IToastNotification,
    IToastNotification_Vtbl,
    0x997E2675_059E_4E60_8B06_1760917C8B80,
    b"Windows.UI.Notifications.IToastNotification"
);
#[repr(C)]
pub struct IToastNotification_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub Content: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    SetExpirationTime: usize,
    ExpirationTime: usize,
    Dismissed: usize,
    RemoveDismissed: usize,
    pub Activated: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut i64,
    ) -> windows_core::HRESULT,
    pub RemoveActivated:
        unsafe extern "system" fn(*mut core::ffi::c_void, i64) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IToastNotification3,
    IToastNotification3_Vtbl,
    0x31E8AED8_8141_4F99_BC0A_C4ED21297D77,
    b"Windows.UI.Notifications.IToastNotification3"
);
#[repr(C)]
pub struct IToastNotification3_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub NotificationMirroring: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut NotificationMirroring,
    ) -> windows_core::HRESULT,
    pub SetNotificationMirroring: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        NotificationMirroring,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IToastNotificationFactory,
    IToastNotificationFactory_Vtbl,
    0x04124B20_82C6_4229_B109_FD9ED4662B53,
    b"Windows.UI.Notifications.IToastNotificationFactory"
);
#[repr(C)]
pub struct IToastNotificationFactory_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub CreateToastNotification: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IToastNotificationManagerStatics,
    IToastNotificationManagerStatics_Vtbl,
    0x50AC103F_D235_4598_BBEF_98FE4D1A3AD4,
    b"Windows.UI.Notifications.IToastNotificationManagerStatics"
);
#[repr(C)]
pub struct IToastNotificationManagerStatics_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub CreateToastNotifier: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub CreateToastNotifierWithId: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub GetTemplateContent: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        ToastTemplateType,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IToastNotificationManagerStatics2,
    IToastNotificationManagerStatics2_Vtbl,
    0x7AB93C52_0E48_4750_BA9D_1A4113981847,
    b"Windows.UI.Notifications.IToastNotificationManagerStatics2"
);
#[repr(C)]
pub struct IToastNotificationManagerStatics2_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
}
windows_core::imp::define_winrt_interface!(
    IToastNotificationManagerStatics4,
    IToastNotificationManagerStatics4_Vtbl,
    0x8F993FD3_E516_45FB_8130_398E93FA52C3,
    b"Windows.UI.Notifications.IToastNotificationManagerStatics4"
);
#[repr(C)]
pub struct IToastNotificationManagerStatics4_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
}
windows_core::imp::define_winrt_interface!(
    IToastNotificationManagerStatics5,
    IToastNotificationManagerStatics5_Vtbl,
    0xD6F5F569_D40D_407C_8989_88CAB42CFD14,
    b"Windows.UI.Notifications.IToastNotificationManagerStatics5"
);
#[repr(C)]
pub struct IToastNotificationManagerStatics5_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
}
windows_core::imp::define_winrt_interface!(
    IToastNotifier,
    IToastNotifier_Vtbl,
    0x75927B93_03F3_41EC_91D3_6E5BAC1B38E7,
    b"Windows.UI.Notifications.IToastNotifier"
);
#[repr(C)]
pub struct IToastNotifier_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub Show: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    Hide: usize,
    pub Setting: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut NotificationSetting,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IUISettings,
    IUISettings_Vtbl,
    0x85361600_1C63_4627_BCB1_3A89E0BC9C55,
    b"Windows.UI.ViewManagement.IUISettings"
);
#[repr(C)]
pub struct IUISettings_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
}
windows_core::imp::define_winrt_interface!(
    IUISettings2,
    IUISettings2_Vtbl,
    0xBAD82401_2721_44F9_BB91_2BB228BE442F,
    b"Windows.UI.ViewManagement.IUISettings2"
);
#[repr(C)]
pub struct IUISettings2_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub TextScaleFactor:
        unsafe extern "system" fn(*mut core::ffi::c_void, *mut f64) -> windows_core::HRESULT,
    pub TextScaleFactorChanged: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut i64,
    ) -> windows_core::HRESULT,
    pub RemoveTextScaleFactorChanged:
        unsafe extern "system" fn(*mut core::ffi::c_void, i64) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IUriEscapeStatics,
    IUriEscapeStatics_Vtbl,
    0xC1D432BA_C824_4452_A7FD_512BC3BBE9A1,
    b"Windows.Foundation.IUriEscapeStatics"
);
#[repr(C)]
pub struct IUriEscapeStatics_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub UnescapeComponent: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub EscapeComponent: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IUriRuntimeClass,
    IUriRuntimeClass_Vtbl,
    0x9E365E57_48B2_4160_956F_C7385120BBFC,
    b"Windows.Foundation.IUriRuntimeClass"
);
#[repr(C)]
pub struct IUriRuntimeClass_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
}
windows_core::imp::define_winrt_interface!(
    IUriRuntimeClassFactory,
    IUriRuntimeClassFactory_Vtbl,
    0x44A9796F_723E_4FDF_A218_033E75B0C084,
    b"Windows.Foundation.IUriRuntimeClassFactory"
);
#[repr(C)]
pub struct IUriRuntimeClassFactory_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub CreateUri: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub CreateWithRelativeUri: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IUser,
    IUser_Vtbl,
    0xDF9A26C6_E746_4BCD_B5D4_120103C4209B,
    b"Windows.System.IUser"
);
#[repr(C)]
pub struct IUser_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
}
windows_core::imp::define_winrt_interface!(
    IUserStatics,
    IUserStatics_Vtbl,
    0x155EB23B_242A_45E0_A2E9_3171FC6A7FDD,
    b"Windows.System.IUserStatics"
);
#[repr(C)]
pub struct IUserStatics_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub CreateWatcher: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    FindAllAsync: usize,
    FindAllAsyncByType: usize,
    FindAllAsyncByTypeAndStatus: usize,
    pub GetFromId: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IUserStatics2,
    IUserStatics2_Vtbl,
    0x74A37E11_2EB5_4487_B0D5_2C6790E013E9,
    b"Windows.System.IUserStatics2"
);
#[repr(C)]
pub struct IUserStatics2_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub GetDefault: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IUserWatcher,
    IUserWatcher_Vtbl,
    0x155EB23B_242A_45E0_A2E9_3171FC6A7FBB,
    b"Windows.System.IUserWatcher"
);
#[repr(C)]
pub struct IUserWatcher_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
}
windows_core::imp::define_winrt_interface!(
    IXmlDocument,
    IXmlDocument_Vtbl,
    0xF7F3A506_1E87_42D6_BCFB_B8C809FA5494,
    b"Windows.Data.Xml.Dom.IXmlDocument"
);
#[repr(C)]
pub struct IXmlDocument_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
}
windows_core::imp::define_winrt_interface!(
    IXmlDocumentIO,
    IXmlDocumentIO_Vtbl,
    0x6CD0E74E_EE65_4489_9EBF_CA43E87BA637,
    b"Windows.Data.Xml.Dom.IXmlDocumentIO"
);
#[repr(C)]
pub struct IXmlDocumentIO_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub LoadXml: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IXmlDocumentStatics,
    IXmlDocumentStatics_Vtbl,
    0x5543D254_D757_4B79_9539_232B18F50BF1,
    b"Windows.Data.Xml.Dom.IXmlDocumentStatics"
);
#[repr(C)]
pub struct IXmlDocumentStatics_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
}
windows_core::imp::define_winrt_interface!(
    IXmlNodeSerializer,
    IXmlNodeSerializer_Vtbl,
    0x5CC5B382_E6DD_4991_ABEF_06D8D2E7BD0C,
    b"Windows.Data.Xml.Dom.IXmlNodeSerializer"
);
windows_core::imp::interface_hierarchy!(
    IXmlNodeSerializer,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl IXmlNodeSerializer {
    pub fn GetXml(&self) -> windows_core::Result<windows_core::HSTRING> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).GetXml)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| core::mem::transmute(result__))
        }
    }
}
impl windows_core::RuntimeName for IXmlNodeSerializer {
    const NAME: &'static str = "Windows.Data.Xml.Dom.IXmlNodeSerializer";
}
#[repr(C)]
pub struct IXmlNodeSerializer_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub GetXml: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
pub const IfOperStatusUp: IF_OPER_STATUS = 1;
pub const KEY_READ: i32 = 131097;
pub const KEY_SET_VALUE: i32 = 2;
pub const KF_FLAG_DEFAULT: KNOWN_FOLDER_FLAG = 0;
pub type KNOWN_FOLDER_FLAG = i32;
#[repr(C)]
#[derive(Clone, Copy)]
pub union LARGE_INTEGER {
    pub Anonymous: LARGE_INTEGER_0,
    pub u: LARGE_INTEGER_1,
    pub QuadPart: LONGLONG,
}
impl Default for LARGE_INTEGER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LARGE_INTEGER_0 {
    pub LowPart: DWORD,
    pub HighPart: LONG,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LARGE_INTEGER_1 {
    pub LowPart: DWORD,
    pub HighPart: LONG,
}
pub type LCTYPE = u32;
pub const LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: i32 = 256;
pub const LOAD_LIBRARY_SEARCH_SYSTEM32: i32 = 2048;
pub const LOCALE_RETURN_GENITIVE_NAMES: i32 = 268435456;
pub const LOCALE_S1159: i32 = 40;
pub const LOCALE_S2359: i32 = 41;
pub const LOCALE_SABBREVDAYNAME1: i32 = 49;
pub const LOCALE_SABBREVMONTHNAME1: i32 = 68;
pub const LOCALE_SDAYNAME1: i32 = 42;
pub const LOCALE_SDECIMAL: i32 = 14;
pub const LOCALE_SGROUPING: i32 = 16;
pub const LOCALE_SLONGDATE: i32 = 32;
pub const LOCALE_SMONTHNAME1: i32 = 56;
pub const LOCALE_SSHORTDATE: i32 = 31;
pub const LOCALE_SSHORTTIME: i32 = 121;
pub const LOCALE_STHOUSAND: i32 = 15;
pub type LONG = i32;
pub type LONGLONG = i64;
pub type LPCVOID = *const core::ffi::c_void;
pub type LPDWORD = *mut u32;
pub type LPFILETIME = *mut FILETIME;
pub type LPPROCESSENTRY32W = *mut PROCESSENTRY32W;
pub type LPSECURITY_ATTRIBUTES = *mut SECURITY_ATTRIBUTES;
pub type LPSOCKADDR = *mut SOCKADDR;
pub type LPSYSTEMTIME = *mut SYSTEMTIME;
pub type LPTHREADENTRY32 = *mut THREADENTRY32;
pub type LPTHUMBBUTTON = *mut THUMBBUTTON;
pub type LPUNKNOWN = windows_core::IUnknown;
pub type LPVOID = *mut core::ffi::c_void;
pub type LSTATUS = i32;
pub const MAX_PATH: i32 = 260;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_IF_ROW2 {
    pub InterfaceLuid: NET_LUID,
    pub InterfaceIndex: NET_IFINDEX,
    pub InterfaceGuid: windows_core::GUID,
    pub Alias: [WCHAR; 257],
    pub Description: [WCHAR; 257],
    pub PhysicalAddressLength: ULONG,
    pub PhysicalAddress: [UCHAR; 32],
    pub PermanentPhysicalAddress: [UCHAR; 32],
    pub Mtu: ULONG,
    pub Type: IFTYPE,
    pub TunnelType: TUNNEL_TYPE,
    pub MediaType: NDIS_MEDIUM,
    pub PhysicalMediumType: NDIS_PHYSICAL_MEDIUM,
    pub AccessType: NET_IF_ACCESS_TYPE,
    pub DirectionType: NET_IF_DIRECTION_TYPE,
    pub InterfaceAndOperStatusFlags: MIB_IF_ROW2_0,
    pub OperStatus: IF_OPER_STATUS,
    pub AdminStatus: NET_IF_ADMIN_STATUS,
    pub MediaConnectState: NET_IF_MEDIA_CONNECT_STATE,
    pub NetworkGuid: NET_IF_NETWORK_GUID,
    pub ConnectionType: NET_IF_CONNECTION_TYPE,
    pub TransmitLinkSpeed: ULONG64,
    pub ReceiveLinkSpeed: ULONG64,
    pub InOctets: ULONG64,
    pub InUcastPkts: ULONG64,
    pub InNUcastPkts: ULONG64,
    pub InDiscards: ULONG64,
    pub InErrors: ULONG64,
    pub InUnknownProtos: ULONG64,
    pub InUcastOctets: ULONG64,
    pub InMulticastOctets: ULONG64,
    pub InBroadcastOctets: ULONG64,
    pub OutOctets: ULONG64,
    pub OutUcastPkts: ULONG64,
    pub OutNUcastPkts: ULONG64,
    pub OutDiscards: ULONG64,
    pub OutErrors: ULONG64,
    pub OutUcastOctets: ULONG64,
    pub OutMulticastOctets: ULONG64,
    pub OutBroadcastOctets: ULONG64,
    pub OutQLen: ULONG64,
}
impl Default for MIB_IF_ROW2 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MIB_IF_ROW2_0 {
    pub _bitfield: u8,
}
impl MIB_IF_ROW2_0 {
    pub fn HardwareInterface(&self) -> BOOLEAN {
        (self._bitfield) & 1
    }
    pub fn set_HardwareInterface(&mut self, value: BOOLEAN) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn FilterInterface(&self) -> BOOLEAN {
        (self._bitfield >> 1) & 1
    }
    pub fn set_FilterInterface(&mut self, value: BOOLEAN) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn ConnectorPresent(&self) -> BOOLEAN {
        (self._bitfield >> 2) & 1
    }
    pub fn set_ConnectorPresent(&mut self, value: BOOLEAN) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn NotAuthenticated(&self) -> BOOLEAN {
        (self._bitfield >> 3) & 1
    }
    pub fn set_NotAuthenticated(&mut self, value: BOOLEAN) {
        self._bitfield = (self._bitfield & !(1 << 3)) | ((value & 1) << 3);
    }
    pub fn NotMediaConnected(&self) -> BOOLEAN {
        (self._bitfield >> 4) & 1
    }
    pub fn set_NotMediaConnected(&mut self, value: BOOLEAN) {
        self._bitfield = (self._bitfield & !(1 << 4)) | ((value & 1) << 4);
    }
    pub fn Paused(&self) -> BOOLEAN {
        (self._bitfield >> 5) & 1
    }
    pub fn set_Paused(&mut self, value: BOOLEAN) {
        self._bitfield = (self._bitfield & !(1 << 5)) | ((value & 1) << 5);
    }
    pub fn LowPower(&self) -> BOOLEAN {
        (self._bitfield >> 6) & 1
    }
    pub fn set_LowPower(&mut self, value: BOOLEAN) {
        self._bitfield = (self._bitfield & !(1 << 6)) | ((value & 1) << 6);
    }
    pub fn EndPointInterface(&self) -> BOOLEAN {
        self._bitfield >> 7
    }
    pub fn set_EndPointInterface(&mut self, value: BOOLEAN) {
        self._bitfield = (self._bitfield & !(1 << 7)) | ((value & 1) << 7);
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_IF_TABLE2 {
    pub NumEntries: ULONG,
    pub Table: [MIB_IF_ROW2; 1],
}
impl Default for MIB_IF_TABLE2 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_IPFORWARD_ROW2 {
    pub InterfaceLuid: NET_LUID,
    pub InterfaceIndex: NET_IFINDEX,
    pub DestinationPrefix: IP_ADDRESS_PREFIX,
    pub NextHop: SOCKADDR_INET,
    pub SitePrefixLength: UCHAR,
    pub ValidLifetime: ULONG,
    pub PreferredLifetime: ULONG,
    pub Metric: ULONG,
    pub Protocol: NL_ROUTE_PROTOCOL,
    pub Loopback: BOOLEAN,
    pub AutoconfigureAddress: BOOLEAN,
    pub Publish: BOOLEAN,
    pub Immortal: BOOLEAN,
    pub Age: ULONG,
    pub Origin: NL_ROUTE_ORIGIN,
}
impl Default for MIB_IPFORWARD_ROW2 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_IPINTERFACE_ROW {
    pub Family: ADDRESS_FAMILY,
    pub InterfaceLuid: NET_LUID,
    pub InterfaceIndex: NET_IFINDEX,
    pub MaxReassemblySize: ULONG,
    pub InterfaceIdentifier: ULONG64,
    pub MinRouterAdvertisementInterval: ULONG,
    pub MaxRouterAdvertisementInterval: ULONG,
    pub AdvertisingEnabled: BOOLEAN,
    pub ForwardingEnabled: BOOLEAN,
    pub WeakHostSend: BOOLEAN,
    pub WeakHostReceive: BOOLEAN,
    pub UseAutomaticMetric: BOOLEAN,
    pub UseNeighborUnreachabilityDetection: BOOLEAN,
    pub ManagedAddressConfigurationSupported: BOOLEAN,
    pub OtherStatefulConfigurationSupported: BOOLEAN,
    pub AdvertiseDefaultRoute: BOOLEAN,
    pub RouterDiscoveryBehavior: NL_ROUTER_DISCOVERY_BEHAVIOR,
    pub DadTransmits: ULONG,
    pub BaseReachableTime: ULONG,
    pub RetransmitTime: ULONG,
    pub PathMtuDiscoveryTimeout: ULONG,
    pub LinkLocalAddressBehavior: NL_LINK_LOCAL_ADDRESS_BEHAVIOR,
    pub LinkLocalAddressTimeout: ULONG,
    pub ZoneIndices: [ULONG; 16],
    pub SitePrefixLength: ULONG,
    pub Metric: ULONG,
    pub NlMtu: ULONG,
    pub Connected: BOOLEAN,
    pub SupportsWakeUpPatterns: BOOLEAN,
    pub SupportsNeighborDiscovery: BOOLEAN,
    pub SupportsRouterDiscovery: BOOLEAN,
    pub ReachableTime: ULONG,
    pub TransmitOffload: NL_INTERFACE_OFFLOAD_ROD,
    pub ReceiveOffload: NL_INTERFACE_OFFLOAD_ROD,
    pub DisableDefaultRoutes: BOOLEAN,
}
impl Default for MIB_IPINTERFACE_ROW {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_IPINTERFACE_TABLE {
    pub NumEntries: ULONG,
    pub Table: [MIB_IPINTERFACE_ROW; 1],
}
impl Default for MIB_IPINTERFACE_TABLE {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_IPNET_ROW2 {
    pub Address: SOCKADDR_INET,
    pub InterfaceIndex: NET_IFINDEX,
    pub InterfaceLuid: NET_LUID,
    pub PhysicalAddress: [UCHAR; 32],
    pub PhysicalAddressLength: ULONG,
    pub State: NL_NEIGHBOR_STATE,
    pub Anonymous: MIB_IPNET_ROW2_0,
    pub ReachabilityTime: MIB_IPNET_ROW2_1,
}
impl Default for MIB_IPNET_ROW2 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union MIB_IPNET_ROW2_0 {
    pub Anonymous: MIB_IPNET_ROW2_0_0,
    pub Flags: UCHAR,
}
impl Default for MIB_IPNET_ROW2_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MIB_IPNET_ROW2_0_0 {
    pub _bitfield: u8,
}
impl MIB_IPNET_ROW2_0_0 {
    pub fn IsRouter(&self) -> BOOLEAN {
        (self._bitfield) & 1
    }
    pub fn set_IsRouter(&mut self, value: BOOLEAN) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn IsUnreachable(&self) -> BOOLEAN {
        (self._bitfield >> 1) & 1
    }
    pub fn set_IsUnreachable(&mut self, value: BOOLEAN) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union MIB_IPNET_ROW2_1 {
    pub LastReachable: ULONG,
    pub LastUnreachable: ULONG,
}
impl Default for MIB_IPNET_ROW2_1 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_IPNET_TABLE2 {
    pub NumEntries: ULONG,
    pub Table: [MIB_IPNET_ROW2; 1],
}
impl Default for MIB_IPNET_TABLE2 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type MIB_NOTIFICATION_TYPE = i32;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MIB_UDP6ROW_OWNER_PID {
    pub ucLocalAddr: [UCHAR; 16],
    pub dwLocalScopeId: DWORD,
    pub dwLocalPort: DWORD,
    pub dwOwningPid: DWORD,
}
impl Default for MIB_UDP6ROW_OWNER_PID {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MIB_UDP6TABLE_OWNER_PID {
    pub dwNumEntries: DWORD,
    pub table: [MIB_UDP6ROW_OWNER_PID; 1],
}
impl Default for MIB_UDP6TABLE_OWNER_PID {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MIB_UDPROW_OWNER_PID {
    pub dwLocalAddr: DWORD,
    pub dwLocalPort: DWORD,
    pub dwOwningPid: DWORD,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MIB_UDPTABLE_OWNER_PID {
    pub dwNumEntries: DWORD,
    pub table: [MIB_UDPROW_OWNER_PID; 1],
}
impl Default for MIB_UDPTABLE_OWNER_PID {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MIB_UNICASTIPADDRESS_ROW {
    pub Address: SOCKADDR_INET,
    pub InterfaceLuid: NET_LUID,
    pub InterfaceIndex: NET_IFINDEX,
    pub PrefixOrigin: NL_PREFIX_ORIGIN,
    pub SuffixOrigin: NL_SUFFIX_ORIGIN,
    pub ValidLifetime: ULONG,
    pub PreferredLifetime: ULONG,
    pub OnLinkPrefixLength: UINT8,
    pub SkipAsSource: BOOLEAN,
    pub DadState: NL_DAD_STATE,
    pub ScopeId: SCOPE_ID,
    pub CreationTimeStamp: LARGE_INTEGER,
}
impl Default for MIB_UNICASTIPADDRESS_ROW {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const MibAddInstance: MIB_NOTIFICATION_TYPE = 1;
pub const MibDeleteInstance: MIB_NOTIFICATION_TYPE = 2;
pub const MibInitialNotification: MIB_NOTIFICATION_TYPE = 3;
pub const MibParameterNotification: MIB_NOTIFICATION_TYPE = 0;
pub type NDIS_MEDIUM = i32;
pub type NDIS_PHYSICAL_MEDIUM = i32;
pub type NET_IFINDEX = u32;
pub type NET_IF_ACCESS_TYPE = i32;
pub type NET_IF_ADMIN_STATUS = i32;
pub type NET_IF_COMPARTMENT_ID = u32;
pub type NET_IF_CONNECTION_TYPE = i32;
pub type NET_IF_DIRECTION_TYPE = i32;
pub type NET_IF_MEDIA_CONNECT_STATE = i32;
pub type NET_IF_NETWORK_GUID = windows_core::GUID;
pub type NET_LUID = NET_LUID_LH;
#[repr(C)]
#[derive(Clone, Copy)]
pub union NET_LUID_LH {
    pub Value: ULONG64,
    pub Info: NET_LUID_LH_0,
}
impl Default for NET_LUID_LH {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NET_LUID_LH_0 {
    pub _bitfield: u64,
}
impl NET_LUID_LH_0 {
    pub fn Reserved(&self) -> ULONG64 {
        (self._bitfield) & 16777215
    }
    pub fn set_Reserved(&mut self, value: ULONG64) {
        self._bitfield = (self._bitfield & !16777215) | (value & 16777215);
    }
    pub fn NetLuidIndex(&self) -> ULONG64 {
        (self._bitfield >> 24) & 16777215
    }
    pub fn set_NetLuidIndex(&mut self, value: ULONG64) {
        self._bitfield = (self._bitfield & !(16777215 << 24)) | ((value & 16777215) << 24);
    }
    pub fn IfType(&self) -> ULONG64 {
        self._bitfield >> 48
    }
    pub fn set_IfType(&mut self, value: ULONG64) {
        self._bitfield = (self._bitfield & !(65535 << 48)) | ((value & 65535) << 48);
    }
}
pub type NL_DAD_STATE = i32;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NL_INTERFACE_OFFLOAD_ROD {
    pub _bitfield: u8,
}
impl NL_INTERFACE_OFFLOAD_ROD {
    pub fn NlChecksumSupported(&self) -> BOOLEAN {
        (self._bitfield) & 1
    }
    pub fn set_NlChecksumSupported(&mut self, value: BOOLEAN) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn NlOptionsSupported(&self) -> BOOLEAN {
        (self._bitfield >> 1) & 1
    }
    pub fn set_NlOptionsSupported(&mut self, value: BOOLEAN) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn TlDatagramChecksumSupported(&self) -> BOOLEAN {
        (self._bitfield >> 2) & 1
    }
    pub fn set_TlDatagramChecksumSupported(&mut self, value: BOOLEAN) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn TlStreamChecksumSupported(&self) -> BOOLEAN {
        (self._bitfield >> 3) & 1
    }
    pub fn set_TlStreamChecksumSupported(&mut self, value: BOOLEAN) {
        self._bitfield = (self._bitfield & !(1 << 3)) | ((value & 1) << 3);
    }
    pub fn TlStreamOptionsSupported(&self) -> BOOLEAN {
        (self._bitfield >> 4) & 1
    }
    pub fn set_TlStreamOptionsSupported(&mut self, value: BOOLEAN) {
        self._bitfield = (self._bitfield & !(1 << 4)) | ((value & 1) << 4);
    }
    pub fn FastPathCompatible(&self) -> BOOLEAN {
        (self._bitfield >> 5) & 1
    }
    pub fn set_FastPathCompatible(&mut self, value: BOOLEAN) {
        self._bitfield = (self._bitfield & !(1 << 5)) | ((value & 1) << 5);
    }
    pub fn TlLargeSendOffloadSupported(&self) -> BOOLEAN {
        (self._bitfield >> 6) & 1
    }
    pub fn set_TlLargeSendOffloadSupported(&mut self, value: BOOLEAN) {
        self._bitfield = (self._bitfield & !(1 << 6)) | ((value & 1) << 6);
    }
    pub fn TlGiantSendOffloadSupported(&self) -> BOOLEAN {
        self._bitfield >> 7
    }
    pub fn set_TlGiantSendOffloadSupported(&mut self, value: BOOLEAN) {
        self._bitfield = (self._bitfield & !(1 << 7)) | ((value & 1) << 7);
    }
}
pub type NL_LINK_LOCAL_ADDRESS_BEHAVIOR = i32;
pub type NL_NEIGHBOR_STATE = i32;
pub type NL_NETWORK_CONNECTIVITY_COST_HINT = i32;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NL_NETWORK_CONNECTIVITY_HINT {
    pub ConnectivityLevel: NL_NETWORK_CONNECTIVITY_LEVEL_HINT,
    pub ConnectivityCost: NL_NETWORK_CONNECTIVITY_COST_HINT,
    pub ApproachingDataLimit: BOOLEAN,
    pub OverDataLimit: BOOLEAN,
    pub Roaming: BOOLEAN,
}
pub type NL_NETWORK_CONNECTIVITY_LEVEL_HINT = i32;
pub type NL_PREFIX_ORIGIN = i32;
pub type NL_ROUTER_DISCOVERY_BEHAVIOR = i32;
pub type NL_ROUTE_ORIGIN = i32;
pub type NL_ROUTE_PROTOCOL = i32;
pub type NL_SUFFIX_ORIGIN = i32;
pub const NO_ERROR: i32 = 0;
pub const NdisPhysicalMedium802_3: NDIS_PHYSICAL_MEDIUM = 14;
pub const NdisPhysicalMediumNative802_11: NDIS_PHYSICAL_MEDIUM = 9;
pub const NdisPhysicalMediumWirelessLan: NDIS_PHYSICAL_MEDIUM = 1;
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkAdapter(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    NetworkAdapter,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl NetworkAdapter {
    pub fn NetworkAdapterId(&self) -> windows_core::Result<windows_core::GUID> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).NetworkAdapterId)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| result__)
        }
    }
}
impl windows_core::RuntimeType for NetworkAdapter {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, INetworkAdapter>();
}
unsafe impl windows_core::Interface for NetworkAdapter {
    type Vtable = <INetworkAdapter as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID = <INetworkAdapter as windows_core::Interface>::IID;
    const INSPECTABLE: bool = true;
}
impl windows_core::RuntimeName for NetworkAdapter {
    const NAME: &'static str = "Windows.Networking.Connectivity.NetworkAdapter";
}
unsafe impl Send for NetworkAdapter {}
unsafe impl Sync for NetworkAdapter {}
pub const NetworkConnectivityLevelHintConstrainedInternetAccess:
    NL_NETWORK_CONNECTIVITY_LEVEL_HINT = 4;
pub const NetworkConnectivityLevelHintHidden: NL_NETWORK_CONNECTIVITY_LEVEL_HINT = 5;
pub const NetworkConnectivityLevelHintInternetAccess: NL_NETWORK_CONNECTIVITY_LEVEL_HINT = 3;
pub const NetworkConnectivityLevelHintLocalAccess: NL_NETWORK_CONNECTIVITY_LEVEL_HINT = 2;
pub const NetworkConnectivityLevelHintNone: NL_NETWORK_CONNECTIVITY_LEVEL_HINT = 1;
pub const NetworkConnectivityLevelHintUnknown: NL_NETWORK_CONNECTIVITY_LEVEL_HINT = 0;
pub struct NetworkInformation;
impl NetworkInformation {
    pub fn GetInternetConnectionProfile() -> windows_core::Result<ConnectionProfile> {
        Self::INetworkInformationStatics(|this| unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(this).GetInternetConnectionProfile)(
                windows_core::Interface::as_raw(this),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        })
    }
    fn INetworkInformationStatics<
        R,
        F: FnOnce(&INetworkInformationStatics) -> windows_core::Result<R>,
    >(
        callback: F,
    ) -> windows_core::Result<R> {
        static SHARED: windows_core::imp::FactoryCache<
            NetworkInformation,
            INetworkInformationStatics,
        > = windows_core::imp::FactoryCache::new();
        SHARED.call(callback)
    }
}
impl windows_core::RuntimeName for NetworkInformation {
    const NAME: &'static str = "Windows.Networking.Connectivity.NetworkInformation";
}
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkOperatorTetheringClient(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    NetworkOperatorTetheringClient,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl NetworkOperatorTetheringClient {
    pub fn MacAddress(&self) -> windows_core::Result<windows_core::HSTRING> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).MacAddress)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| core::mem::transmute(result__))
        }
    }
    pub fn HostNames(&self) -> windows_core::Result<windows_collections::IVectorView<HostName>> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).HostNames)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
}
impl windows_core::RuntimeType for NetworkOperatorTetheringClient {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, INetworkOperatorTetheringClient>();
}
unsafe impl windows_core::Interface for NetworkOperatorTetheringClient {
    type Vtable = <INetworkOperatorTetheringClient as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID =
        <INetworkOperatorTetheringClient as windows_core::Interface>::IID;
    const INSPECTABLE: bool = true;
}
impl windows_core::RuntimeName for NetworkOperatorTetheringClient {
    const NAME: &'static str = "Windows.Networking.NetworkOperators.NetworkOperatorTetheringClient";
}
unsafe impl Send for NetworkOperatorTetheringClient {}
unsafe impl Sync for NetworkOperatorTetheringClient {}
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkOperatorTetheringManager(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    NetworkOperatorTetheringManager,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl NetworkOperatorTetheringManager {
    pub fn GetTetheringClients(
        &self,
    ) -> windows_core::Result<windows_collections::IVectorView<NetworkOperatorTetheringClient>>
    {
        let this = &windows_core::Interface::cast::<INetworkOperatorTetheringClientManager>(self)?;
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(this).GetTetheringClients)(
                windows_core::Interface::as_raw(this),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
    pub fn TetheringOperationalState(&self) -> windows_core::Result<TetheringOperationalState> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).TetheringOperationalState)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| result__)
        }
    }
    pub fn GetTetheringCapabilityFromConnectionProfile<P0>(
        profile: P0,
    ) -> windows_core::Result<TetheringCapability>
    where
        P0: windows_core::Param<ConnectionProfile>,
    {
        Self::INetworkOperatorTetheringManagerStatics2(|this| unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(this).GetTetheringCapabilityFromConnectionProfile)(
                windows_core::Interface::as_raw(this),
                profile.param().abi(),
                &mut result__,
            )
            .map(|| result__)
        })
    }
    pub fn CreateFromConnectionProfile<P0>(profile: P0) -> windows_core::Result<Self>
    where
        P0: windows_core::Param<ConnectionProfile>,
    {
        Self::INetworkOperatorTetheringManagerStatics2(|this| unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(this).CreateFromConnectionProfile)(
                windows_core::Interface::as_raw(this),
                profile.param().abi(),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        })
    }
    pub fn IsNoConnectionsTimeoutEnabled() -> windows_core::Result<bool> {
        Self::INetworkOperatorTetheringManagerStatics4(|this| unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(this).IsNoConnectionsTimeoutEnabled)(
                windows_core::Interface::as_raw(this),
                &mut result__,
            )
            .map(|| result__)
        })
    }
    fn INetworkOperatorTetheringManagerStatics2<
        R,
        F: FnOnce(&INetworkOperatorTetheringManagerStatics2) -> windows_core::Result<R>,
    >(
        callback: F,
    ) -> windows_core::Result<R> {
        static SHARED: windows_core::imp::FactoryCache<
            NetworkOperatorTetheringManager,
            INetworkOperatorTetheringManagerStatics2,
        > = windows_core::imp::FactoryCache::new();
        SHARED.call(callback)
    }
    fn INetworkOperatorTetheringManagerStatics4<
        R,
        F: FnOnce(&INetworkOperatorTetheringManagerStatics4) -> windows_core::Result<R>,
    >(
        callback: F,
    ) -> windows_core::Result<R> {
        static SHARED: windows_core::imp::FactoryCache<
            NetworkOperatorTetheringManager,
            INetworkOperatorTetheringManagerStatics4,
        > = windows_core::imp::FactoryCache::new();
        SHARED.call(callback)
    }
}
impl windows_core::RuntimeType for NetworkOperatorTetheringManager {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, INetworkOperatorTetheringManager>();
}
unsafe impl windows_core::Interface for NetworkOperatorTetheringManager {
    type Vtable = <INetworkOperatorTetheringManager as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID =
        <INetworkOperatorTetheringManager as windows_core::Interface>::IID;
    const INSPECTABLE: bool = true;
}
impl windows_core::RuntimeName for NetworkOperatorTetheringManager {
    const NAME: &'static str =
        "Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager";
}
pub const NlnsDelay: NL_NEIGHBOR_STATE = 3;
pub const NlnsIncomplete: NL_NEIGHBOR_STATE = 1;
pub const NlnsMaximum: NL_NEIGHBOR_STATE = 7;
pub const NlnsPermanent: NL_NEIGHBOR_STATE = 6;
pub const NlnsProbe: NL_NEIGHBOR_STATE = 2;
pub const NlnsReachable: NL_NEIGHBOR_STATE = 5;
pub const NlnsStale: NL_NEIGHBOR_STATE = 4;
pub const NlnsUnreachable: NL_NEIGHBOR_STATE = 0;
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NotificationMirroring(pub i32);
impl NotificationMirroring {
    pub const Allowed: Self = Self(0);
    pub const Disabled: Self = Self(1);
}
impl windows_core::imp::TypeKind for NotificationMirroring {
    type TypeKind = windows_core::imp::CopyType;
}
impl windows_core::RuntimeType for NotificationMirroring {
    const SIGNATURE: windows_core::imp::ConstBuffer = windows_core::imp::ConstBuffer::from_slice(
        b"enum(Windows.UI.Notifications.NotificationMirroring;i4)",
    );
    const NAME: windows_core::imp::ConstBuffer = windows_core::imp::ConstBuffer::from_slice(
        b"Windows.UI.Notifications.NotificationMirroring",
    );
}
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NotificationSetting(pub i32);
impl NotificationSetting {
    pub const Enabled: Self = Self(0);
    pub const DisabledForApplication: Self = Self(1);
    pub const DisabledForUser: Self = Self(2);
    pub const DisabledByGroupPolicy: Self = Self(3);
    pub const DisabledByManifest: Self = Self(4);
}
impl windows_core::imp::TypeKind for NotificationSetting {
    type TypeKind = windows_core::imp::CopyType;
}
impl windows_core::RuntimeType for NotificationSetting {
    const SIGNATURE: windows_core::imp::ConstBuffer = windows_core::imp::ConstBuffer::from_slice(
        b"enum(Windows.UI.Notifications.NotificationSetting;i4)",
    );
    const NAME: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::from_slice(b"Windows.UI.Notifications.NotificationSetting");
}
pub type PBYTE = *mut u8;
pub type PCHAR = *mut i8;
pub type PCONSOLE_SCREEN_BUFFER_INFO = *mut CONSOLE_SCREEN_BUFFER_INFO;
pub type PDNS_RECORD = *mut DNS_RECORDA;
pub type PDWORD = *mut u32;
pub type PHANDLE = *mut *mut core::ffi::c_void;
pub type PHANDLER_ROUTINE =
    Option<unsafe extern "system" fn(ctrltype: DWORD) -> windows_core::BOOL>;
pub type PHKEY = *mut *mut HKEY__;
pub type PICONINFO = *mut ICONINFO;
pub type PIP_ADAPTER_ADDRESSES = *mut IP_ADAPTER_ADDRESSES_LH;
pub type PIP_ADAPTER_ANYCAST_ADDRESS_XP = *mut IP_ADAPTER_ANYCAST_ADDRESS_XP;
pub type PIP_ADAPTER_DNS_SERVER_ADDRESS_XP = *mut IP_ADAPTER_DNS_SERVER_ADDRESS_XP;
pub type PIP_ADAPTER_DNS_SUFFIX = *mut IP_ADAPTER_DNS_SUFFIX;
pub type PIP_ADAPTER_GATEWAY_ADDRESS_LH = *mut IP_ADAPTER_GATEWAY_ADDRESS_LH;
pub type PIP_ADAPTER_MULTICAST_ADDRESS_XP = *mut IP_ADAPTER_MULTICAST_ADDRESS_XP;
pub type PIP_ADAPTER_PREFIX_XP = *mut IP_ADAPTER_PREFIX_XP;
pub type PIP_ADAPTER_UNICAST_ADDRESS_LH = *mut IP_ADAPTER_UNICAST_ADDRESS_LH;
pub type PIP_ADAPTER_WINS_SERVER_ADDRESS_LH = *mut IP_ADAPTER_WINS_SERVER_ADDRESS_LH;
pub type PIP_OPTION_INFORMATION = *mut IP_OPTION_INFORMATION;
pub type PMIB_IF_TABLE2 = *mut MIB_IF_TABLE2;
pub type PMIB_IPFORWARD_ROW2 = *mut MIB_IPFORWARD_ROW2;
pub type PMIB_IPINTERFACE_TABLE = *mut MIB_IPINTERFACE_TABLE;
pub type PMIB_IPNET_TABLE2 = *mut MIB_IPNET_TABLE2;
pub type PMIB_UNICASTIPADDRESS_ROW = *mut MIB_UNICASTIPADDRESS_ROW;
pub type PNETWORK_CONNECTIVITY_HINT_CHANGE_CALLBACK = Option<
    unsafe extern "system" fn(callercontext: PVOID, connectivityhint: NL_NETWORK_CONNECTIVITY_HINT),
>;
pub type PPROCESS_MEMORY_COUNTERS = *mut PROCESS_MEMORY_COUNTERS;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PROCESSENTRY32W {
    pub dwSize: DWORD,
    pub cntUsage: DWORD,
    pub th32ProcessID: DWORD,
    pub th32DefaultHeapID: ULONG_PTR,
    pub th32ModuleID: DWORD,
    pub cntThreads: DWORD,
    pub th32ParentProcessID: DWORD,
    pub pcPriClassBase: LONG,
    pub dwFlags: DWORD,
    pub szExeFile: [WCHAR; 260],
}
impl Default for PROCESSENTRY32W {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PROCESS_MEMORY_COUNTERS {
    pub cb: DWORD,
    pub PageFaultCount: DWORD,
    pub PeakWorkingSetSize: SIZE_T,
    pub WorkingSetSize: SIZE_T,
    pub QuotaPeakPagedPoolUsage: SIZE_T,
    pub QuotaPagedPoolUsage: SIZE_T,
    pub QuotaPeakNonPagedPoolUsage: SIZE_T,
    pub QuotaNonPagedPoolUsage: SIZE_T,
    pub PagefileUsage: SIZE_T,
    pub PeakPagefileUsage: SIZE_T,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PROCESS_MEMORY_COUNTERS_EX {
    pub cb: DWORD,
    pub PageFaultCount: DWORD,
    pub PeakWorkingSetSize: SIZE_T,
    pub WorkingSetSize: SIZE_T,
    pub QuotaPeakPagedPoolUsage: SIZE_T,
    pub QuotaPagedPoolUsage: SIZE_T,
    pub QuotaPeakNonPagedPoolUsage: SIZE_T,
    pub QuotaNonPagedPoolUsage: SIZE_T,
    pub PagefileUsage: SIZE_T,
    pub PeakPagefileUsage: SIZE_T,
    pub PrivateUsage: SIZE_T,
}
pub const PROCESS_QUERY_LIMITED_INFORMATION: i32 = 4096;
pub type PUCHAR = *mut u8;
pub type PUINT = *mut u32;
pub type PULONG = *mut u32;
pub type PULONG64 = *mut u64;
pub type PUNICAST_IPADDRESS_CHANGE_CALLBACK = Option<
    unsafe extern "system" fn(
        callercontext: PVOID,
        row: PMIB_UNICASTIPADDRESS_ROW,
        notificationtype: MIB_NOTIFICATION_TYPE,
    ),
>;
pub type PVOID = *mut core::ffi::c_void;
pub type PWCHAR = *mut u16;
pub type PWLAN_OPCODE_VALUE_TYPE = *mut WLAN_OPCODE_VALUE_TYPE;
pub type QWORD = u64;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RECT {
    pub left: LONG,
    pub top: LONG,
    pub right: LONG,
    pub bottom: LONG,
}
pub type REGSAM = u32;
pub const REG_OPTION_NON_VOLATILE: i32 = 0;
pub const REG_SZ: u32 = 1;
pub const RRF_RT_REG_DWORD: i32 = 16;
pub const RRF_RT_REG_EXPAND_SZ: i32 = 4;
pub const RRF_RT_REG_SZ: i32 = 2;
pub const RT_MANIFEST: windows_core::PCSTR = windows_core::PCSTR(24 as _);
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SCOPE_ID {
    pub Anonymous: SCOPE_ID_0,
}
impl Default for SCOPE_ID {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union SCOPE_ID_0 {
    pub Anonymous: SCOPE_ID_0_0,
    pub Value: ULONG,
}
impl Default for SCOPE_ID_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SCOPE_ID_0_0 {
    pub _bitfield: u32,
}
impl SCOPE_ID_0_0 {
    pub fn Zone(&self) -> ULONG {
        (self._bitfield) & 268435455
    }
    pub fn set_Zone(&mut self, value: ULONG) {
        self._bitfield = (self._bitfield & !268435455) | (value & 268435455);
    }
    pub fn Level(&self) -> ULONG {
        self._bitfield >> 28
    }
    pub fn set_Level(&mut self, value: ULONG) {
        self._bitfield = (self._bitfield & !(15 << 28)) | ((value & 15) << 28);
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SECURITY_ATTRIBUTES {
    pub nLength: DWORD,
    pub lpSecurityDescriptor: LPVOID,
    pub bInheritHandle: windows_core::BOOL,
}
impl Default for SECURITY_ATTRIBUTES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type SHORT = i16;
pub type SIZE_T = usize;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SMALL_RECT {
    pub Left: SHORT,
    pub Top: SHORT,
    pub Right: SHORT,
    pub Bottom: SHORT,
}
pub const SND_ASYNC: i32 = 1;
pub const SND_MEMORY: i32 = 4;
pub const SND_NODEFAULT: i32 = 2;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SOCKADDR {
    pub sa_family: ADDRESS_FAMILY,
    pub sa_data: [CHAR; 14],
}
impl Default for SOCKADDR {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SOCKADDR_IN {
    pub sin_family: ADDRESS_FAMILY,
    pub sin_port: USHORT,
    pub sin_addr: IN_ADDR,
    pub sin_zero: [CHAR; 8],
}
impl Default for SOCKADDR_IN {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type SOCKADDR_IN6 = SOCKADDR_IN6_LH;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SOCKADDR_IN6_LH {
    pub sin6_family: ADDRESS_FAMILY,
    pub sin6_port: USHORT,
    pub sin6_flowinfo: ULONG,
    pub sin6_addr: IN6_ADDR,
    pub Anonymous: SOCKADDR_IN6_LH_0,
}
impl Default for SOCKADDR_IN6_LH {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union SOCKADDR_IN6_LH_0 {
    pub sin6_scope_id: ULONG,
    pub sin6_scope_struct: SCOPE_ID,
}
impl Default for SOCKADDR_IN6_LH_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union SOCKADDR_INET {
    pub Ipv4: SOCKADDR_IN,
    pub Ipv6: SOCKADDR_IN6,
    pub si_family: ADDRESS_FAMILY,
}
impl Default for SOCKADDR_INET {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SOCKET_ADDRESS {
    pub lpSockaddr: LPSOCKADDR,
    pub iSockaddrLength: INT,
}
impl Default for SOCKET_ADDRESS {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const SPI_GETCLIENTAREAANIMATION: i32 = 4162;
pub const STD_OUTPUT_HANDLE: DWORD = 4294967285;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SYSTEMTIME {
    pub wYear: WORD,
    pub wMonth: WORD,
    pub wDayOfWeek: WORD,
    pub wDay: WORD,
    pub wHour: WORD,
    pub wMinute: WORD,
    pub wSecond: WORD,
    pub wMilliseconds: WORD,
}
pub type TBPFLAG = i32;
pub const TH32CS_SNAPPROCESS: i32 = 2;
pub const TH32CS_SNAPTHREAD: i32 = 4;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct THREADENTRY32 {
    pub dwSize: DWORD,
    pub cntUsage: DWORD,
    pub th32ThreadID: DWORD,
    pub th32OwnerProcessID: DWORD,
    pub tpBasePri: LONG,
    pub tpDeltaPri: LONG,
    pub dwFlags: DWORD,
}
pub const THREAD_QUERY_LIMITED_INFORMATION: i32 = 2048;
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct THUMBBUTTON {
    pub dwMask: THUMBBUTTONMASK,
    pub iId: UINT,
    pub iBitmap: UINT,
    pub hIcon: HICON,
    pub szTip: [WCHAR; 260],
    pub dwFlags: THUMBBUTTONFLAGS,
}
impl Default for THUMBBUTTON {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type THUMBBUTTONFLAGS = i32;
pub type THUMBBUTTONMASK = i32;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TIME_ZONE_INFORMATION {
    pub Bias: LONG,
    pub StandardName: [WCHAR; 32],
    pub StandardDate: SYSTEMTIME,
    pub StandardBias: LONG,
    pub DaylightName: [WCHAR; 32],
    pub DaylightDate: SYSTEMTIME,
    pub DaylightBias: LONG,
}
impl Default for TIME_ZONE_INFORMATION {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type TUNNEL_TYPE = i32;
pub const TaskbarList: windows_core::GUID =
    windows_core::GUID::from_u128(0x56FDF344_FD6D_11D0_958A_006097C9A090);
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TetheringCapability(pub i32);
impl TetheringCapability {
    pub const Enabled: Self = Self(0);
    pub const DisabledByGroupPolicy: Self = Self(1);
    pub const DisabledByHardwareLimitation: Self = Self(2);
    pub const DisabledByOperator: Self = Self(3);
    pub const DisabledBySku: Self = Self(4);
    pub const DisabledByRequiredAppNotInstalled: Self = Self(5);
    pub const DisabledDueToUnknownCause: Self = Self(6);
    pub const DisabledBySystemCapability: Self = Self(7);
}
impl windows_core::imp::TypeKind for TetheringCapability {
    type TypeKind = windows_core::imp::CopyType;
}
impl windows_core::RuntimeType for TetheringCapability {
    const SIGNATURE: windows_core::imp::ConstBuffer = windows_core::imp::ConstBuffer::from_slice(
        b"enum(Windows.Networking.NetworkOperators.TetheringCapability;i4)",
    );
    const NAME: windows_core::imp::ConstBuffer = windows_core::imp::ConstBuffer::from_slice(
        b"Windows.Networking.NetworkOperators.TetheringCapability",
    );
}
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TetheringOperationalState(pub i32);
impl TetheringOperationalState {
    pub const Unknown: Self = Self(0);
    pub const On: Self = Self(1);
    pub const Off: Self = Self(2);
    pub const InTransition: Self = Self(3);
}
impl windows_core::imp::TypeKind for TetheringOperationalState {
    type TypeKind = windows_core::imp::CopyType;
}
impl windows_core::RuntimeType for TetheringOperationalState {
    const SIGNATURE: windows_core::imp::ConstBuffer = windows_core::imp::ConstBuffer::from_slice(
        b"enum(Windows.Networking.NetworkOperators.TetheringOperationalState;i4)",
    );
    const NAME: windows_core::imp::ConstBuffer = windows_core::imp::ConstBuffer::from_slice(
        b"Windows.Networking.NetworkOperators.TetheringOperationalState",
    );
}
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ToastActivatedEventArgs(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    ToastActivatedEventArgs,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl ToastActivatedEventArgs {
    pub fn Arguments(&self) -> windows_core::Result<windows_core::HSTRING> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).Arguments)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| core::mem::transmute(result__))
        }
    }
}
impl windows_core::RuntimeType for ToastActivatedEventArgs {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, IToastActivatedEventArgs>();
}
unsafe impl windows_core::Interface for ToastActivatedEventArgs {
    type Vtable = <IToastActivatedEventArgs as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID = <IToastActivatedEventArgs as windows_core::Interface>::IID;
    const INSPECTABLE: bool = true;
}
impl windows_core::RuntimeName for ToastActivatedEventArgs {
    const NAME: &'static str = "Windows.UI.Notifications.ToastActivatedEventArgs";
}
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ToastNotification(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    ToastNotification,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl ToastNotification {
    pub fn Content(&self) -> windows_core::Result<XmlDocument> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).Content)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
    pub fn Activated<F>(&self, handler: F) -> windows_core::Result<windows_core::EventRevoker>
    where
        F: Fn(windows_core::Ref<Self>, windows_core::Ref<windows_core::IInspectable>)
            + Send
            + Sync
            + 'static,
    {
        let handler = <TypedEventHandler<Self, windows_core::IInspectable>>::new(move |a0, a1| {
            handler(a0, a1);
            Ok(())
        });
        unsafe {
            let mut result__ = core::mem::zeroed();
            let token__ = (windows_core::Interface::vtable(self).Activated)(
                windows_core::Interface::as_raw(self),
                windows_core::Interface::as_raw(&handler),
                &mut result__,
            )
            .map(|| result__)?;
            Ok(windows_core::EventRevoker::new(
                self.clone(),
                token__,
                windows_core::Interface::vtable(self).RemoveActivated,
            ))
        }
    }
    pub fn NotificationMirroring(&self) -> windows_core::Result<NotificationMirroring> {
        let this = &windows_core::Interface::cast::<IToastNotification3>(self)?;
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(this).NotificationMirroring)(
                windows_core::Interface::as_raw(this),
                &mut result__,
            )
            .map(|| result__)
        }
    }
    pub fn SetNotificationMirroring(
        &self,
        value: NotificationMirroring,
    ) -> windows_core::Result<()> {
        let this = &windows_core::Interface::cast::<IToastNotification3>(self)?;
        unsafe {
            (windows_core::Interface::vtable(this).SetNotificationMirroring)(
                windows_core::Interface::as_raw(this),
                value,
            )
            .ok()
        }
    }
    pub fn CreateToastNotification<P0>(content: P0) -> windows_core::Result<Self>
    where
        P0: windows_core::Param<XmlDocument>,
    {
        Self::IToastNotificationFactory(|this| unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(this).CreateToastNotification)(
                windows_core::Interface::as_raw(this),
                content.param().abi(),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        })
    }
    fn IToastNotificationFactory<
        R,
        F: FnOnce(&IToastNotificationFactory) -> windows_core::Result<R>,
    >(
        callback: F,
    ) -> windows_core::Result<R> {
        static SHARED: windows_core::imp::FactoryCache<
            ToastNotification,
            IToastNotificationFactory,
        > = windows_core::imp::FactoryCache::new();
        SHARED.call(callback)
    }
}
impl windows_core::RuntimeType for ToastNotification {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, IToastNotification>();
}
unsafe impl windows_core::Interface for ToastNotification {
    type Vtable = <IToastNotification as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID = <IToastNotification as windows_core::Interface>::IID;
    const INSPECTABLE: bool = true;
}
impl windows_core::RuntimeName for ToastNotification {
    const NAME: &'static str = "Windows.UI.Notifications.ToastNotification";
}
unsafe impl Send for ToastNotification {}
unsafe impl Sync for ToastNotification {}
pub struct ToastNotificationManager;
impl ToastNotificationManager {
    pub fn CreateToastNotifierWithId(
        applicationid: &windows_core::HSTRING,
    ) -> windows_core::Result<ToastNotifier> {
        Self::IToastNotificationManagerStatics(|this| unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(this).CreateToastNotifierWithId)(
                windows_core::Interface::as_raw(this),
                core::mem::transmute_copy(applicationid),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        })
    }
    fn IToastNotificationManagerStatics<
        R,
        F: FnOnce(&IToastNotificationManagerStatics) -> windows_core::Result<R>,
    >(
        callback: F,
    ) -> windows_core::Result<R> {
        static SHARED: windows_core::imp::FactoryCache<
            ToastNotificationManager,
            IToastNotificationManagerStatics,
        > = windows_core::imp::FactoryCache::new();
        SHARED.call(callback)
    }
}
impl windows_core::RuntimeName for ToastNotificationManager {
    const NAME: &'static str = "Windows.UI.Notifications.ToastNotificationManager";
}
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ToastNotifier(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    ToastNotifier,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl ToastNotifier {
    pub fn Show<P0>(&self, notification: P0) -> windows_core::Result<()>
    where
        P0: windows_core::Param<ToastNotification>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).Show)(
                windows_core::Interface::as_raw(self),
                notification.param().abi(),
            )
            .ok()
        }
    }
    pub fn Setting(&self) -> windows_core::Result<NotificationSetting> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).Setting)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| result__)
        }
    }
}
impl windows_core::RuntimeType for ToastNotifier {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, IToastNotifier>();
}
unsafe impl windows_core::Interface for ToastNotifier {
    type Vtable = <IToastNotifier as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID = <IToastNotifier as windows_core::Interface>::IID;
    const INSPECTABLE: bool = true;
}
impl windows_core::RuntimeName for ToastNotifier {
    const NAME: &'static str = "Windows.UI.Notifications.ToastNotifier";
}
unsafe impl Send for ToastNotifier {}
unsafe impl Sync for ToastNotifier {}
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ToastTemplateType(pub i32);
impl ToastTemplateType {
    pub const ToastImageAndText01: Self = Self(0);
    pub const ToastImageAndText02: Self = Self(1);
    pub const ToastImageAndText03: Self = Self(2);
    pub const ToastImageAndText04: Self = Self(3);
    pub const ToastText01: Self = Self(4);
    pub const ToastText02: Self = Self(5);
    pub const ToastText03: Self = Self(6);
    pub const ToastText04: Self = Self(7);
}
impl windows_core::imp::TypeKind for ToastTemplateType {
    type TypeKind = windows_core::imp::CopyType;
}
impl windows_core::RuntimeType for ToastTemplateType {
    const SIGNATURE: windows_core::imp::ConstBuffer = windows_core::imp::ConstBuffer::from_slice(
        b"enum(Windows.UI.Notifications.ToastTemplateType;i4)",
    );
    const NAME: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::from_slice(b"Windows.UI.Notifications.ToastTemplateType");
}
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TypedEventHandler<TSender, TResult>(
    windows_core::IUnknown,
    core::marker::PhantomData<TSender>,
    core::marker::PhantomData<TResult>,
)
where
    TSender: windows_core::RuntimeType + 'static,
    TResult: windows_core::RuntimeType + 'static;
unsafe impl<
    TSender: windows_core::RuntimeType + 'static,
    TResult: windows_core::RuntimeType + 'static,
> windows_core::Interface for TypedEventHandler<TSender, TResult>
{
    type Vtable = TypedEventHandler_Vtbl<TSender, TResult>;
    const IID: windows_core::GUID =
        windows_core::GUID::from_signature(<Self as windows_core::RuntimeType>::SIGNATURE);
}
impl<TSender: windows_core::RuntimeType + 'static, TResult: windows_core::RuntimeType + 'static>
    windows_core::RuntimeType for TypedEventHandler<TSender, TResult>
{
    const SIGNATURE: windows_core::imp::ConstBuffer = windows_core::imp::ConstBuffer::new()
        .push_slice(b"pinterface({9de1c534-6ae1-11e0-84e1-18a905bcc53f}")
        .push_slice(b";")
        .push_other(TSender::SIGNATURE)
        .push_slice(b";")
        .push_other(TResult::SIGNATURE)
        .push_slice(b")");
}
impl<TSender: windows_core::RuntimeType + 'static, TResult: windows_core::RuntimeType + 'static>
    TypedEventHandler<TSender, TResult>
{
    pub fn new<
        F: Fn(windows_core::Ref<TSender>, windows_core::Ref<TResult>) -> windows_core::Result<()>
            + Send
            + Sync
            + 'static,
    >(
        invoke: F,
    ) -> Self {
        let com = windows_core::imp::DelegateBox::<Self, F>::new(
            &TypedEventHandlerBox::<TSender, TResult, F>::VTABLE,
            invoke,
        );
        unsafe { core::mem::transmute(windows_core::imp::box_new(com)) }
    }
    pub fn Invoke<P0, P1>(&self, sender: P0, args: P1) -> windows_core::Result<()>
    where
        P0: windows_core::Param<TSender>,
        P1: windows_core::Param<TResult>,
    {
        unsafe {
            (windows_core::Interface::vtable(self).Invoke)(
                windows_core::Interface::as_raw(self),
                sender.param().abi(),
                args.param().abi(),
            )
            .ok()
        }
    }
}
#[repr(C)]
pub struct TypedEventHandler_Vtbl<TSender, TResult>
where
    TSender: windows_core::RuntimeType + 'static,
    TResult: windows_core::RuntimeType + 'static,
{
    base__: windows_core::IUnknown_Vtbl,
    Invoke: unsafe extern "system" fn(
        this: *mut core::ffi::c_void,
        sender: windows_core::imp::AbiType<TSender>,
        args: windows_core::imp::AbiType<TResult>,
    ) -> windows_core::HRESULT,
    TSender: core::marker::PhantomData<TSender>,
    TResult: core::marker::PhantomData<TResult>,
}
struct TypedEventHandlerBox<
    TSender,
    TResult,
    F: Fn(windows_core::Ref<TSender>, windows_core::Ref<TResult>) -> windows_core::Result<()>
        + Send
        + Sync
        + 'static,
>(core::marker::PhantomData<(TSender, TResult, fn() -> F)>)
where
    TSender: windows_core::RuntimeType + 'static,
    TResult: windows_core::RuntimeType + 'static;
impl<
    TSender: windows_core::RuntimeType + 'static,
    TResult: windows_core::RuntimeType + 'static,
    F: Fn(windows_core::Ref<TSender>, windows_core::Ref<TResult>) -> windows_core::Result<()>
        + Send
        + Sync
        + 'static,
> TypedEventHandlerBox<TSender, TResult, F>
{
    const VTABLE : TypedEventHandler_Vtbl < TSender , TResult , > = TypedEventHandler_Vtbl::< TSender , TResult , > { base__ : windows_core::IUnknown_Vtbl { QueryInterface : windows_core::imp::DelegateBox::< TypedEventHandler < TSender , TResult > , F >::QueryInterface , AddRef : windows_core::imp::DelegateBox::< TypedEventHandler < TSender , TResult > , F >::AddRef , Release : windows_core::imp::DelegateBox::< TypedEventHandler < TSender , TResult > , F >::Release , } , Invoke : Self::Invoke , TSender : core::marker::PhantomData::< TSender > , TResult : core::marker::PhantomData::< TResult > } ;
    unsafe extern "system" fn Invoke(
        this: *mut core::ffi::c_void,
        sender: windows_core::imp::AbiType<TSender>,
        args: windows_core::imp::AbiType<TResult>,
    ) -> windows_core::HRESULT {
        unsafe {
            let this = &*(this as *mut *mut core::ffi::c_void
                as *mut windows_core::imp::DelegateBox<TypedEventHandler<TSender, TResult>, F>);
            (this.invoke)(
                core::mem::transmute_copy(&sender),
                core::mem::transmute_copy(&args),
            )
            .into()
        }
    }
}
pub type UCHAR = u8;
pub type UDP_TABLE_CLASS = i32;
pub const UDP_TABLE_OWNER_PID: UDP_TABLE_CLASS = 1;
pub type UINT = u32;
pub type UINT8 = u8;
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UISettings(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    UISettings,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl UISettings {
    pub fn new() -> windows_core::Result<Self> {
        Self::IActivationFactory(|f| f.ActivateInstance::<Self>())
    }
    fn IActivationFactory<
        R,
        F: FnOnce(&windows_core::imp::IGenericFactory) -> windows_core::Result<R>,
    >(
        callback: F,
    ) -> windows_core::Result<R> {
        static SHARED: windows_core::imp::FactoryCache<
            UISettings,
            windows_core::imp::IGenericFactory,
        > = windows_core::imp::FactoryCache::new();
        SHARED.call(callback)
    }
    pub fn TextScaleFactor(&self) -> windows_core::Result<f64> {
        let this = &windows_core::Interface::cast::<IUISettings2>(self)?;
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(this).TextScaleFactor)(
                windows_core::Interface::as_raw(this),
                &mut result__,
            )
            .map(|| result__)
        }
    }
    pub fn TextScaleFactorChanged<F>(
        &self,
        handler: F,
    ) -> windows_core::Result<windows_core::EventRevoker>
    where
        F: Fn(windows_core::Ref<Self>, windows_core::Ref<windows_core::IInspectable>)
            + Send
            + Sync
            + 'static,
    {
        let this = &windows_core::Interface::cast::<IUISettings2>(self)?;
        let handler = <TypedEventHandler<Self, windows_core::IInspectable>>::new(move |a0, a1| {
            handler(a0, a1);
            Ok(())
        });
        unsafe {
            let mut result__ = core::mem::zeroed();
            let token__ = (windows_core::Interface::vtable(this).TextScaleFactorChanged)(
                windows_core::Interface::as_raw(this),
                windows_core::Interface::as_raw(&handler),
                &mut result__,
            )
            .map(|| result__)?;
            Ok(windows_core::EventRevoker::new(
                this.clone(),
                token__,
                windows_core::Interface::vtable(this).RemoveTextScaleFactorChanged,
            ))
        }
    }
}
impl windows_core::RuntimeType for UISettings {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, IUISettings>();
}
unsafe impl windows_core::Interface for UISettings {
    type Vtable = <IUISettings as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID = <IUISettings as windows_core::Interface>::IID;
    const INSPECTABLE: bool = true;
}
impl windows_core::RuntimeName for UISettings {
    const NAME: &'static str = "Windows.UI.ViewManagement.UISettings";
}
unsafe impl Send for UISettings {}
unsafe impl Sync for UISettings {}
pub type ULONG = u32;
pub type ULONG64 = u64;
pub type ULONGLONG = u64;
pub type ULONG_PTR = usize;
pub type USHORT = u16;
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Uri(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(Uri, windows_core::IUnknown, windows_core::IInspectable);
impl windows_core::RuntimeType for Uri {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, IUriRuntimeClass>();
}
unsafe impl windows_core::Interface for Uri {
    type Vtable = <IUriRuntimeClass as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID = <IUriRuntimeClass as windows_core::Interface>::IID;
    const INSPECTABLE: bool = true;
}
impl windows_core::RuntimeName for Uri {
    const NAME: &'static str = "Windows.Foundation.Uri";
}
unsafe impl Send for Uri {}
unsafe impl Sync for Uri {}
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct User(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(User, windows_core::IUnknown, windows_core::IInspectable);
impl windows_core::RuntimeType for User {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, IUser>();
}
unsafe impl windows_core::Interface for User {
    type Vtable = <IUser as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID = <IUser as windows_core::Interface>::IID;
    const INSPECTABLE: bool = true;
}
impl windows_core::RuntimeName for User {
    const NAME: &'static str = "Windows.System.User";
}
unsafe impl Send for User {}
unsafe impl Sync for User {}
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UserWatcher(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    UserWatcher,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl windows_core::RuntimeType for UserWatcher {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, IUserWatcher>();
}
unsafe impl windows_core::Interface for UserWatcher {
    type Vtable = <IUserWatcher as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID = <IUserWatcher as windows_core::Interface>::IID;
    const INSPECTABLE: bool = true;
}
impl windows_core::RuntimeName for UserWatcher {
    const NAME: &'static str = "Windows.System.UserWatcher";
}
unsafe impl Send for UserWatcher {}
unsafe impl Sync for UserWatcher {}
pub type WCHAR = u16;
pub const WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY: i32 = 4;
pub const WINHTTP_ACCESS_TYPE_NAMED_PROXY: i32 = 3;
pub const WINHTTP_ACCESS_TYPE_NO_PROXY: i32 = 1;
pub const WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH: i32 = 2;
pub const WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING: i32 = 2048;
pub const WINHTTP_CALLBACK_STATUS_HANDLE_CREATED: i32 = 1024;
pub const WINHTTP_DECOMPRESSION_FLAG_DEFLATE: i32 = 2;
pub const WINHTTP_DECOMPRESSION_FLAG_GZIP: i32 = 1;
pub const WINHTTP_DISABLE_COOKIES: i32 = 1;
pub const WINHTTP_FLAG_SECURE: i32 = 8388608;
pub const WINHTTP_OPTION_AUTOLOGON_POLICY: i32 = 77;
pub const WINHTTP_OPTION_CLIENT_CERT_CONTEXT: i32 = 47;
pub const WINHTTP_OPTION_CONTEXT_VALUE: i32 = 45;
pub const WINHTTP_OPTION_DECOMPRESSION: i32 = 118;
pub const WINHTTP_OPTION_DISABLE_FEATURE: i32 = 63;
pub const WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS: i32 = 89;
pub const WINHTTP_OPTION_PROXY: i32 = 38;
pub const WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT: i32 = 7;
pub const WINHTTP_OPTION_RECEIVE_TIMEOUT: i32 = 6;
pub const WINHTTP_OPTION_REDIRECT_POLICY: i32 = 88;
pub const WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP: i32 = 1;
pub const WINHTTP_OPTION_REQUEST_STATS: i32 = 146;
pub const WINHTTP_OPTION_URL: i32 = 34;
#[repr(C, packed(4))]
#[cfg(target_arch = "x86")]
#[derive(Clone, Copy, Default)]
pub struct WINHTTP_PROXY_INFO {
    pub dwAccessType: DWORD,
    pub lpszProxy: windows_core::PWSTR,
    pub lpszProxyBypass: windows_core::PWSTR,
}
#[repr(C, packed(8))]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy, Default)]
pub struct WINHTTP_PROXY_INFO {
    pub dwAccessType: DWORD,
    pub lpszProxy: windows_core::PWSTR,
    pub lpszProxyBypass: windows_core::PWSTR,
}
pub const WINHTTP_QUERY_ACCEPT: i32 = 24;
pub const WINHTTP_QUERY_FLAG_REQUEST_HEADERS: u32 = 2147483648;
pub const WINHTTP_QUERY_RAW_HEADERS_CRLF: i32 = 22;
pub const WINHTTP_QUERY_SET_COOKIE: i32 = 43;
pub const WINHTTP_QUERY_STATUS_CODE: i32 = 19;
pub const WINHTTP_QUERY_USER_AGENT: i32 = 39;
#[repr(C, packed(4))]
#[cfg(target_arch = "x86")]
#[derive(Clone, Copy)]
pub struct WINHTTP_REQUEST_STATS {
    pub ullFlags: ULONGLONG,
    pub ulIndex: ULONG,
    pub cStats: ULONG,
    pub rgullStats: [ULONGLONG; 32],
}
#[cfg(target_arch = "x86")]
impl Default for WINHTTP_REQUEST_STATS {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy)]
pub struct WINHTTP_REQUEST_STATS {
    pub ullFlags: ULONGLONG,
    pub ulIndex: ULONG,
    pub cStats: ULONG,
    pub rgullStats: [ULONGLONG; 32],
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
impl Default for WINHTTP_REQUEST_STATS {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type WINHTTP_REQUEST_STAT_ENTRY = i32;
pub type WINHTTP_STATUS_CALLBACK = Option<
    unsafe extern "system" fn(
        hinternet: HINTERNET,
        dwcontext: DWORD_PTR,
        dwinternetstatus: DWORD,
        lpvstatusinformation: LPVOID,
        dwstatusinformationlength: DWORD,
    ),
>;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WLAN_ASSOCIATION_ATTRIBUTES {
    pub dot11Ssid: DOT11_SSID,
    pub dot11BssType: DOT11_BSS_TYPE,
    pub dot11Bssid: DOT11_MAC_ADDRESS,
    pub dot11PhyType: DOT11_PHY_TYPE,
    pub uDot11PhyIndex: ULONG,
    pub wlanSignalQuality: WLAN_SIGNAL_QUALITY,
    pub ulRxRate: ULONG,
    pub ulTxRate: ULONG,
}
impl Default for WLAN_ASSOCIATION_ATTRIBUTES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WLAN_CONNECTION_ATTRIBUTES {
    pub isState: WLAN_INTERFACE_STATE,
    pub wlanConnectionMode: WLAN_CONNECTION_MODE,
    pub strProfileName: [WCHAR; 256],
    pub wlanAssociationAttributes: WLAN_ASSOCIATION_ATTRIBUTES,
    pub wlanSecurityAttributes: WLAN_SECURITY_ATTRIBUTES,
}
impl Default for WLAN_CONNECTION_ATTRIBUTES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type WLAN_CONNECTION_MODE = i32;
pub type WLAN_INTERFACE_STATE = i32;
pub type WLAN_INTF_OPCODE = i32;
pub type WLAN_OPCODE_VALUE_TYPE = i32;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WLAN_SECURITY_ATTRIBUTES {
    pub bSecurityEnabled: windows_core::BOOL,
    pub bOneXEnabled: windows_core::BOOL,
    pub dot11AuthAlgorithm: DOT11_AUTH_ALGORITHM,
    pub dot11CipherAlgorithm: DOT11_CIPHER_ALGORITHM,
}
pub type WLAN_SIGNAL_QUALITY = u32;
pub type WORD = u16;
pub const WinHttpConnectFailureCount: WINHTTP_REQUEST_STAT_ENTRY = 0;
pub const WinHttpProxyFailureCount: WINHTTP_REQUEST_STAT_ENTRY = 1;
pub const WinHttpProxyTlsHandshakeClientLeg1Size: WINHTTP_REQUEST_STAT_ENTRY = 12;
pub const WinHttpProxyTlsHandshakeClientLeg2Size: WINHTTP_REQUEST_STAT_ENTRY = 14;
pub const WinHttpProxyTlsHandshakeServerLeg1Size: WINHTTP_REQUEST_STAT_ENTRY = 13;
pub const WinHttpProxyTlsHandshakeServerLeg2Size: WINHTTP_REQUEST_STAT_ENTRY = 15;
pub const WinHttpRequestHeadersCompressedSize: WINHTTP_REQUEST_STAT_ENTRY = 7;
pub const WinHttpRequestHeadersSize: WINHTTP_REQUEST_STAT_ENTRY = 6;
pub const WinHttpRequestStatLast: WINHTTP_REQUEST_STAT_ENTRY = 16;
pub const WinHttpRequestStatMax: WINHTTP_REQUEST_STAT_ENTRY = 32;
pub const WinHttpResponseBodyCompressedSize: WINHTTP_REQUEST_STAT_ENTRY = 11;
pub const WinHttpResponseBodySize: WINHTTP_REQUEST_STAT_ENTRY = 10;
pub const WinHttpResponseHeadersCompressedSize: WINHTTP_REQUEST_STAT_ENTRY = 9;
pub const WinHttpResponseHeadersSize: WINHTTP_REQUEST_STAT_ENTRY = 8;
pub const WinHttpTlsHandshakeClientLeg1Size: WINHTTP_REQUEST_STAT_ENTRY = 2;
pub const WinHttpTlsHandshakeClientLeg2Size: WINHTTP_REQUEST_STAT_ENTRY = 4;
pub const WinHttpTlsHandshakeServerLeg1Size: WINHTTP_REQUEST_STAT_ENTRY = 3;
pub const WinHttpTlsHandshakeServerLeg2Size: WINHTTP_REQUEST_STAT_ENTRY = 5;
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XmlDocument(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    XmlDocument,
    windows_core::IUnknown,
    windows_core::IInspectable
);
windows_core::imp::required_hierarchy!(XmlDocument, IXmlNodeSerializer);
impl XmlDocument {
    pub fn new() -> windows_core::Result<Self> {
        Self::IActivationFactory(|f| f.ActivateInstance::<Self>())
    }
    fn IActivationFactory<
        R,
        F: FnOnce(&windows_core::imp::IGenericFactory) -> windows_core::Result<R>,
    >(
        callback: F,
    ) -> windows_core::Result<R> {
        static SHARED: windows_core::imp::FactoryCache<
            XmlDocument,
            windows_core::imp::IGenericFactory,
        > = windows_core::imp::FactoryCache::new();
        SHARED.call(callback)
    }
    pub fn LoadXml(&self, xml: &windows_core::HSTRING) -> windows_core::Result<()> {
        let this = &windows_core::Interface::cast::<IXmlDocumentIO>(self)?;
        unsafe {
            (windows_core::Interface::vtable(this).LoadXml)(
                windows_core::Interface::as_raw(this),
                core::mem::transmute_copy(xml),
            )
            .ok()
        }
    }
    pub fn GetXml(&self) -> windows_core::Result<windows_core::HSTRING> {
        let this = &windows_core::Interface::cast::<IXmlNodeSerializer>(self)?;
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(this).GetXml)(
                windows_core::Interface::as_raw(this),
                &mut result__,
            )
            .map(|| core::mem::transmute(result__))
        }
    }
}
impl windows_core::RuntimeType for XmlDocument {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, IXmlDocument>();
}
unsafe impl windows_core::Interface for XmlDocument {
    type Vtable = <IXmlDocument as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID = <IXmlDocument as windows_core::Interface>::IID;
    const INSPECTABLE: bool = true;
}
impl windows_core::RuntimeName for XmlDocument {
    const NAME: &'static str = "Windows.Data.Xml.Dom.XmlDocument";
}
unsafe impl Send for XmlDocument {}
unsafe impl Sync for XmlDocument {}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct _IMAGELIST(pub u8);
pub const wlan_intf_opcode_current_connection: WLAN_INTF_OPCODE = 7;
