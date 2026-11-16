use std::collections::BTreeSet;
use std::env;
use std::ffi::c_void;
use std::io::{Read, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use sniffer_bindings::E_INVALIDARG;
use sniffer_bindings::{HINTERNET, PWSTR};

use sniffer_bindings::{
    WINHTTP_ACCESS_TYPE_NAMED_PROXY, WINHTTP_ACCESS_TYPE_NO_PROXY,
    WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH, WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING,
    WINHTTP_CALLBACK_STATUS_HANDLE_CREATED, WINHTTP_OPTION_AUTOLOGON_POLICY,
    WINHTTP_OPTION_CONTEXT_VALUE, WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS,
    WINHTTP_OPTION_PROXY, WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, WINHTTP_OPTION_RECEIVE_TIMEOUT,
    WINHTTP_OPTION_REDIRECT_POLICY, WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP,
    WINHTTP_OPTION_REQUEST_STATS, WINHTTP_PROXY_INFO, WINHTTP_QUERY_ACCEPT,
    WINHTTP_QUERY_FLAG_REQUEST_HEADERS, WINHTTP_QUERY_SET_COOKIE, WINHTTP_QUERY_USER_AGENT,
    WINHTTP_REQUEST_STAT_ENTRY, WINHTTP_REQUEST_STATS, WinHttpQueryOption,
    WinHttpRequestHeadersSize, WinHttpRequestStatLast, WinHttpResponseBodyCompressedSize,
    WinHttpResponseBodySize, WinHttpSetOption, WinHttpSetStatusCallback,
};

use super::super::{
    Accept, Ceiling, Conditional, Exchange as _, FetchError, Fetched, Header, Http, HttpsAddress,
    Outgoing, Request, Validators,
};
use super::{Body, WindowsExchange, milliseconds, text, wide};
use crate::test_support;

const BOOTSTRAP: &str = "https://data.iana.org/rdap/ipv4.json";
const REDIRECTING_PAGE: &str = "https://iana.org/";
const ITS_FINAL_ADDRESS: &str = "https://www.iana.org/";
const DELEGATED_REGISTRATION: &str = "https://rdap.arin.net/registry/ip/143.54.1.1";
const ITS_FINAL_REGISTRY: &str = "rdap.registro.br";
const BYTES: &str = "https://httpbin.org/bytes/1024";
const GITHUB_PAGE: &str = "https://github.com/ipverse/as-metadata";
const STEAM_RELAYS: &str = "https://api.steampowered.com/ISteamApps/GetSDRConfig/v1/?appid=730";
const MULLVAD_RELAYS: &str = "https://api.mullvad.net/www/relays/all/";
const WHILE_CAPTURING: Ceiling = Ceiling(5_000_000);
const BETWEEN_COMPRESSED_AND_DECODED_BOOTSTRAP: Ceiling = Ceiling(1_000);
const WINHTTP_CALLBACK_FLAG_HANDLES: u32 = (WINHTTP_CALLBACK_STATUS_HANDLE_CREATED
    | WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING)
    .cast_unsigned();
const PATIENCE: Duration = test_support::PATIENCE;

fn address(text: &str) -> HttpsAddress {
    HttpsAddress::parse(text).expect("the test address is HTTPS")
}

fn fetch(
    http: &mut Http,
    validators: &Validators,
    is_conditional: bool,
    ceiling: Ceiling,
    sink: &mut Vec<u8>,
) -> Result<Fetched, FetchError> {
    let conditional = if is_conditional {
        Conditional::IfChanged(validators)
    } else {
        Conditional::Unconditional
    };
    http.fetch(
        &Request {
            address: &address(BOOTSTRAP),
            conditional,
            ceiling,
            accept: Accept::Anything,
            budget: Duration::from_secs(30),
            stop: None,
        },
        sink,
    )
}

fn statistic(request: &super::ExchangeRequest, entry: WINHTTP_REQUEST_STAT_ENTRY) -> u64 {
    let mut statistics = WINHTTP_REQUEST_STATS {
        cStats: u32::try_from(WinHttpRequestStatLast).expect("a small count"),
        ..WINHTTP_REQUEST_STATS::default()
    };
    let mut length = u32::try_from(size_of::<WINHTTP_REQUEST_STATS>()).expect("a small size");
    unsafe {
        WinHttpQueryOption(
            request.handle(),
            WINHTTP_OPTION_REQUEST_STATS.cast_unsigned(),
            Some((&raw mut statistics).cast()),
            &raw mut length,
        )
    }
    .ok()
    .expect("WinHTTP keeps statistics for the request");
    statistics.rgullStats[usize::try_from(entry).expect("a small index")]
}

fn queried(handle: HINTERNET, option: i32) -> u32 {
    let mut value = 0;
    let mut length = u32::try_from(size_of::<u32>()).expect("a small size");
    unsafe {
        WinHttpQueryOption(
            handle,
            option.cast_unsigned(),
            Some((&raw mut value).cast()),
            &raw mut length,
        )
    }
    .ok()
    .expect("WinHTTP reports the option");
    value
}

fn request_headers_size_and_cookie(
    http: &WindowsExchange,
    page: &HttpsAddress,
) -> (u64, Option<String>) {
    let exchanged = http
        .send(&Outgoing {
            address: page,
            headers: vec![],
            budget: Duration::from_secs(30),
        })
        .expect("GitHub answers");
    (
        statistic(exchanged.request(), WinHttpRequestHeadersSize),
        exchanged
            .request()
            .header(WINHTTP_QUERY_SET_COOKIE.cast_unsigned()),
    )
}

fn treats_the_machine_as_intranet(session: &super::HttpSession, machine: &str) {
    let proxy = wide("http://127.0.0.1:9");
    let bypass = wide(machine);
    let info = WINHTTP_PROXY_INFO {
        dwAccessType: WINHTTP_ACCESS_TYPE_NAMED_PROXY.cast_unsigned(),
        lpszProxy: PWSTR(proxy.as_ptr().cast_mut()),
        lpszProxyBypass: PWSTR(bypass.as_ptr().cast_mut()),
    };
    let bytes = unsafe {
        slice::from_raw_parts(
            (&raw const info).cast::<u8>(),
            size_of::<WINHTTP_PROXY_INFO>(),
        )
    };
    session
        .0
        .set_option(WINHTTP_OPTION_PROXY, Some(bytes))
        .expect("WinHTTP takes the test proxy");
}

fn read_request_head(stream: &mut TcpStream) -> Option<String> {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(0) | Err(_) => return None,
            Ok(_) => head.push(byte[0]),
        }
    }
    Some(String::from_utf8_lossy(&head).into_owned())
}

#[test]
fn reads_a_header_windows_sizes_then_fills() {
    let header: Vec<u16> = "Sniffer/0.1\0".encode_utf16().collect();
    let bytes = u32::try_from(header.len() * size_of::<u16>()).expect("a small header");
    let is_sized = AtomicBool::new(false);
    let is_filled = AtomicBool::new(false);
    let read = text(|buffer, length| {
        unsafe { *length = bytes };
        match buffer {
            None => is_sized.store(true, Ordering::Relaxed),
            Some(output_buffer) => {
                is_filled.store(true, Ordering::Relaxed);
                unsafe {
                    ptr::copy_nonoverlapping(header.as_ptr(), output_buffer.cast(), header.len());
                }
            }
        }
        Ok(())
    });
    assert_eq!(read, Ok("Sniffer/0.1".to_owned()));
    assert!(is_sized.load(Ordering::Relaxed));
    assert!(is_filled.load(Ordering::Relaxed));
}

#[test]
fn reads_no_header_as_an_empty_string() {
    let read = text(|_, length| {
        unsafe { *length = 0 };
        Ok(())
    });
    assert_eq!(read, Ok(String::new()));
}

#[test]
fn reports_a_missing_header_as_an_error() {
    let error = text(|_, _| Err(sniffer_bindings::Error::from_hresult(E_INVALIDARG)))
        .expect_err("a missing header is an error");
    assert_eq!(error.code(), E_INVALIDARG);
}

#[test]
fn times_each_http_stage_within_the_request_budget_over_the_internet() {
    assert_eq!(milliseconds(Duration::from_millis(250)), 250_i32);
    assert_eq!(milliseconds(Duration::from_hours(1)), 30_000_i32);
    assert_eq!(milliseconds(Duration::ZERO), 1_i32);
    let http = WindowsExchange::open().expect("WinHTTP opens");
    let exchanged = http
        .send(&Outgoing {
            address: &address(BOOTSTRAP),
            headers: vec![],
            budget: Duration::from_secs(5),
        })
        .expect("IANA answers");
    assert_eq!(
        queried(exchanged.request().handle(), WINHTTP_OPTION_RECEIVE_TIMEOUT),
        5_000
    );
}

#[test]
fn bounds_the_wait_for_headers_and_reads_the_redirect_limit_over_the_internet() {
    let http = WindowsExchange::open().expect("WinHTTP opens");
    http.send(&Outgoing {
        address: &address(BOOTSTRAP),
        headers: vec![],
        budget: Duration::from_secs(5),
    })
    .expect("IANA answers");
    assert_eq!(
        queried(
            http.session.handle(),
            WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT
        ),
        5_000
    );
    assert_eq!(
        queried(
            http.session.handle(),
            WINHTTP_OPTION_MAX_HTTP_AUTOMATIC_REDIRECTS
        ),
        10
    );
}

#[test]
fn settles_a_registration_after_two_redirects_over_the_internet() {
    let mut http = Http::new(Box::new(WindowsExchange::open().expect("WinHTTP opens")));
    let mut registration = Vec::new();
    let (fetched, final_host) = http.fetch_and_host(
        &Request {
            address: &address(DELEGATED_REGISTRATION),
            conditional: Conditional::Unconditional,
            ceiling: WHILE_CAPTURING,
            accept: Accept::RdapJson,
            budget: Duration::from_secs(30),
            stop: None,
        },
        &mut registration,
    );
    assert!(
        matches!(fetched, Ok(Fetched::Changed { .. })),
        "{fetched:?}"
    );
    assert!(registration.starts_with(b"{"));
    assert_eq!(
        final_host.map(|host| host.text().to_owned()),
        Some(ITS_FINAL_REGISTRY.to_owned()),
        "the registration no longer crosses two registries, so this test cannot prove two redirects were followed"
    );
}

#[test]
fn refuses_to_follow_a_redirect_away_from_https() {
    let http = WindowsExchange::open().expect("WinHTTP opens");
    let mut policy = 0_i32;
    let mut length = u32::try_from(size_of::<u32>()).expect("a small size");
    unsafe {
        WinHttpQueryOption(
            http.session.handle(),
            WINHTTP_OPTION_REDIRECT_POLICY.cast_unsigned(),
            Some((&raw mut policy).cast()),
            &raw mut length,
        )
    }
    .ok()
    .expect("WinHTTP reports its redirect policy");
    assert_eq!(
        policy,
        WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP
    );
}

#[test]
fn answers_unchanged_when_the_rdap_bootstrap_has_not_changed_over_the_internet() {
    let mut http = Http::new(Box::new(WindowsExchange::open().expect("WinHTTP opens")));
    let mut list = Vec::new();
    let Ok(Fetched::Changed { validators }) = fetch(
        &mut http,
        &Validators::default(),
        false,
        WHILE_CAPTURING,
        &mut list,
    ) else {
        panic!("IANA sends the bootstrap");
    };
    assert!(list.starts_with(b"{"));
    validators
        .entity_tag
        .as_ref()
        .expect("IANA stopped sending an ETag, so this test cannot prove Sniffer asks by one");
    let only_date = Validators {
        entity_tag: None,
        last_modified: validators.last_modified.clone(),
    };
    only_date.last_modified.as_ref().expect(
        "IANA stopped sending Last-Modified, so this test cannot prove Sniffer asks by date",
    );
    for sent_validators in [&validators, &only_date] {
        let mut unchanged = Vec::new();
        assert_eq!(
            fetch(
                &mut http,
                sent_validators,
                true,
                WHILE_CAPTURING,
                &mut unchanged
            ),
            Ok(Fetched::Unchanged),
            "IANA answered a change to {sent_validators:?}, so this test cannot prove Sniffer reads an unchanged answer"
        );
        assert_eq!(unchanged, b"");
    }
}

#[test]
fn stops_a_real_download_at_its_ceiling_over_the_internet() {
    let mut http = Http::new(Box::new(WindowsExchange::open().expect("WinHTTP opens")));
    let mut list = Vec::new();
    assert_eq!(
        fetch(
            &mut http,
            &Validators::default(),
            false,
            BETWEEN_COMPRESSED_AND_DECODED_BOOTSTRAP,
            &mut list
        ),
        Err(FetchError::TooLarge(
            BETWEEN_COMPRESSED_AND_DECODED_BOOTSTRAP
        ))
    );
    assert!(
        u64::try_from(list.len()).expect("a small list")
            <= BETWEEN_COMPRESSED_AND_DECODED_BOOTSTRAP.0 + 1
    );
}

#[test]
fn sends_the_query_of_an_address_over_the_internet() {
    let mut http = Http::new(Box::new(WindowsExchange::open().expect("WinHTTP opens")));
    let mut relays = Vec::new();
    let fetched = http.fetch(
        &Request {
            address: &address(STEAM_RELAYS),
            conditional: Conditional::Unconditional,
            ceiling: WHILE_CAPTURING,
            accept: Accept::Anything,
            budget: Duration::from_secs(30),
            stop: None,
        },
        &mut relays,
    );
    assert!(
        matches!(fetched, Ok(Fetched::Changed { .. })),
        "{fetched:?}"
    );
    assert!(relays.starts_with(b"{"));
}

#[test]
fn downloads_compressed_and_hands_back_decoded_bytes_over_the_internet() {
    let http = WindowsExchange::open().expect("WinHTTP opens");
    let mut body = Body(
        http.send(&Outgoing {
            address: &address(BOOTSTRAP),
            headers: vec![],
            budget: Duration::from_secs(30),
        })
        .expect("IANA answers"),
    );
    let mut list = Vec::new();
    Read::take(&mut body, WHILE_CAPTURING.0)
        .read_to_end(&mut list)
        .expect("IANA sends the bootstrap");
    let compressed = statistic(body.request(), WinHttpResponseBodyCompressedSize);
    let decoded = statistic(body.request(), WinHttpResponseBodySize);
    assert!(list.starts_with(b"{"));
    assert_eq!(decoded, u64::try_from(list.len()).expect("a small list"));
    assert!(
        compressed > 0,
        "IANA sent the bootstrap uncompressed, so this test cannot prove WinHTTP decodes it"
    );
    assert!(
        decoded > compressed,
        "IANA's {compressed} compressed bytes did not grow when decoded, so this test cannot prove WinHTTP expands them"
    );
}

#[test]
fn names_sniffer_and_its_version_as_the_user_agent_over_the_internet() {
    let http = WindowsExchange::open().expect("WinHTTP opens");
    let exchanged = http
        .send(&Outgoing {
            address: &address(BOOTSTRAP),
            headers: vec![],
            budget: Duration::from_secs(30),
        })
        .expect("IANA answers");
    assert_eq!(
        exchanged
            .request()
            .header(WINHTTP_QUERY_USER_AGENT.cast_unsigned() | WINHTTP_QUERY_FLAG_REQUEST_HEADERS),
        Some(concat!("Sniffer/", env!("CARGO_PKG_VERSION")).to_owned())
    );
}

#[test]
fn asks_for_rdap_json_when_told_to_over_the_internet() {
    let http = WindowsExchange::open().expect("WinHTTP opens");
    let exchanged = http
        .send(&Outgoing {
            address: &address(BOOTSTRAP),
            headers: vec![Header::AcceptRdapJson],
            budget: Duration::from_secs(30),
        })
        .expect("IANA answers");
    assert_eq!(
        exchanged
            .request()
            .header(WINHTTP_QUERY_ACCEPT.cast_unsigned() | WINHTTP_QUERY_FLAG_REQUEST_HEADERS),
        Some("application/rdap+json".to_owned())
    );
}

#[test]
fn follows_a_page_to_its_final_https_address_over_the_internet() {
    let mut http = WindowsExchange::open().expect("WinHTTP opens");
    let incoming = http
        .exchange(&Outgoing {
            address: &address(REDIRECTING_PAGE),
            headers: vec![],
            budget: Duration::from_secs(30),
        })
        .expect("IANA answers");
    assert_eq!(incoming.status, 200);
    assert_eq!(incoming.final_address, ITS_FINAL_ADDRESS);
}

#[test]
fn downloads_from_a_server_that_asks_for_a_certificate_it_does_not_need_over_the_internet() {
    let mut http = Http::new(Box::new(WindowsExchange::open().expect("WinHTTP opens")));
    let mut relays = Vec::new();
    let fetched = http.fetch(
        &Request {
            address: &address(MULLVAD_RELAYS),
            conditional: Conditional::Unconditional,
            ceiling: WHILE_CAPTURING,
            accept: Accept::Anything,
            budget: Duration::from_secs(30),
            stop: None,
        },
        &mut relays,
    );
    assert!(
        matches!(fetched, Ok(Fetched::Changed { .. })),
        "{fetched:?}"
    );
    assert!(relays.starts_with(b"["));
}

#[test]
fn reads_the_content_length_of_a_download_it_does_not_decode_over_the_internet() {
    let mut http = WindowsExchange::open().expect("WinHTTP opens");
    let mut incoming = http
        .exchange(&Outgoing {
            address: &address(BYTES),
            headers: vec![],
            budget: Duration::from_secs(30),
        })
        .expect("httpbin answers");
    assert_eq!(incoming.status, 200);
    let mut file = Vec::new();
    Read::take(&mut incoming.body, WHILE_CAPTURING.0)
        .read_to_end(&mut file)
        .expect("httpbin sends the bytes");
    assert_eq!(
        incoming.headers.content_length,
        Some(u64::try_from(file.len()).expect("a small file"))
    );
}

#[test]
fn sends_no_cookie_a_server_set_over_the_internet() {
    let page = address(GITHUB_PAGE);
    let (without_cookies, _) =
        request_headers_size_and_cookie(&WindowsExchange::open().expect("WinHTTP opens"), &page);
    let http = WindowsExchange::open().expect("WinHTTP opens");
    let (_, cookie) = request_headers_size_and_cookie(&http, &page);
    cookie.as_ref().expect(
        "GitHub stopped sending a cookie, so this test no longer proves Sniffer sends none back",
    );
    assert_eq!(
        request_headers_size_and_cookie(&http, &page).0,
        without_cookies,
        "the request grew after GitHub set a cookie"
    );
}

#[test]
fn keeps_the_windows_logon_off_each_request() {
    let http = WindowsExchange::open().expect("WinHTTP opens");
    let page = address(BOOTSTRAP);
    let connection = http.session.connect(&page).expect("WinHTTP connects");
    let request = connection.get(&page).expect("WinHTTP opens a request");
    let mut policy = 0_i32;
    let mut length = u32::try_from(size_of::<u32>()).expect("a small size");
    unsafe {
        WinHttpQueryOption(
            request.handle(),
            WINHTTP_OPTION_AUTOLOGON_POLICY.cast_unsigned(),
            Some((&raw mut policy).cast()),
            &raw mut length,
        )
    }
    .ok()
    .expect("WinHTTP reports its automatic logon policy");
    assert_eq!(policy, WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH);
}

#[test]
fn refuses_an_ntlm_challenge_without_the_windows_logon() {
    let listener = TcpListener::bind("0.0.0.0:0").expect("the local test server listens");
    let port = listener
        .local_addr()
        .expect("the local test server has an address")
        .port();
    let (streams, accepted) = mpsc::channel();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("the local test server accepts");
        stream
            .set_read_timeout(Some(PATIENCE))
            .expect("the local test server sets a read timeout");
        drop(streams.send(stream.try_clone()));
        let mut requests = Vec::new();
        while let Some(head) = read_request_head(&mut stream) {
            let is_authorized = head.to_ascii_lowercase().contains("\r\nauthorization:");
            requests.push(head);
            stream
                .write_all(
                    b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n",
                )
                .expect("the local test server answers");
            if is_authorized {
                break;
            }
        }
        requests
    });
    let machine = env::var("COMPUTERNAME")
        .expect("Windows names the PC")
        .to_ascii_lowercase();
    let http = WindowsExchange {
        session: super::HttpSession::open_with(WINHTTP_ACCESS_TYPE_NO_PROXY)
            .expect("WinHTTP opens"),
    };
    treats_the_machine_as_intranet(&http.session, &machine);
    let page = address(&format!("https://{machine}:{port}/"));
    let connection = http.session.connect(&page).expect("WinHTTP connects");
    let request = connection.open(&page, 0).expect("WinHTTP opens a request");
    request.send(&[]).expect("the local test server answers");
    assert_eq!(request.status(), Some(401));
    let stream = accepted
        .recv_timeout(PATIENCE)
        .expect("the local test server accepted")
        .expect("the local test server copies its stream");
    stream
        .shutdown(Shutdown::Both)
        .expect("the local test server closes its stream");
    drop(request);
    drop(connection);
    drop(http);
    let requests = server.join().expect("the local test server finishes");
    assert_eq!(
        requests.len(),
        1,
        "WinHTTP asked again with the Windows logon: {requests:?}"
    );
}

#[test]
fn closes_every_handle_it_opens_over_the_internet() {
    static CLOSED: Mutex<BTreeSet<usize>> = Mutex::new(BTreeSet::new());
    static CLOSING: Condvar = Condvar::new();
    extern "system" fn note_closing(
        handle: HINTERNET,
        context: usize,
        status: u32,
        _information: *mut c_void,
        _length: u32,
    ) {
        if status == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING.cast_unsigned()
            && context == (&raw const CLOSED).addr()
            && let Ok(mut closed) = CLOSED.lock()
        {
            closed.insert(handle.0.addr());
            CLOSING.notify_all();
        }
    }
    let closed_within_patience = |handles: &BTreeSet<usize>| {
        CLOSING
            .wait_timeout_while(
                CLOSED.lock().expect("the callback never panics"),
                PATIENCE,
                |closed| !closed.is_superset(handles),
            )
            .expect("the callback never panics")
            .0
            .intersection(handles)
            .copied()
            .collect::<BTreeSet<_>>()
    };
    let http = WindowsExchange::open().expect("WinHTTP opens");
    let mut context = (&raw const CLOSED).addr().to_ne_bytes();
    unsafe {
        WinHttpSetOption(
            Some(http.session.handle()),
            WINHTTP_OPTION_CONTEXT_VALUE.cast_unsigned(),
            context.as_mut_ptr().cast(),
            u32::try_from(context.len()).expect("a small context"),
        )
    }
    .ok()
    .expect("WinHTTP takes the context its closing callbacks need");
    let previous = unsafe {
        WinHttpSetStatusCallback(
            http.session.handle(),
            Some(note_closing),
            WINHTTP_CALLBACK_FLAG_HANDLES,
            0,
        )
    };
    assert_eq!(previous.map(drop), None, "WinHTTP takes the callback");
    let exchanged = http
        .send(&Outgoing {
            address: &address(BOOTSTRAP),
            headers: vec![],
            budget: Duration::from_secs(30),
        })
        .expect("IANA answers");
    let request_handle = exchanged.request().handle().0.addr();
    let connection_handle = exchanged.connection().handle().0.addr();
    drop(exchanged);
    let exchange_handles = BTreeSet::from([request_handle, connection_handle]);
    assert_eq!(closed_within_patience(&exchange_handles), exchange_handles);
    let every_handle = BTreeSet::from([
        request_handle,
        connection_handle,
        http.session.handle().0.addr(),
    ]);
    drop(http);
    assert_eq!(closed_within_patience(&every_handle), every_handle);
}
