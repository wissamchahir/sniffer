use std::ffi::c_void;
use std::io::{self, Read};
use std::ptr;
use std::time::{Duration, SystemTime};

use windows::Win32::Networking::WinHttp::{
    URL_COMPONENTS, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_DECOMPRESSION_FLAG_DEFLATE,
    WINHTTP_DECOMPRESSION_FLAG_GZIP, WINHTTP_DISABLE_COOKIES, WINHTTP_FLAG_SECURE,
    WINHTTP_OPTION_CLIENT_CERT_CONTEXT, WINHTTP_OPTION_DECOMPRESSION,
    WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_OPTION_URL, WINHTTP_QUERY_CONTENT_LENGTH,
    WINHTTP_QUERY_ETAG, WINHTTP_QUERY_LAST_MODIFIED, WINHTTP_QUERY_RETRY_AFTER,
    WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect, WinHttpCrackUrl, WinHttpOpen,
    WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpQueryOption, WinHttpReadData,
    WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts,
};
use windows::core::{PCWSTR, PWSTR, w};

use super::{Exchange, Header, Incoming, Outgoing};

const EVERY_ENCODING: u32 = WINHTTP_DECOMPRESSION_FLAG_GZIP | WINHTTP_DECOMPRESSION_FLAG_DEFLATE;
const PLATFORM_PATIENCE: Duration = Duration::from_secs(30);

struct Internet(*mut c_void);

unsafe impl Send for Internet {}

impl Internet {
    fn new(handle: *mut c_void) -> Result<Self, String> {
        if handle.is_null() {
            return Err(windows::core::Error::from_thread().to_string());
        }
        Ok(Self(handle))
    }

    fn set(&self, option: u32, flags: u32) -> Result<(), String> {
        unsafe { WinHttpSetOption(Some(self.0), option, Some(&flags.to_ne_bytes())) }
            .map_err(|error| error.to_string())
    }

    fn set_timeouts(&self, milliseconds: i32) -> Result<(), String> {
        unsafe {
            WinHttpSetTimeouts(
                self.0,
                milliseconds,
                milliseconds,
                milliseconds,
                milliseconds,
            )
        }
        .map_err(|error| error.to_string())
    }
}

impl Drop for Internet {
    fn drop(&mut self) {
        let _ = unsafe { WinHttpCloseHandle(self.0) };
    }
}

pub struct WinHttp {
    session: Internet,
}

impl WinHttp {
    pub fn open() -> Result<Self, String> {
        let agent = wide(concat!("Sniffer/", env!("CARGO_PKG_VERSION")));
        let session = Internet::new(unsafe {
            WinHttpOpen(
                PCWSTR(agent.as_ptr()),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                PCWSTR::null(),
                PCWSTR::null(),
                0,
            )
        })?;
        session.set(WINHTTP_OPTION_DECOMPRESSION, EVERY_ENCODING)?;
        Ok(Self { session })
    }

    fn send(&self, outgoing: &Outgoing<'_>) -> Result<Exchanged, String> {
        self.session.set_timeouts(milliseconds(outgoing.budget))?;
        let address: Vec<u16> = outgoing.address.text().encode_utf16().collect();
        let mut parts = URL_COMPONENTS {
            dwStructSize: u32::try_from(size_of::<URL_COMPONENTS>()).unwrap_or_default(),
            dwHostNameLength: u32::MAX,
            dwUrlPathLength: u32::MAX,
            ..URL_COMPONENTS::default()
        };
        unsafe { WinHttpCrackUrl(&address, 0, &raw mut parts) }
            .map_err(|error| error.to_string())?;
        let host = terminated(component(
            &address,
            parts.lpszHostName,
            parts.dwHostNameLength,
        ));
        let object = terminated(component(
            &address,
            parts.lpszUrlPath,
            parts.dwUrlPathLength,
        ));
        let connection = Internet::new(unsafe {
            WinHttpConnect(self.session.0, PCWSTR(host.as_ptr()), parts.nPort, 0)
        })?;
        let request = Internet::new(unsafe {
            WinHttpOpenRequest(
                connection.0,
                w!("GET"),
                PCWSTR(object.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                ptr::null(),
                WINHTTP_FLAG_SECURE,
            )
        })?;
        request.set(WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_DISABLE_COOKIES)?;
        unsafe { WinHttpSetOption(Some(request.0), WINHTTP_OPTION_CLIENT_CERT_CONTEXT, None) }
            .map_err(|error| error.to_string())?;
        let headers: Vec<u16> = outgoing
            .headers
            .iter()
            .map(line)
            .collect::<String>()
            .encode_utf16()
            .collect();
        let headers = (!headers.is_empty()).then_some(headers.as_slice());
        unsafe { WinHttpSendRequest(request.0, headers, None, 0, 0, 0) }
            .map_err(|error| error.to_string())?;
        unsafe { WinHttpReceiveResponse(request.0, ptr::null_mut()) }
            .map_err(|error| error.to_string())?;
        Ok(Exchanged {
            request,
            _connection: connection,
        })
    }
}

impl Exchange for WinHttp {
    fn exchange(&mut self, outgoing: &Outgoing<'_>) -> Result<Incoming<'_>, String> {
        let exchanged = self.send(outgoing)?;
        let request = &exchanged.request;
        Ok(Incoming {
            status: header(request, WINHTTP_QUERY_STATUS_CODE)
                .and_then(|code| code.parse().ok())
                .ok_or("WinHTTP gave no status code")?,
            final_address: text(|buffer, length| unsafe {
                WinHttpQueryOption(request.0, WINHTTP_OPTION_URL, buffer, length)
            })
            .map_err(|error| error.to_string())?,
            received: SystemTime::now(),
            entity_tag: header(request, WINHTTP_QUERY_ETAG),
            last_modified: header(request, WINHTTP_QUERY_LAST_MODIFIED),
            retry_after: header(request, WINHTTP_QUERY_RETRY_AFTER),
            content_length: header(request, WINHTTP_QUERY_CONTENT_LENGTH)
                .and_then(|length| length.parse().ok()),
            body: Box::new(Body(exchanged)),
        })
    }
}

struct Exchanged {
    request: Internet,
    _connection: Internet,
}

struct Body(Exchanged);

impl Read for Body {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let mut read = 0;
        unsafe {
            WinHttpReadData(
                self.0.request.0,
                bytes.as_mut_ptr().cast(),
                u32::try_from(bytes.len()).unwrap_or(u32::MAX),
                &raw mut read,
            )
        }
        .map_err(io::Error::other)?;
        usize::try_from(read).map_err(io::Error::other)
    }
}

fn line(header: &Header) -> String {
    match header {
        Header::AcceptRdapJson => "Accept: application/rdap+json\r\n".to_owned(),
        Header::IfNoneMatch(tag) => format!("If-None-Match: {tag}\r\n"),
        Header::IfModifiedSince(date) => format!("If-Modified-Since: {date}\r\n"),
    }
}

fn header(request: &Internet, kind: u32) -> Option<String> {
    text(|buffer, length| unsafe {
        WinHttpQueryHeaders(
            request.0,
            kind,
            PCWSTR::null(),
            buffer,
            length,
            ptr::null_mut(),
        )
    })
    .ok()
}

fn text(
    query: impl Fn(Option<*mut c_void>, *mut u32) -> windows::core::Result<()>,
) -> windows::core::Result<String> {
    let mut length = 0;
    let sizing = query(None, &raw mut length);
    if length == 0 {
        return sizing.map(|()| String::new());
    }
    let mut buffer = vec![0_u16; usize::try_from(length).unwrap_or_default().div_ceil(2)];
    query(Some(buffer.as_mut_ptr().cast()), &raw mut length)?;
    Ok(String::from_utf16_lossy(
        buffer.split(|unit| *unit == 0).next().unwrap_or_default(),
    ))
}

fn component(address: &[u16], start: PWSTR, length: u32) -> &[u16] {
    let index = start.0.addr().wrapping_sub(address.as_ptr().addr()) / size_of::<u16>();
    usize::try_from(length)
        .ok()
        .and_then(|length| address.get(index..index.checked_add(length)?))
        .unwrap_or_default()
}

fn terminated(piece: &[u16]) -> Vec<u16> {
    piece.iter().copied().chain([0]).collect()
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn milliseconds(budget: Duration) -> i32 {
    i32::try_from(budget.min(PLATFORM_PATIENCE).as_millis())
        .unwrap_or(i32::MAX)
        .max(1)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::ffi::c_void;
    use std::io::Read;
    use std::sync::{Condvar, Mutex};
    use std::time::Duration;

    use windows::Win32::Networking::WinHttp::{
        WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING, WINHTTP_CALLBACK_STATUS_HANDLE_CREATED,
        WINHTTP_OPTION_CONTEXT_VALUE, WINHTTP_OPTION_REQUEST_STATS, WINHTTP_QUERY_ACCEPT,
        WINHTTP_QUERY_FLAG_REQUEST_HEADERS, WINHTTP_QUERY_USER_AGENT, WINHTTP_REQUEST_STAT_ENTRY,
        WINHTTP_REQUEST_STATS, WinHttpQueryOption, WinHttpRequestHeadersSize,
        WinHttpRequestStatLast, WinHttpResponseBodyCompressedSize, WinHttpResponseBodySize,
        WinHttpSetOption, WinHttpSetStatusCallback,
    };

    use super::super::{
        Accept, Ceiling, Conditional, Exchange, FetchError, Fetched, Header, Http, HttpsAddress,
        Outgoing, Request, Validators,
    };
    use super::{Body, Exchanged, Internet, WinHttp, header, milliseconds};

    const BOOTSTRAP: &str = "https://data.iana.org/rdap/ipv4.json";
    const RELEASE: &str =
        "https://github.com/sapics/ip-location-db/releases/download/latest/user-country-ipv4.mmdb";
    const GITHUB_PAGE: &str = "https://github.com/ipverse/as-metadata";
    const STEAM_RELAYS: &str = "https://api.steampowered.com/ISteamApps/GetSDRConfig/v1/?appid=730";
    const MULLVAD_RELAYS: &str = "https://api.mullvad.net/www/relays/all/";
    const WHILE_CAPTURING: Ceiling = Ceiling(5_000_000);
    const BETWEEN_COMPRESSED_AND_DECODED_BOOTSTRAP: Ceiling = Ceiling(1_000);
    const WINHTTP_CALLBACK_FLAG_HANDLES: u32 =
        WINHTTP_CALLBACK_STATUS_HANDLE_CREATED | WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING;
    const PATIENCE: Duration = Duration::from_secs(5);

    fn address(text: &str) -> HttpsAddress {
        HttpsAddress::parse(text).expect("the test address is HTTPS")
    }

    fn fetch(
        http: &mut Http,
        validators: &Validators,
        conditional: Conditional,
        ceiling: Ceiling,
        sink: &mut Vec<u8>,
    ) -> Result<Fetched, FetchError> {
        http.fetch(
            &Request {
                address: &address(BOOTSTRAP),
                validators,
                conditional,
                ceiling,
                accept: Accept::Anything,
                budget: Duration::from_secs(30),
                stop: None,
            },
            sink,
        )
    }

    fn statistic(request: &Internet, entry: WINHTTP_REQUEST_STAT_ENTRY) -> u64 {
        let mut statistics = WINHTTP_REQUEST_STATS {
            cStats: u32::try_from(WinHttpRequestStatLast.0).expect("a small count"),
            ..WINHTTP_REQUEST_STATS::default()
        };
        let mut length = u32::try_from(size_of::<WINHTTP_REQUEST_STATS>()).expect("a small size");
        unsafe {
            WinHttpQueryOption(
                request.0,
                WINHTTP_OPTION_REQUEST_STATS,
                Some((&raw mut statistics).cast()),
                &raw mut length,
            )
        }
        .expect("WinHTTP keeps statistics for the request");
        statistics.rgullStats[usize::try_from(entry.0).expect("a small index")]
    }

    fn request_headers_size(http: &WinHttp, page: &HttpsAddress) -> u64 {
        let exchanged = http
            .send(&Outgoing {
                address: page,
                headers: vec![],
                budget: Duration::from_secs(30),
            })
            .expect("GitHub answers");
        statistic(&exchanged.request, WinHttpRequestHeadersSize)
    }

    #[test]
    fn times_each_http_stage_within_the_request_budget() {
        assert_eq!(milliseconds(Duration::from_millis(250)), 250);
        assert_eq!(milliseconds(Duration::from_hours(1)), 30_000);
        assert_eq!(milliseconds(Duration::ZERO), 1);
        let http = WinHttp::open().expect("WinHTTP opens");
        for budget in [
            Duration::ZERO,
            Duration::from_secs(5),
            Duration::from_hours(1),
        ] {
            http.session
                .set_timeouts(milliseconds(budget))
                .expect("WinHTTP takes the timeouts");
        }
    }

    #[test]
    fn answers_unchanged_when_the_rdap_bootstrap_has_not_changed() {
        let mut http = Http::new(Box::new(WinHttp::open().expect("WinHTTP opens")));
        let mut list = Vec::new();
        let Ok(Fetched::Changed { validators, bytes }) = fetch(
            &mut http,
            &Validators::default(),
            Conditional::Unconditional,
            WHILE_CAPTURING,
            &mut list,
        ) else {
            panic!("IANA sends the bootstrap");
        };
        assert_eq!(bytes, u64::try_from(list.len()).expect("a small list"));
        assert!(list.starts_with(b"{"));
        assert!(validators.entity_tag.is_some());
        let only_date = Validators {
            entity_tag: None,
            last_modified: validators.last_modified.clone(),
        };
        assert!(only_date.last_modified.is_some());
        for validators in [&validators, &only_date] {
            let mut unchanged = Vec::new();
            assert_eq!(
                fetch(
                    &mut http,
                    validators,
                    Conditional::IfChanged,
                    WHILE_CAPTURING,
                    &mut unchanged
                ),
                Ok(Fetched::Unchanged)
            );
            assert_eq!(unchanged, b"");
        }
    }

    #[test]
    fn stops_a_real_download_at_its_ceiling() {
        let mut http = Http::new(Box::new(WinHttp::open().expect("WinHTTP opens")));
        let mut list = Vec::new();
        assert_eq!(
            fetch(
                &mut http,
                &Validators::default(),
                Conditional::Unconditional,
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
    fn sends_the_query_of_an_address() {
        let mut http = Http::new(Box::new(WinHttp::open().expect("WinHTTP opens")));
        let mut relays = Vec::new();
        let fetched = http.fetch(
            &Request {
                address: &address(STEAM_RELAYS),
                validators: &Validators::default(),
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
    fn downloads_compressed_and_hands_back_decoded_bytes() {
        let http = WinHttp::open().expect("WinHTTP opens");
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
        let compressed = statistic(&body.0.request, WinHttpResponseBodyCompressedSize);
        let decoded = statistic(&body.0.request, WinHttpResponseBodySize);
        assert!(list.starts_with(b"{"));
        assert_eq!(decoded, u64::try_from(list.len()).expect("a small list"));
        assert!(
            0 < compressed && compressed < decoded,
            "{compressed} of {decoded}"
        );
    }

    #[test]
    fn names_sniffer_and_its_version_as_the_user_agent() {
        let http = WinHttp::open().expect("WinHTTP opens");
        let exchanged = http
            .send(&Outgoing {
                address: &address(BOOTSTRAP),
                headers: vec![],
                budget: Duration::from_secs(30),
            })
            .expect("IANA answers");
        assert_eq!(
            header(
                &exchanged.request,
                WINHTTP_QUERY_USER_AGENT | WINHTTP_QUERY_FLAG_REQUEST_HEADERS
            ),
            Some(concat!("Sniffer/", env!("CARGO_PKG_VERSION")).to_owned())
        );
    }

    #[test]
    fn asks_for_rdap_json_when_told_to() {
        let http = WinHttp::open().expect("WinHTTP opens");
        let exchanged = http
            .send(&Outgoing {
                address: &address(BOOTSTRAP),
                headers: vec![Header::AcceptRdapJson],
                budget: Duration::from_secs(30),
            })
            .expect("IANA answers");
        assert_eq!(
            header(
                &exchanged.request,
                WINHTTP_QUERY_ACCEPT | WINHTTP_QUERY_FLAG_REQUEST_HEADERS
            ),
            Some("application/rdap+json".to_owned())
        );
    }

    #[test]
    fn follows_a_release_download_to_its_final_https_address() {
        let mut http = WinHttp::open().expect("WinHTTP opens");
        let incoming = http
            .exchange(&Outgoing {
                address: &address(RELEASE),
                headers: vec![],
                budget: Duration::from_secs(30),
            })
            .expect("GitHub answers");
        assert_eq!(incoming.status, 200);
        assert!(incoming.final_address.starts_with("https://"));
        assert_ne!(incoming.final_address, RELEASE);
    }

    #[test]
    fn downloads_from_a_server_that_asks_for_a_certificate_it_does_not_need() {
        let mut http = Http::new(Box::new(WinHttp::open().expect("WinHTTP opens")));
        let mut relays = Vec::new();
        let fetched = http.fetch(
            &Request {
                address: &address(MULLVAD_RELAYS),
                validators: &Validators::default(),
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
    fn reads_the_content_length_of_a_download_it_does_not_decode() {
        let mut http = WinHttp::open().expect("WinHTTP opens");
        let mut incoming = http
            .exchange(&Outgoing {
                address: &address(RELEASE),
                headers: vec![],
                budget: Duration::from_secs(30),
            })
            .expect("GitHub answers");
        let mut file = Vec::new();
        Read::take(&mut incoming.body, WHILE_CAPTURING.0)
            .read_to_end(&mut file)
            .expect("GitHub sends the file");
        assert_eq!(
            incoming.content_length,
            Some(u64::try_from(file.len()).expect("a small file"))
        );
    }

    #[test]
    fn sends_no_cookie_a_server_set() {
        let page = address(GITHUB_PAGE);
        let without_cookies = request_headers_size(&WinHttp::open().expect("WinHTTP opens"), &page);
        let http = WinHttp::open().expect("WinHTTP opens");
        request_headers_size(&http, &page);
        assert_eq!(request_headers_size(&http, &page), without_cookies);
    }

    #[test]
    fn closes_every_handle_it_opens() {
        static CLOSED: Mutex<BTreeSet<usize>> = Mutex::new(BTreeSet::new());
        static CLOSING: Condvar = Condvar::new();
        extern "system" fn note_closing(
            handle: *mut c_void,
            context: usize,
            status: u32,
            _information: *mut c_void,
            _length: u32,
        ) {
            if status == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING
                && context == (&raw const CLOSED).addr()
                && let Ok(mut closed) = CLOSED.lock()
            {
                closed.insert(handle.addr());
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
        let http = WinHttp::open().expect("WinHTTP opens");
        unsafe {
            WinHttpSetOption(
                Some(http.session.0),
                WINHTTP_OPTION_CONTEXT_VALUE,
                Some(&(&raw const CLOSED).addr().to_ne_bytes()),
            )
        }
        .expect("WinHTTP takes the context its closing callbacks need");
        let previous = unsafe {
            WinHttpSetStatusCallback(
                http.session.0,
                Some(note_closing),
                WINHTTP_CALLBACK_FLAG_HANDLES,
                0,
            )
        };
        assert!(previous.is_none(), "WinHTTP takes the callback");
        let exchanged = http
            .send(&Outgoing {
                address: &address(BOOTSTRAP),
                headers: vec![],
                budget: Duration::from_secs(30),
            })
            .expect("IANA answers");
        let Exchanged {
            request,
            _connection: connection,
        } = &exchanged;
        let request_handle = request.0.addr();
        let connection_handle = connection.0.addr();
        drop(exchanged);
        let exchange_handles = BTreeSet::from([request_handle, connection_handle]);
        assert_eq!(closed_within_patience(&exchange_handles), exchange_handles);
        let every_handle =
            BTreeSet::from([request_handle, connection_handle, http.session.0.addr()]);
        drop(http);
        assert_eq!(closed_within_patience(&every_handle), every_handle);
    }
}
