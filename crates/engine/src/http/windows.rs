#[cfg(test)]
mod tests;

use std::ffi::c_void;
use std::io::{self, Read};
use std::ptr;
use std::time::{Duration, SystemTime};

use sniffer_bindings::{
    HINTERNET, INTERNET_PORT, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
    WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH, WINHTTP_DECOMPRESSION_FLAG_DEFLATE,
    WINHTTP_DECOMPRESSION_FLAG_GZIP, WINHTTP_DISABLE_COOKIES, WINHTTP_FLAG_SECURE,
    WINHTTP_OPTION_AUTOLOGON_POLICY, WINHTTP_OPTION_CLIENT_CERT_CONTEXT,
    WINHTTP_OPTION_DECOMPRESSION, WINHTTP_OPTION_DISABLE_FEATURE,
    WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT, WINHTTP_OPTION_REDIRECT_POLICY,
    WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP, WINHTTP_OPTION_URL,
    WINHTTP_QUERY_RAW_HEADERS_CRLF, WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect,
    WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpQueryOption, WinHttpReadData,
    WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts,
};
use sniffer_bindings::{PCWSTR, w};

use super::{
    Exchange, Header, Headers, HttpsAddress, Incoming, Outgoing, PLATFORM_PATIENCE, Unreached,
};
use crate::message::Message;

const EVERY_ENCODING: i32 = WINHTTP_DECOMPRESSION_FLAG_GZIP | WINHTTP_DECOMPRESSION_FLAG_DEFLATE;

#[derive(Debug)]
struct WinHttpHandle(HINTERNET);

unsafe impl Send for WinHttpHandle {}

impl WinHttpHandle {
    fn new(handle: HINTERNET) -> Result<Self, String> {
        if handle.0.is_null() {
            return Err(sniffer_bindings::Error::from_thread().to_string());
        }
        Ok(Self(handle))
    }

    fn set_option(&self, option: i32, bytes: Option<&[u8]>) -> Result<(), String> {
        let (buffer, length) = match bytes {
            Some(value_bytes) => (
                value_bytes.as_ptr().cast_mut().cast(),
                u32::try_from(value_bytes.len()).map_err(|error| error.to_string())?,
            ),
            None => (ptr::null_mut(), 0),
        };
        unsafe { WinHttpSetOption(Some(self.0), option.cast_unsigned(), buffer, length) }
            .ok()
            .map_err(|error| error.to_string())
    }
}

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        let _ignored = unsafe { WinHttpCloseHandle(self.0) };
    }
}

#[derive(Debug)]
struct HttpSession(WinHttpHandle);

impl HttpSession {
    fn open() -> Result<Self, String> {
        Self::open_with(WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY)
    }

    fn open_with(access: i32) -> Result<Self, String> {
        let agent = wide(concat!("Sniffer/", env!("CARGO_PKG_VERSION")));
        let session = Self(WinHttpHandle::new(unsafe {
            WinHttpOpen(
                PCWSTR(agent.as_ptr()),
                access.cast_unsigned(),
                PCWSTR::null(),
                PCWSTR::null(),
                0,
            )
        })?);
        session.0.set_option(
            WINHTTP_OPTION_DECOMPRESSION,
            Some(&EVERY_ENCODING.to_ne_bytes()),
        )?;
        session.0.set_option(
            WINHTTP_OPTION_REDIRECT_POLICY,
            Some(&WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP.to_ne_bytes()),
        )?;
        Ok(session)
    }

    fn set_timeouts(&self, milliseconds: i32) -> Result<(), String> {
        unsafe {
            WinHttpSetTimeouts(
                self.0.0,
                milliseconds,
                milliseconds,
                milliseconds,
                milliseconds,
            )
        }
        .ok()
        .map_err(|error| error.to_string())?;
        self.0.set_option(
            WINHTTP_OPTION_RECEIVE_RESPONSE_TIMEOUT,
            Some(&milliseconds.cast_unsigned().to_ne_bytes()),
        )
    }

    fn connect(&self, address: &HttpsAddress) -> Result<HttpConnection, String> {
        let host = wide(address.host().text());
        Ok(HttpConnection(WinHttpHandle::new(unsafe {
            WinHttpConnect(
                self.0.0,
                PCWSTR(host.as_ptr()),
                INTERNET_PORT(address.port()),
                0,
            )
        })?))
    }

    #[cfg(test)]
    fn handle(&self) -> HINTERNET {
        self.0.0
    }
}

struct HttpConnection(WinHttpHandle);

impl HttpConnection {
    fn get(&self, address: &HttpsAddress) -> Result<ExchangeRequest, String> {
        self.open(address, WINHTTP_FLAG_SECURE)
    }

    fn open(&self, address: &HttpsAddress, flags: i32) -> Result<ExchangeRequest, String> {
        let object = wide(address.object());
        let request = ExchangeRequest(WinHttpHandle::new(unsafe {
            WinHttpOpenRequest(
                self.0.0,
                w!("GET"),
                PCWSTR(object.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                None,
                flags.cast_unsigned(),
            )
        })?);
        request.0.set_option(
            WINHTTP_OPTION_DISABLE_FEATURE,
            Some(&WINHTTP_DISABLE_COOKIES.to_ne_bytes()),
        )?;
        request.0.set_option(
            WINHTTP_OPTION_AUTOLOGON_POLICY,
            Some(&WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH.to_ne_bytes()),
        )?;
        if flags & WINHTTP_FLAG_SECURE == WINHTTP_FLAG_SECURE {
            request
                .0
                .set_option(WINHTTP_OPTION_CLIENT_CERT_CONTEXT, None)?;
        }
        Ok(request)
    }

    #[cfg(test)]
    fn handle(&self) -> HINTERNET {
        self.0.0
    }
}

struct ExchangeRequest(WinHttpHandle);

impl ExchangeRequest {
    fn send(&self, headers: &[Header]) -> Result<(), String> {
        let encoded_headers: Vec<u16> = headers
            .iter()
            .map(Header::line)
            .collect::<String>()
            .encode_utf16()
            .collect();
        let request_headers = (!encoded_headers.is_empty()).then_some(encoded_headers.as_slice());
        unsafe { WinHttpSendRequest(self.0.0, request_headers, None, 0, 0, 0) }
            .ok()
            .map_err(|error| error.to_string())?;
        unsafe { WinHttpReceiveResponse(self.0.0, ptr::null()) }
            .ok()
            .map_err(|error| error.to_string())
    }

    fn status(&self) -> Option<u16> {
        self.header(WINHTTP_QUERY_STATUS_CODE.cast_unsigned())?
            .parse()
            .ok()
    }

    fn header(&self, kind: u32) -> Option<String> {
        text(|buffer, length| {
            unsafe { WinHttpQueryHeaders(self.0.0, kind, PCWSTR::null(), buffer, length, None) }
                .ok()
        })
        .ok()
    }

    fn final_address(&self) -> Result<String, String> {
        text(|buffer, length| {
            unsafe {
                WinHttpQueryOption(self.0.0, WINHTTP_OPTION_URL.cast_unsigned(), buffer, length)
            }
            .ok()
        })
        .map_err(|error| error.to_string())
    }

    fn headers(&self) -> Headers {
        match self.raw_headers() {
            Ok(raw) => Headers::parse(&raw),
            Err(_) => Headers::default(),
        }
    }

    fn raw_headers(&self) -> Result<String, String> {
        text(|buffer, length| {
            unsafe {
                WinHttpQueryHeaders(
                    self.0.0,
                    WINHTTP_QUERY_RAW_HEADERS_CRLF.cast_unsigned(),
                    PCWSTR::null(),
                    buffer,
                    length,
                    None,
                )
            }
            .ok()
        })
        .map_err(|error| error.to_string())
    }

    fn read(&self, bytes: &mut [u8]) -> io::Result<usize> {
        let mut read = 0;
        unsafe {
            WinHttpReadData(
                self.0.0,
                bytes.as_mut_ptr().cast(),
                u32::try_from(bytes.len()).unwrap_or(u32::MAX),
                &raw mut read,
            )
        }
        .ok()
        .map_err(io::Error::other)?;
        usize::try_from(read).map_err(io::Error::other)
    }

    #[cfg(test)]
    fn handle(&self) -> HINTERNET {
        self.0.0
    }
}

#[derive(Debug)]
pub struct WindowsExchange {
    session: HttpSession,
}

impl WindowsExchange {
    pub fn open() -> Result<Self, String> {
        Ok(Self {
            session: HttpSession::open()?,
        })
    }

    fn send(&self, outgoing: &Outgoing<'_>) -> Result<Exchanged, String> {
        self.session.set_timeouts(milliseconds(outgoing.budget()))?;
        let connection = self.session.connect(outgoing.address)?;
        let request = connection.get(outgoing.address)?;
        request.send(&outgoing.headers)?;
        Ok(Exchanged {
            request,
            connection,
        })
    }
}

impl Exchange for WindowsExchange {
    fn exchange(&mut self, outgoing: &Outgoing<'_>) -> Result<Incoming<'_>, Unreached> {
        let exchanged = self.send(outgoing).map_err(said)?;
        let request = &exchanged.request;
        Ok(Incoming {
            status: request.status().ok_or(Unreached::NoStatusCode)?,
            final_address: request.final_address().map_err(said)?,
            received: SystemTime::now(),
            headers: request.headers(),
            body: Box::new(Body(exchanged)),
        })
    }
}

struct Exchanged {
    request: ExchangeRequest,
    #[cfg_attr(not(test), expect(dead_code, reason = "held until the exchange drops"))]
    connection: HttpConnection,
}

#[cfg(test)]
impl Exchanged {
    fn request(&self) -> &ExchangeRequest {
        &self.request
    }

    fn connection(&self) -> &HttpConnection {
        &self.connection
    }
}

struct Body(Exchanged);

#[cfg(test)]
impl Body {
    fn request(&self) -> &ExchangeRequest {
        &self.0.request
    }
}

impl Read for Body {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.0.request.read(bytes)
    }
}

fn said(reason: String) -> Unreached {
    Unreached::Said(Message::new(reason))
}

fn text(
    query: impl Fn(Option<*mut c_void>, *mut u32) -> sniffer_bindings::Result<()>,
) -> sniffer_bindings::Result<String> {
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

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn milliseconds(budget: Duration) -> i32 {
    i32::try_from(budget.min(PLATFORM_PATIENCE).as_millis())
        .unwrap_or(i32::MAX)
        .max(1)
}
