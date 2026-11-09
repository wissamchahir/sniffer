#[cfg(windows)]
mod windows;

mod date;

use std::fmt;
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

#[cfg(windows)]
pub use windows::WinHttp;

use crate::special;

const SCHEME: &str = "https://";
const HTTPS_PORT: u16 = 443;
const OK: u16 = 200;
const NOT_MODIFIED: u16 = 304;
pub(crate) const NOT_FOUND: u16 = 404;
pub(crate) const TOO_MANY_REQUESTS: u16 = 429;
const IPV6_LITERAL_NAME: [&str; 2] = ["net", "ipv6-literal"];
const ENTITY_TAG: &str = "ETag";
const LAST_MODIFIED: &str = "Last-Modified";
const RETRY_AFTER: &str = "Retry-After";
const CONTENT_LENGTH: &str = "Content-Length";

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct HostName(String);

impl HostName {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        is_domain_name(text).then(|| Self(text.to_ascii_lowercase()))
    }

    pub(crate) fn text(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsAddress {
    text: String,
    host: HostName,
    port: u16,
    object: String,
}

impl fmt::Display for HttpsAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressError {
    NotHttps,
    CarriesAPublicAddress,
}

impl fmt::Display for AddressError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NotHttps => "isn't an HTTPS address with a domain name",
            Self::CarriesAPublicAddress => "carries a public address",
        })
    }
}

impl HttpsAddress {
    pub fn parse(text: &str) -> Result<Self, AddressError> {
        if !(has_https_scheme(text) && is_plain_text(text)) {
            return Err(AddressError::NotHttps);
        }
        let after_scheme = text.get(SCHEME.len()..).unwrap_or_default();
        let (authority, object) = after_scheme
            .find(['/', '?'])
            .map_or((after_scheme, ""), |start| after_scheme.split_at(start));
        let (host, port) = split_port(authority).ok_or(AddressError::NotHttps)?;
        let host = HostName::parse(host).ok_or(AddressError::NotHttps)?;
        Ok(Self {
            text: text.to_owned(),
            host,
            port,
            object: origin_form(object),
        })
    }

    pub fn parse_list(text: &str) -> Result<Self, AddressError> {
        let address = Self::parse(text)?;
        if has_a_public_address(text) {
            return Err(AddressError::CarriesAPublicAddress);
        }
        Ok(address)
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    #[must_use]
    pub(crate) fn host(&self) -> &HostName {
        &self.host
    }

    #[cfg(any(windows, test))]
    #[must_use]
    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    #[must_use]
    pub(crate) fn object(&self) -> &str {
        &self.object
    }

    #[must_use]
    pub(crate) fn with_object(&self, tail: &str) -> Self {
        let separator = if self.text.ends_with('/') { "" } else { "/" };
        Self {
            text: format!("{}{separator}{tail}", self.text),
            host: self.host.clone(),
            port: self.port,
            object: format!("{}/{tail}", self.object.trim_end_matches('/')),
        }
    }
}

fn split_port(authority: &str) -> Option<(&str, u16)> {
    match authority.split_once(':') {
        Some((host, port)) => {
            let is_number = !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit());
            Some((host, port.parse().ok().filter(|_| is_number)?))
        }
        None => Some((authority, HTTPS_PORT)),
    }
}

fn origin_form(object: &str) -> String {
    match object {
        "" => "/".to_owned(),
        object if object.starts_with('/') => object.to_owned(),
        object => format!("/{object}"),
    }
}

fn has_https_scheme(text: &str) -> bool {
    text.get(..SCHEME.len())
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case(SCHEME))
}

fn is_plain_text(text: &str) -> bool {
    text.bytes()
        .all(|byte| byte.is_ascii_graphic() && byte != b'#' && byte != b'%')
}

fn has_a_public_address(text: &str) -> bool {
    text.split(|character: char| !character.is_ascii_digit() && character != '.')
        .any(|run| {
            run.split('.')
                .collect::<Vec<_>>()
                .array_windows()
                .filter_map(dotted_quad)
                .any(special::is_public)
        })
}

fn dotted_quad([first, second, third, fourth]: &[&str; 4]) -> Option<Ipv4Addr> {
    Some(Ipv4Addr::new(
        first.parse().ok()?,
        second.parse().ok()?,
        third.parse().ok()?,
        fourth.parse().ok()?,
    ))
}

fn is_domain_name(host: &str) -> bool {
    host.split('.').all(|label| {
        !label.is_empty()
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    }) && host
        .rsplit('.')
        .next()
        .is_some_and(|last| last.starts_with(|character: char| character.is_ascii_alphabetic()))
        && !is_an_ipv6_literal(host)
}

fn is_an_ipv6_literal(host: &str) -> bool {
    host.rsplit('.')
        .zip(IPV6_LITERAL_NAME)
        .filter(|(label, literal)| label.eq_ignore_ascii_case(literal))
        .count()
        == IPV6_LITERAL_NAME.len()
}

fn is_field_value(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ' || byte == b'\t')
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntityTag(String);

impl EntityTag {
    pub(crate) fn of(text: String) -> Self {
        Self(text)
    }

    pub(crate) fn text(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LastModified(String);

impl LastModified {
    pub(crate) fn of(text: String) -> Self {
        Self(text)
    }

    pub(crate) fn text(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetryAfter(String);

impl RetryAfter {
    pub(crate) fn of(text: String) -> Self {
        Self(text)
    }

    pub(crate) fn text(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Validators {
    pub entity_tag: Option<EntityTag>,
    pub last_modified: Option<LastModified>,
}

impl Validators {
    #[must_use]
    pub fn parse(entity_tag: Option<String>, last_modified: Option<String>) -> Self {
        Self {
            entity_tag: entity_tag
                .filter(|text| is_field_value(text))
                .map(EntityTag::of),
            last_modified: last_modified
                .filter(|text| is_field_value(text))
                .map(LastModified::of),
        }
    }

    fn condition(&self) -> Option<Header> {
        self.entity_tag
            .as_ref()
            .filter(|tag| is_field_value(tag.text()))
            .map(|tag| Header::IfNoneMatch(tag.clone()))
            .or_else(|| {
                self.last_modified
                    .as_ref()
                    .filter(|date| is_field_value(date.text()))
                    .map(|date| Header::IfModifiedSince(date.clone()))
            })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accept {
    Anything,
    RdapJson,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ceiling(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Conditional<'validators> {
    Unconditional,
    IfChanged(&'validators Validators),
}

pub struct Request<'request> {
    pub address: &'request HttpsAddress,
    pub conditional: Conditional<'request>,
    pub ceiling: Ceiling,
    pub accept: Accept,
    pub budget: Duration,
    pub stop: Option<&'request AtomicBool>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fetched {
    Changed { validators: Validators },
    Unchanged,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchError {
    Stack(String),
    Unreachable(String),
    RefusedRedirect,
    LeftHttps(String),
    Status { code: u16, wait: Option<Duration> },
    TooLarge(Ceiling),
    Interrupted(String),
    TimedOut,
    Stopped,
    Lost,
    Unsaved(String),
}

pub trait Exchange: Send {
    fn exchange(&mut self, outgoing: &Outgoing<'_>) -> Result<Incoming<'_>, String>;
}

pub struct Outgoing<'request> {
    address: &'request HttpsAddress,
    headers: Vec<Header>,
    budget: Duration,
}

impl<'request> Outgoing<'request> {
    #[must_use]
    pub fn new(address: &'request HttpsAddress, headers: Vec<Header>, budget: Duration) -> Self {
        Self {
            address,
            headers,
            budget,
        }
    }

    #[must_use]
    pub fn address(&self) -> &HttpsAddress {
        self.address
    }

    #[must_use]
    pub fn headers(&self) -> &[Header] {
        &self.headers
    }

    #[must_use]
    pub fn budget(&self) -> Duration {
        self.budget
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Header {
    AcceptRdapJson,
    IfNoneMatch(EntityTag),
    IfModifiedSince(LastModified),
}

impl Header {
    #[must_use]
    pub fn line(&self) -> String {
        match self {
            Self::AcceptRdapJson => "Accept: application/rdap+json\r\n".to_owned(),
            Self::IfNoneMatch(tag) => format!("If-None-Match: {}\r\n", tag.text()),
            Self::IfModifiedSince(date) => format!("If-Modified-Since: {}\r\n", date.text()),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Headers {
    pub entity_tag: Option<EntityTag>,
    pub last_modified: Option<LastModified>,
    pub retry_after: Option<RetryAfter>,
    pub content_length: Option<u64>,
}

impl Headers {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let mut headers = Self::default();
        for line in raw.split('\n') {
            let Some((name, field)) = line.trim_end_matches('\r').split_once(':') else {
                continue;
            };
            let field = field.trim();
            if name.eq_ignore_ascii_case(ENTITY_TAG) {
                headers
                    .entity_tag
                    .get_or_insert_with(|| EntityTag::of(field.to_owned()));
            } else if name.eq_ignore_ascii_case(LAST_MODIFIED) {
                headers
                    .last_modified
                    .get_or_insert_with(|| LastModified::of(field.to_owned()));
            } else if name.eq_ignore_ascii_case(RETRY_AFTER) {
                headers
                    .retry_after
                    .get_or_insert_with(|| RetryAfter::of(field.to_owned()));
            } else if name.eq_ignore_ascii_case(CONTENT_LENGTH) {
                headers.content_length = headers.content_length.or_else(|| field.parse().ok());
            }
        }
        headers
    }
}

pub struct Incoming<'response> {
    status: u16,
    final_address: String,
    received: SystemTime,
    headers: Headers,
    body: Box<dyn Read + 'response>,
}

impl<'response> Incoming<'response> {
    #[must_use]
    pub fn new(
        status: u16,
        final_address: String,
        received: SystemTime,
        headers: Headers,
        body: Box<dyn Read + 'response>,
    ) -> Self {
        Self {
            status,
            final_address,
            received,
            headers,
            body,
        }
    }
}

pub struct Http {
    exchange: Box<dyn Exchange>,
}

impl Http {
    #[must_use]
    pub fn new(exchange: Box<dyn Exchange>) -> Self {
        Self { exchange }
    }

    pub fn fetch(
        &mut self,
        request: &Request<'_>,
        sink: &mut dyn Write,
    ) -> Result<Fetched, FetchError> {
        if request
            .stop
            .is_some_and(|stop| stop.load(Ordering::Acquire))
        {
            return Err(FetchError::Stopped);
        }
        let deadline = Instant::now().checked_add(request.budget);
        let condition = match request.conditional {
            Conditional::Unconditional => None,
            Conditional::IfChanged(validators) => validators.condition(),
        };
        let has_sent_a_validator = condition.is_some();
        let outgoing = Outgoing {
            address: request.address,
            headers: accept(request.accept)
                .into_iter()
                .chain(condition)
                .collect(),
            budget: request.budget,
        };
        let Incoming {
            status,
            final_address,
            received,
            headers,
            mut body,
        } = self
            .exchange
            .exchange(&outgoing)
            .map_err(FetchError::Unreachable)?;
        if HttpsAddress::parse(&final_address).is_err() {
            return Err(FetchError::LeftHttps(final_address));
        }
        if is_overdue(deadline) {
            return Err(FetchError::TimedOut);
        }
        match status {
            NOT_MODIFIED if has_sent_a_validator => Ok(Fetched::Unchanged),
            OK => {
                receive(
                    &mut body,
                    headers.content_length,
                    request.ceiling,
                    sink,
                    deadline,
                    request.stop,
                )?;
                Ok(Fetched::Changed {
                    validators: Validators {
                        entity_tag: headers.entity_tag.filter(|tag| is_field_value(tag.text())),
                        last_modified: headers
                            .last_modified
                            .filter(|date| is_field_value(date.text())),
                    },
                })
            }
            status if is_unhandled_redirect(status) => Err(FetchError::RefusedRedirect),
            code => {
                drop(body);
                Err(FetchError::Status {
                    code,
                    wait: headers
                        .retry_after
                        .and_then(|text| wait_asked_for(text.text(), received)),
                })
            }
        }
    }
}

fn is_unhandled_redirect(status: u16) -> bool {
    matches!(status, 300..=303 | 305..=399)
}

fn accept(accept: Accept) -> Option<Header> {
    match accept {
        Accept::Anything => None,
        Accept::RdapJson => Some(Header::AcceptRdapJson),
    }
}

fn receive(
    body: &mut dyn Read,
    content_length: Option<u64>,
    ceiling: Ceiling,
    sink: &mut dyn Write,
    deadline: Option<Instant>,
    stop: Option<&AtomicBool>,
) -> Result<u64, FetchError> {
    let mut saving = Saving::Writing(sink);
    let mut guarded = Guarded {
        body,
        deadline,
        stop,
        reached: None,
    };
    let bytes = match io::copy(
        &mut (&mut guarded).take(ceiling.0.saturating_add(1)),
        &mut saving,
    ) {
        Ok(bytes) => bytes,
        Err(error) => {
            return Err(guarded
                .reached
                .take()
                .unwrap_or_else(|| saving.failure(&error)));
        }
    };
    if bytes > ceiling.0 {
        return Err(FetchError::TooLarge(ceiling));
    }
    if let Some(promised) = content_length.filter(|promised| *promised != bytes) {
        return Err(FetchError::Interrupted(format!(
            "the server promised {promised} bytes and sent {bytes}"
        )));
    }
    saving.flush().map_err(|error| saving.failure(&error))?;
    Ok(bytes)
}

struct Guarded<'body> {
    body: &'body mut dyn Read,
    deadline: Option<Instant>,
    stop: Option<&'body AtomicBool>,
    reached: Option<FetchError>,
}

impl Read for Guarded<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if self.stop.is_some_and(|stop| stop.load(Ordering::Acquire)) {
            self.reached = Some(FetchError::Stopped);
            return Err(io::Error::other("a capture started"));
        }
        if is_overdue(self.deadline) {
            self.reached = Some(FetchError::TimedOut);
            return Err(io::Error::other("the request passed its budget"));
        }
        self.body.read(bytes)
    }
}

fn is_overdue(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|deadline| Instant::now() >= deadline)
}

enum Saving<'sink> {
    Writing(&'sink mut dyn Write),
    Failed,
}

impl Saving<'_> {
    fn failure(&self, error: &io::Error) -> FetchError {
        match self {
            Self::Failed => FetchError::Unsaved(error.to_string()),
            Self::Writing(_) => FetchError::Interrupted(error.to_string()),
        }
    }
}

impl Write for Saving<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = match self {
            Self::Writing(sink) => sink.write(bytes),
            Self::Failed => return Err(io::Error::other("the save already failed")),
        };
        match written {
            Ok(written) if written > 0 => Ok(written),
            Ok(_) => {
                *self = Self::Failed;
                Ok(0)
            }
            Err(error) => {
                *self = Self::Failed;
                Err(error)
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let flushed = match self {
            Self::Writing(sink) => sink.flush(),
            Self::Failed => return Err(io::Error::other("the save already failed")),
        };
        if let Some(error) = flushed.err() {
            *self = Self::Failed;
            return Err(error);
        }
        Ok(())
    }
}

fn wait_asked_for(text: &str, received: SystemTime) -> Option<Duration> {
    if text.bytes().all(|byte| byte.is_ascii_digit()) {
        return text.parse().ok().map(Duration::from_secs);
    }
    date::http_date(text, received).map(|at| at.duration_since(received).unwrap_or(Duration::ZERO))
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read, Write};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use crate::time::Date;

    use super::{
        Accept, AddressError, Ceiling, Conditional, EntityTag, Exchange, FetchError, Fetched,
        Header, Headers, Http, HttpsAddress, Incoming, LastModified, Outgoing, Request, RetryAfter,
        Saving, Validators, date::http_date, wait_asked_for,
    };

    const LIST: &str = "https://data.iana.org/rdap/ipv4.json";
    const RFC_9110_DATE: &str = "Sun, 06 Nov 1994 08:49:37 GMT";
    const RFC_9110_DATE_SECONDS: u64 = 784_111_777;
    const RECEIVED_SECONDS: u64 = 1_794_009_600;

    type Heard = (String, Vec<Header>);

    #[test]
    fn reads_a_host_as_one_value_whatever_its_casing() {
        let upper = HttpsAddress::parse("https://RDAP.Example.NET/rdap").expect("an HTTPS address");
        let lower = HttpsAddress::parse("https://rdap.example.net/rdap").expect("an HTTPS address");
        assert_eq!(upper.host(), lower.host());
        assert_eq!(upper.host().text(), "rdap.example.net");
        assert_eq!(super::HostName::parse("rdap.example.net/rdap"), None);
    }

    #[test]
    fn carries_the_request_budget() {
        let address = HttpsAddress::parse(LIST).expect("an HTTPS address");
        let outgoing = Outgoing::new(&address, vec![], Duration::from_secs(30));
        assert_eq!(outgoing.budget(), Duration::from_secs(30));
    }

    #[derive(Clone, Copy)]
    enum Shape {
        Whole,
        Endless,
        Broken,
        Trickling,
        Stopping,
    }

    #[derive(Clone)]
    struct Server {
        answer: Result<u16, String>,
        final_address: String,
        headers: Headers,
        received: SystemTime,
        body: Vec<u8>,
        shape: Shape,
        stop: Arc<AtomicBool>,
        reads: Arc<AtomicUsize>,
        heard: Arc<Mutex<Vec<Heard>>>,
    }

    impl Server {
        fn answering(status: u16, body: &[u8]) -> Self {
            Self {
                answer: Ok(status),
                final_address: LIST.to_owned(),
                headers: Headers::default(),
                received: UNIX_EPOCH + Duration::from_secs(RECEIVED_SECONDS),
                body: body.to_vec(),
                shape: Shape::Whole,
                stop: Arc::default(),
                reads: Arc::default(),
                heard: Arc::default(),
            }
        }

        fn heard(&self) -> Vec<Heard> {
            self.heard
                .lock()
                .expect("the fake server's log is readable")
                .clone()
        }
    }

    impl Exchange for Server {
        fn exchange(&mut self, outgoing: &Outgoing<'_>) -> Result<Incoming<'_>, String> {
            self.heard
                .lock()
                .expect("the fake server's log is writable")
                .push((outgoing.address.text().to_owned(), outgoing.headers.clone()));
            let start: Box<dyn Read> = Box::new(io::Cursor::new(self.body.clone()));
            let body: Box<dyn Read> = match self.shape {
                Shape::Trickling => Box::new(Trickle),
                Shape::Stopping => Box::new(Stopping {
                    stop: Arc::clone(&self.stop),
                    reads: Arc::clone(&self.reads),
                }),
                Shape::Endless => Box::new(start.chain(io::repeat(b'x'))),
                Shape::Broken => Box::new(start.chain(Broken)),
                Shape::Whole => start,
            };
            Ok(Incoming {
                status: self.answer.clone()?,
                final_address: self.final_address.clone(),
                received: self.received,
                headers: self.headers.clone(),
                body,
            })
        }
    }

    struct Trickle;

    impl Read for Trickle {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            std::thread::sleep(Duration::from_millis(1));
            Ok(bytes.get_mut(..1).map_or(0, |first| {
                first[0] = b'x';
                1
            }))
        }
    }

    struct Stopping {
        stop: Arc<AtomicBool>,
        reads: Arc<AtomicUsize>,
    }

    impl Read for Stopping {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            self.stop.store(true, Ordering::Release);
            Ok(bytes.get_mut(..1).map_or(0, |first| {
                first[0] = b'x';
                1
            }))
        }
    }

    struct Broken;

    impl Read for Broken {
        fn read(&mut self, _bytes: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::ConnectionReset))
        }
    }

    #[derive(Default)]
    struct Disk {
        saved: Vec<u8>,
        is_full: bool,
        is_out_of_room: bool,
        is_unflushable: bool,
    }

    impl Write for Disk {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.is_full {
                return Err(io::Error::from(io::ErrorKind::StorageFull));
            }
            if self.is_out_of_room {
                return Ok(0);
            }
            self.saved.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.is_unflushable {
                return Err(io::Error::from(io::ErrorKind::StorageFull));
            }
            Ok(())
        }
    }

    fn address(text: &str) -> HttpsAddress {
        HttpsAddress::parse(text).expect("the test address is HTTPS")
    }

    fn fetch(
        server: &Server,
        validators: &Validators,
        is_conditional: bool,
        ceiling: Ceiling,
        disk: &mut Disk,
    ) -> Result<Fetched, FetchError> {
        let list = address(LIST);
        let conditional = if is_conditional {
            Conditional::IfChanged(validators)
        } else {
            Conditional::Unconditional
        };
        Http::new(Box::new(server.clone())).fetch(
            &Request {
                address: &list,
                conditional,
                ceiling,
                accept: Accept::Anything,
                budget: Duration::from_secs(30),
                stop: None,
            },
            disk,
        )
    }

    fn fetch_once(server: &Server) -> Result<Fetched, FetchError> {
        fetch(
            server,
            &Validators::default(),
            false,
            Ceiling(u64::MAX),
            &mut Disk::default(),
        )
    }

    fn fetch_with(
        server: &Server,
        budget: Duration,
        stop: Option<&AtomicBool>,
    ) -> Result<Fetched, FetchError> {
        let list = address(LIST);
        Http::new(Box::new(server.clone())).fetch(
            &Request {
                address: &list,
                conditional: Conditional::Unconditional,
                ceiling: Ceiling(1_000),
                accept: Accept::Anything,
                budget,
                stop,
            },
            &mut Disk::default(),
        )
    }

    fn both_validators() -> Validators {
        Validators::parse(Some("\"tag\"".to_owned()), Some(RFC_9110_DATE.to_owned()))
    }

    #[test]
    fn keeps_an_https_address_as_written() {
        assert_eq!(address(LIST).text(), LIST);
        assert_eq!(
            address("https://data.iana.org:443/rdap/ipv4.json?at=@now").text(),
            "https://data.iana.org:443/rdap/ipv4.json?at=@now"
        );
        assert_eq!(
            address("HTTPS://data.iana.org/rdap/ipv4.json").text(),
            "HTTPS://data.iana.org/rdap/ipv4.json"
        );
    }

    #[test]
    fn refuses_an_address_that_is_not_https_with_a_host() {
        for text in [
            "http://data.iana.org/rdap/ipv4.json",
            "ftp://data.iana.org/rdap/ipv4.json",
            "https:/data.iana.org/rdap/ipv4.json",
            "data.iana.org/rdap/ipv4.json",
            "https://",
            "https:///rdap/ipv4.json",
            "https://?query",
            "https://#fragment",
            "https://:443/rdap/ipv4.json",
            "https://user@data.iana.org/rdap/ipv4.json",
            "https://data.iana.org/rdap/ipv4.json#services",
            "https://data.iana.org/rdap/ipv4.json\r\nCookie: session=1",
            "https://data.iana.org/rdap/ipv 4.json",
            "",
        ] {
            assert_eq!(
                HttpsAddress::parse(text),
                Err(AddressError::NotHttps),
                "{text}"
            );
        }
    }

    #[test]
    fn refuses_a_list_address_that_carries_a_public_ipv4_address() {
        for text in [
            "https://rdap.arin.net/registry/ip/8.8.8.8",
            "https://rdap.arin.net/registry?ip=8.8.8.8&format=json",
            "https://rdap.arin.net/registry/ip/008.008.008.008",
            "https://rdap.arin.net/registry/v10.8.8.8.8",
        ] {
            assert_eq!(
                HttpsAddress::parse_list(text),
                Err(AddressError::CarriesAPublicAddress),
                "{text}"
            );
        }
    }

    #[test]
    fn refuses_a_port_that_cannot_be_a_network_port() {
        assert_eq!(
            HttpsAddress::parse("https://data.iana.org:65536/rdap/ipv4.json"),
            Err(AddressError::NotHttps)
        );
        assert_eq!(
            HttpsAddress::parse("https://data.iana.org:+443/rdap/ipv4.json"),
            Err(AddressError::NotHttps)
        );
    }

    #[test]
    fn splits_an_https_address_into_its_host_port_and_object() {
        let list = address(LIST);
        assert_eq!(list.host().text(), "data.iana.org");
        assert_eq!(list.port(), 443);
        assert_eq!(list.object(), "/rdap/ipv4.json");
        let ported = address("https://rdap.example.net:8443/rdap?format=json");
        assert_eq!(ported.host().text(), "rdap.example.net");
        assert_eq!(ported.port(), 8443);
        assert_eq!(ported.object(), "/rdap?format=json");
        assert_eq!(address("https://rdap.example.net").object(), "/");
        assert_eq!(
            address("https://rdap.example.net?format=json").object(),
            "/?format=json"
        );
    }

    #[test]
    fn says_why_an_address_is_refused() {
        assert_eq!(
            AddressError::NotHttps.to_string(),
            "isn't an HTTPS address with a domain name"
        );
        assert_eq!(
            AddressError::CarriesAPublicAddress.to_string(),
            "carries a public address"
        );
    }

    #[test]
    fn refuses_a_host_that_is_not_a_domain_name() {
        for text in [
            "https://134744072/",
            "https://8.8.8.8/",
            "https://8.8.8.8./",
            "https://0x08080808/",
            "https://0x8.0x8.0x8.0x8/",
            "https://8.8.2056/",
            "https://8.526344/",
            "https://010.010.010.010/",
            "https://0b1000.8.8.8/",
            "https://192.168.1.1/",
            "https://[::ffff:808:808]/",
            "https://[::ffff:8.8.8.8]/",
            "https://[64:ff9b::808:808]/",
            "https://0--1.ipv6-literal.net/",
            "https://2001-4860-4860--8888.IPV6-LITERAL.NET/",
            "https://ipv6-literal.net/",
            "https://data..iana.org/rdap/ipv4.json",
            "https://data.iana.org:/rdap/ipv4.json",
            "https://data.iana.org:4a3/rdap/ipv4.json",
            "https://data.iana.org:443:443/rdap/ipv4.json",
            "https://data.iana.org\\@134744072/",
        ] {
            assert_eq!(
                HttpsAddress::parse(text),
                Err(AddressError::NotHttps),
                "{text}"
            );
        }
    }

    #[test]
    fn refuses_percent_encoding() {
        for text in [
            "https://rdap.arin.net/registry/ip/8%2E8%2E8%2E8",
            "https://%38.%38.%38.%38/",
            "https://8%2e8%2e8%2e8/",
            "https://data.iana.org/?ip=8%2e8%2e8%2e8",
        ] {
            assert_eq!(
                HttpsAddress::parse(text),
                Err(AddressError::NotHttps),
                "{text}"
            );
        }
    }

    #[test]
    fn keeps_the_address_of_every_list_sniffer_downloads() {
        for text in [
            "https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv",
            "https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv",
            "https://api.steampowered.com/ISteamApps/GetSDRConfig/v1/?appid=730",
            "https://api.nordvpn.com/v1/servers?limit=10000&fields[servers.station]&fields[servers.ipv6_station]",
            "https://api.mullvad.net/www/relays/all/",
            "https://serverlist.piaservers.net/vpninfo/servers/v6",
            "https://api.ivpn.net/v5/servers.json",
            "https://assets.windscribe.com/serverlist/desktop/1/1",
            "https://www.gstatic.com/vpn/geofeed",
            "https://ip-ranges.amazonaws.com/ip-ranges.json",
            "https://www.gstatic.com/ipranges/cloud.json",
            "https://www.microsoft.com/en-us/download/details.aspx?id=56519",
            "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json",
            "https://www.digitalocean.com/geo/google.csv",
            "https://geoip.linode.com/",
            "https://geofeed.constant.com/",
            "https://www.cloudflare.com/ips-v4",
            "https://api.fastly.com/public-ip-list",
            "https://github.com/ipverse/as-metadata",
            "https://github.com/brianhama/bad-asn-list",
            "https://geoip.starlinkisp.net/feed.csv",
            "https://data.iana.org/rdap/ipv4.json",
            "https://stats.labs.apnic.net/aspop/?f=c",
            "https://github.com/sapics/ip-location-db/releases/tag/latest",
            "https://db-ip.com/db/download/ip-to-city-lite",
            "https://standards-oui.ieee.org/oui/oui.csv",
        ] {
            assert_eq!(address(text).text(), text);
        }
    }

    #[test]
    fn keeps_an_address_whose_numbers_are_not_a_public_ipv4_address() {
        for text in [
            "https://rdap.arin.net/registry/ip/192.168.1.20",
            "https://rdap.arin.net/registry/ip/10.0.0.1",
            "https://github.com/sapics/ip-location-db/releases/download/v1.2.3/a.csv",
            "https://rdap.arin.net/registry/ip/8.8.8.256",
            "https://rdap.arin.net/registry/ip/8.8..8.8",
        ] {
            assert_eq!(address(text).text(), text);
        }
    }

    #[test]
    fn asks_for_rdap_json_only_for_rdap() {
        let server = Server::answering(200, b"{}");
        let lookup = address("https://rdap.arin.net/registry/ip/8.8.8.8");
        let mut http = Http::new(Box::new(server.clone()));
        for accept in [Accept::RdapJson, Accept::Anything] {
            let fetched = http.fetch(
                &Request {
                    address: &lookup,
                    conditional: Conditional::Unconditional,
                    ceiling: Ceiling(u64::MAX),
                    accept,
                    budget: Duration::from_secs(30),
                    stop: None,
                },
                &mut Disk::default(),
            );
            assert!(matches!(fetched, Ok(Fetched::Changed { .. })));
        }
        let asked = "https://rdap.arin.net/registry/ip/8.8.8.8".to_owned();
        assert_eq!(
            server.heard(),
            [
                (asked.clone(), vec![Header::AcceptRdapJson]),
                (asked, vec![])
            ]
        );
    }

    #[test]
    fn asks_whether_a_list_changed_with_its_entity_tag_first() {
        let server = Server::answering(200, b"list");
        let only_date = Validators::parse(None, Some(RFC_9110_DATE.to_owned()));
        for validators in [&both_validators(), &only_date, &Validators::default()] {
            fetch(
                &server,
                validators,
                true,
                Ceiling(u64::MAX),
                &mut Disk::default(),
            )
            .expect("the fake server answers");
        }
        fetch(
            &server,
            &both_validators(),
            false,
            Ceiling(u64::MAX),
            &mut Disk::default(),
        )
        .expect("the fake server answers");
        let headers: Vec<_> = server
            .heard()
            .into_iter()
            .map(|(_, headers)| headers)
            .collect();
        assert_eq!(
            headers,
            [
                vec![Header::IfNoneMatch(EntityTag::of("\"tag\"".to_owned()))],
                vec![Header::IfModifiedSince(LastModified::of(
                    RFC_9110_DATE.to_owned()
                ))],
                vec![],
                vec![]
            ]
        );
    }

    #[test]
    fn skips_a_validator_that_cannot_be_a_header() {
        let server = Server::answering(200, b"list");
        for entity_tag in ["", "\"tag\"\r\nCookie: session=1"] {
            let validators =
                Validators::parse(Some(entity_tag.to_owned()), Some(RFC_9110_DATE.to_owned()));
            fetch(
                &server,
                &validators,
                true,
                Ceiling(u64::MAX),
                &mut Disk::default(),
            )
            .expect("the fake server answers");
        }
        let headers: Vec<_> = server
            .heard()
            .into_iter()
            .map(|(_, headers)| headers)
            .collect();
        assert_eq!(
            headers,
            [
                vec![Header::IfModifiedSince(LastModified::of(
                    RFC_9110_DATE.to_owned()
                ))],
                vec![Header::IfModifiedSince(LastModified::of(
                    RFC_9110_DATE.to_owned()
                ))]
            ]
        );
    }

    #[test]
    fn reads_the_response_headers_it_needs_from_one_raw_block() {
        let raw = concat!(
            "HTTP/1.1 200 OK\r\n",
            "ETag: \"tag\"\r\n",
            "Last-Modified: Sun, 06 Nov 1994 08:49:37 GMT\r\n",
            "Retry-After: 120\r\n",
            "Content-Length: 1000\r\n",
            "\r\n",
        );
        assert_eq!(
            Headers::parse(raw),
            Headers {
                entity_tag: Some(EntityTag::of("\"tag\"".to_owned())),
                last_modified: Some(LastModified::of(RFC_9110_DATE.to_owned())),
                retry_after: Some(RetryAfter::of("120".to_owned())),
                content_length: Some(1_000),
            }
        );
    }

    #[test]
    fn reads_a_header_name_whatever_its_case_and_keeps_the_first() {
        let raw = concat!(
            "etag: \"first\"\r\n",
            "ETag: \"second\"\r\n",
            "content-length: 12\r\n",
            "Content-Length: 34\r\n",
            "X-Other: 1\r\n",
            "not a header\r\n",
        );
        assert_eq!(
            Headers::parse(raw),
            Headers {
                entity_tag: Some(EntityTag::of("\"first\"".to_owned())),
                content_length: Some(12),
                ..Headers::default()
            }
        );
        assert_eq!(Headers::parse(""), Headers::default());
    }

    #[test]
    fn saves_a_changed_list_with_its_new_validators() {
        let mut server = Server::answering(200, b"new list");
        server.headers.entity_tag = Some(EntityTag::of("\"new\"".to_owned()));
        server.headers.last_modified = Some(LastModified::of(RFC_9110_DATE.to_owned()));
        let mut disk = Disk::default();
        let fetched = fetch(
            &server,
            &both_validators(),
            true,
            Ceiling(u64::MAX),
            &mut disk,
        );
        assert_eq!(
            fetched,
            Ok(Fetched::Changed {
                validators: Validators::parse(
                    Some("\"new\"".to_owned()),
                    Some(RFC_9110_DATE.to_owned()),
                ),
            })
        );
        assert_eq!(disk.saved, b"new list");
    }

    #[test]
    fn drops_a_received_validator_that_could_start_a_header() {
        let mut server = Server::answering(200, b"list");
        server.headers.entity_tag = Some(EntityTag::of("\"tag\"\r\nCookie: session=1".to_owned()));
        server.headers.last_modified = Some(LastModified::of(RFC_9110_DATE.to_owned()));
        assert_eq!(
            fetch_with(&server, Duration::from_secs(1), None),
            Ok(Fetched::Changed {
                validators: Validators::parse(None, Some(RFC_9110_DATE.to_owned())),
            })
        );
    }

    #[test]
    fn reads_not_modified_as_unchanged_only_after_asking_with_a_validator() {
        let server = Server::answering(304, b"");
        let mut disk = Disk::default();
        assert_eq!(
            fetch(
                &server,
                &both_validators(),
                true,
                Ceiling(u64::MAX),
                &mut disk
            ),
            Ok(Fetched::Unchanged)
        );
        assert_eq!(
            fetch(
                &server,
                &both_validators(),
                false,
                Ceiling(u64::MAX),
                &mut disk
            ),
            Err(FetchError::Status {
                code: 304,
                wait: None
            })
        );
        assert_eq!(disk.saved, b"");
    }

    #[test]
    fn accepts_a_list_exactly_at_its_ceiling() {
        let server = Server::answering(200, b"1234");
        let fetched = fetch(
            &server,
            &Validators::default(),
            false,
            Ceiling(4),
            &mut Disk::default(),
        );
        assert_eq!(
            fetched,
            Ok(Fetched::Changed {
                validators: Validators::default(),
            })
        );
    }

    #[test]
    fn stops_reading_an_endless_list_past_its_ceiling() {
        let mut server = Server::answering(200, b"");
        server.shape = Shape::Endless;
        let mut disk = Disk::default();
        let fetched = fetch(
            &server,
            &Validators::default(),
            false,
            Ceiling(4),
            &mut disk,
        );
        assert_eq!(fetched, Err(FetchError::TooLarge(Ceiling(4))));
        assert!(disk.saved.len() <= 5);
    }

    #[test]
    fn stops_reading_a_body_that_trickles_past_the_request_budget() {
        let mut server = Server::answering(200, b"");
        server.shape = Shape::Trickling;
        let started = Instant::now();
        assert_eq!(
            fetch_with(&server, Duration::from_millis(20), None),
            Err(FetchError::TimedOut)
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn times_out_an_answer_that_arrives_after_the_budget() {
        let server = Server::answering(304, b"");
        let list = address(LIST);
        let fetched = Http::new(Box::new(server)).fetch(
            &Request {
                address: &list,
                conditional: Conditional::IfChanged(&both_validators()),
                ceiling: Ceiling(u64::MAX),
                accept: Accept::Anything,
                budget: Duration::ZERO,
                stop: None,
            },
            &mut Disk::default(),
        );
        assert_eq!(fetched, Err(FetchError::TimedOut));
    }

    #[test]
    fn stops_reading_once_a_capture_starts() {
        let mut server = Server::answering(200, b"");
        server.shape = Shape::Stopping;
        let stop = Arc::clone(&server.stop);
        assert_eq!(
            fetch_with(&server, Duration::from_secs(30), Some(stop.as_ref())),
            Err(FetchError::Stopped)
        );
        assert_eq!(server.reads.load(Ordering::Relaxed), 1);
        let stopped = AtomicBool::new(true);
        let server = Server::answering(200, b"list");
        assert_eq!(
            fetch_with(&server, Duration::from_secs(30), Some(&stopped)),
            Err(FetchError::Stopped)
        );
        assert_eq!(server.heard(), []);
    }

    #[test]
    fn tells_a_broken_download_from_a_failed_save() {
        let mut server = Server::answering(200, b"start");
        server.shape = Shape::Broken;
        assert!(matches!(
            fetch_once(&server),
            Err(FetchError::Interrupted(_))
        ));
        let server = Server::answering(200, b"list");
        for disk in [
            Disk {
                is_full: true,
                ..Disk::default()
            },
            Disk {
                is_out_of_room: true,
                ..Disk::default()
            },
            Disk {
                is_unflushable: true,
                ..Disk::default()
            },
        ] {
            let mut disk = disk;
            let fetched = fetch(
                &server,
                &Validators::default(),
                false,
                Ceiling(u64::MAX),
                &mut disk,
            );
            assert!(matches!(fetched, Err(FetchError::Unsaved(_))));
        }
    }

    #[test]
    fn refuses_to_save_again_once_the_sink_has_failed() {
        struct Broken {
            attempts: usize,
        }

        impl Write for Broken {
            fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
                self.attempts += 1;
                Err(io::Error::from(io::ErrorKind::StorageFull))
            }

            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::from(io::ErrorKind::StorageFull))
            }
        }

        let mut sink = Broken { attempts: 0 };
        let mut saving = Saving::Writing(&mut sink);
        assert!(saving.write(b"list").is_err());
        assert!(matches!(
            saving.failure(&io::Error::other("the disk is full")),
            FetchError::Unsaved(_)
        ));
        assert!(saving.write(b"more").is_err());
        assert!(saving.flush().is_err());
        assert_eq!(sink.attempts, 1);

        let mut sink = Broken { attempts: 0 };
        let mut saving = Saving::Writing(&mut sink);
        assert!(saving.flush().is_err());
        assert!(matches!(
            saving.failure(&io::Error::other("the disk is full")),
            FetchError::Unsaved(_)
        ));
        assert!(saving.write(b"more").is_err());
        assert_eq!(sink.attempts, 0);

        let mut disk = Vec::new();
        let mut saving = Saving::Writing(&mut disk);
        assert_eq!(saving.write(b"list").ok(), Some(4));
        assert!(saving.flush().is_ok());
        assert_eq!(disk, b"list");
    }

    #[test]
    fn refuses_a_body_that_does_not_match_its_content_length() {
        let mut server = Server::answering(200, &[b'x'; 1_000]);
        let cases = [
            (
                100_000,
                Err(FetchError::Interrupted(
                    "the server promised 100000 bytes and sent 1000".to_owned(),
                )),
            ),
            (
                5,
                Err(FetchError::Interrupted(
                    "the server promised 5 bytes and sent 1000".to_owned(),
                )),
            ),
            (
                1_000,
                Ok(Fetched::Changed {
                    validators: Validators::default(),
                }),
            ),
        ];
        for (content_length, fetched) in cases {
            server.headers.content_length = Some(content_length);
            assert_eq!(fetch_once(&server), fetched, "{content_length}");
        }
    }

    #[test]
    fn refuses_an_answer_that_ended_on_an_address_it_would_not_ask() {
        let mut server = Server::answering(200, b"list");
        for final_address in [
            "http://data.iana.org/rdap/ipv4.json",
            "",
            "https://8.8.8.8/rdap/ipv4.json",
            "https://data..iana.org/rdap/ipv4.json",
        ] {
            server.final_address = final_address.to_owned();
            let mut disk = Disk::default();
            let fetched = fetch(
                &server,
                &Validators::default(),
                false,
                Ceiling(u64::MAX),
                &mut disk,
            );
            assert_eq!(
                fetched,
                Err(FetchError::LeftHttps(final_address.to_owned()))
            );
            assert_eq!(disk.saved, b"");
        }
    }

    #[test]
    fn accepts_an_rdap_answer_redirected_to_another_registry() {
        let mut server = Server::answering(200, b"{}");
        server.final_address = "https://rdap.db.ripe.net/ip/8.8.8.8".to_owned();
        assert!(matches!(fetch_once(&server), Ok(Fetched::Changed { .. })));
    }

    #[test]
    fn refuses_a_redirect_windows_did_not_follow() {
        for status in [301, 302, 303, 307, 308] {
            assert_eq!(
                fetch_once(&Server::answering(status, b"")),
                Err(FetchError::RefusedRedirect)
            );
        }
    }

    #[test]
    fn reports_an_unreachable_server() {
        let mut server = Server::answering(200, b"");
        server.answer = Err("no route".to_owned());
        assert_eq!(
            fetch_once(&server),
            Err(FetchError::Unreachable("no route".to_owned()))
        );
    }

    fn retry_after(server: &mut Server, header: &str) -> Result<Fetched, FetchError> {
        server.headers.retry_after = Some(RetryAfter::of(header.to_owned()));
        fetch_once(server)
    }

    fn unavailable(wait: Option<Duration>) -> Result<Fetched, FetchError> {
        Err(FetchError::Status { code: 503, wait })
    }

    fn time(seconds: i64) -> SystemTime {
        let duration = Duration::from_secs(seconds.unsigned_abs());
        if seconds < 0 {
            UNIX_EPOCH - duration
        } else {
            UNIX_EPOCH + duration
        }
    }

    fn waited(at: i64) -> Duration {
        wait_between(
            i64::try_from(RECEIVED_SECONDS).expect("a small received time"),
            at,
        )
    }

    fn wait_between(received: i64, at: i64) -> Duration {
        time(at)
            .duration_since(time(received))
            .unwrap_or(Duration::ZERO)
    }

    #[test]
    fn reads_retry_after_as_seconds_or_a_date() {
        let mut server = Server::answering(503, b"");
        assert_eq!(
            fetch_once(&server),
            Err(FetchError::Status {
                code: 503,
                wait: None
            })
        );
        let rfc_9110_date = waited(i64::try_from(RFC_9110_DATE_SECONDS).expect("a small date"));
        for (header, read) in [
            ("120", Some(Duration::from_secs(120))),
            ("99999999999999999999", None),
            (RFC_9110_DATE, Some(rfc_9110_date)),
            ("Sunday, 06-Nov-94 08:49:37 GMT", Some(rfc_9110_date)),
            ("Sun Nov  6 08:49:37 1994", Some(rfc_9110_date)),
            ("Sun Nov 06 08:49:37 1994", Some(rfc_9110_date)),
            ("Fri, 31 Dec 1999 23:59:59 GMT", Some(waited(946_684_799))),
            ("Tue, 29 Feb 2000 00:00:00 GMT", Some(waited(951_782_400))),
            ("Wed, 01 Mar 2000 00:00:00 GMT", Some(waited(951_868_800))),
            ("Thu, 29 Feb 2024 00:00:00 GMT", Some(waited(1_709_164_800))),
            (
                "Mon, 01 Jan 1900 00:00:00 GMT",
                Some(waited(-2_208_988_800)),
            ),
            (
                "Thu, 01 Mar 1900 00:00:00 GMT",
                Some(waited(-2_203_891_200)),
            ),
            ("Thu, 31 Dec 1998 23:59:60 GMT", Some(waited(915_148_800))),
            (
                "Fri, 31 Dec 9999 23:59:59 GMT",
                Some(waited(253_402_300_799)),
            ),
        ] {
            assert_eq!(
                retry_after(&mut server, header),
                unavailable(read),
                "{header}"
            );
        }
    }

    #[test]
    fn reads_no_time_from_retry_after_text_that_is_not_a_date() {
        let mut server = Server::answering(503, b"");
        for header in [
            "+120",
            "-1",
            "",
            "Sun",
            "soon",
            "Mon, 06 Nov 1994 08:49:37 GMT",
            "Sun, 01 Jan 1899 00:00:00 GMT",
            "Thu, 29 Feb 1900 00:00:00 GMT",
            "Sun, 29 Feb 2026 00:00:00 GMT",
            "Sun, 00 Nov 1994 08:49:37 GMT",
            "Thu, 31 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 24:00:00 GMT",
            "Sun, 06 Nov 1994 08:60:37 GMT",
            "Sun, 06 Nov 1994 08:49:61 GMT",
            "sun, 06 nov 1994 08:49:37 gmt",
            "Sun, 06 Nov 1994 08:49:37 UTC",
            "Sun, 6 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 94 08:49:37 GMT",
            "Sun, 06 Nov 1994 8:49:37 GMT",
            "Sun, 06 Nov 1994 08:49 GMT",
            "Sun, 06 Nov 1994 08:49:37:00 GMT",
            "Sun,  06 Nov 1994 08:49:37 GMT",
            "Sun 06 Nov 1994 08:49:37 GMT",
            "Sunday, 06 Nov 1994 08:49:37 GMT",
            "Sun, 06-Nov-94 08:49:37 GMT",
            "Sunday, 06-Nov-94-1 08:49:37 GMT",
            "Sun Nov  16 08:49:37 1994",
            "Sun Nov 6 08:49:37 1994",
            "Sun Nov  6 08:49:37 1994 ",
        ] {
            assert_eq!(
                retry_after(&mut server, header),
                unavailable(None),
                "{header:?}"
            );
        }
    }

    #[test]
    fn reads_a_two_digit_year_as_at_most_fifty_years_ahead() {
        let mut server = Server::answering(503, b"");
        for (received, header, read) in [
            (
                1_794_009_600,
                "Friday, 06-Nov-76 08:49:37 GMT",
                Some(3_371_878_177),
            ),
            (
                1_794_009_600,
                "Sunday, 06-Nov-77 08:49:37 GMT",
                Some(247_654_177),
            ),
            (
                1_794_009_600,
                "Wednesday, 06-Nov-30 08:49:37 GMT",
                Some(1_920_185_377),
            ),
            (
                1_793_954_977,
                "Friday, 06-Nov-76 08:49:37 GMT",
                Some(3_371_878_177),
            ),
            (1_793_954_976, "Friday, 06-Nov-76 08:49:37 GMT", None),
            (
                -315_619_200,
                "Sunday, 06-Nov-94 08:49:37 GMT",
                Some(784_111_777),
            ),
            (
                2_840_140_800,
                "Tuesday, 29-Feb-00 00:00:00 GMT",
                Some(951_782_400),
            ),
        ] {
            server.received = time(received);
            let wait = read.map(|at| wait_between(received, at));
            assert_eq!(
                retry_after(&mut server, header),
                unavailable(wait),
                "{received} {header}"
            );
        }
    }

    #[test]
    fn writes_each_header_in_its_wire_form() {
        assert_eq!(
            Header::AcceptRdapJson.line(),
            "Accept: application/rdap+json\r\n"
        );
        assert_eq!(
            Header::IfNoneMatch(EntityTag::of("\"tag\"".to_owned())).line(),
            "If-None-Match: \"tag\"\r\n"
        );
        assert_eq!(
            Header::IfModifiedSince(LastModified::of(RFC_9110_DATE.to_owned())).line(),
            format!("If-Modified-Since: {RFC_9110_DATE}\r\n")
        );
    }

    fn fixed(cases: u32) -> ProptestConfig {
        ProptestConfig {
            cases,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    fn days_in_month(year: i64, month: u8) -> u8 {
        let days = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][usize::from(month) - 1];
        let is_leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        days + u8::from(month == 2 && is_leap)
    }

    fn a_date() -> impl Strategy<Value = (Date, i64)> {
        (1900_i64..=9999, 1_u8..=12, 1_u8..=31, 0_i64..86_401).prop_filter_map(
            "a real date and clock",
            |(year, month, day, clock)| {
                (day <= days_in_month(year, month)).then_some((Date { year, month, day }, clock))
            },
        )
    }

    fn written_date(date: Date, clock: i64) -> String {
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        const WEEK: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
        let days = crate::time::days_of_date(date);
        let weekday = usize::try_from(days.rem_euclid(7)).expect("a weekday");
        let (hour, minute, second) = (clock / 3600, clock % 3600 / 60, clock % 60);
        format!(
            "{}, {:02} {} {:04} {hour:02}:{minute:02}:{second:02} GMT",
            WEEK[weekday],
            date.day,
            MONTHS[usize::from(date.month) - 1],
            date.year
        )
    }

    proptest! {
        #![proptest_config(fixed(256))]

        #[test]
        fn reads_every_valid_date_it_writes(
            (date, clock) in a_date(),
            received in -2_208_988_800_i64..=253_402_300_799,
        ) {
            let written = written_date(date, clock);
            let at = time(
                crate::time::days_of_date(date) * crate::time::SECONDS_PER_DAY + clock,
            );
            prop_assert_eq!(http_date(&written, time(received)), Some(at), "{}", written);
            let expected = at.duration_since(time(received)).unwrap_or(Duration::ZERO);
            prop_assert_eq!(wait_asked_for(&written, time(received)), Some(expected), "{}", written);
        }

        #[test]
        fn reads_no_time_and_never_panics_on_arbitrary_text(text in any::<String>()) {
            let _ = http_date(&text, time(0));
            let _ = wait_asked_for(&text, time(0));
        }
    }
}
