#[cfg(windows)]
mod windows;

mod date;

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

#[cfg(windows)]
pub use windows::WinHttp;

use crate::VariantArray;
use crate::message::Message;
use crate::special;

const SCHEME: &str = "https://";
const HTTPS_PORT: u16 = 443;
const OK: u16 = 200;
const NOT_MODIFIED: u16 = 304;
pub(crate) const NOT_FOUND: u16 = 404;
pub(crate) const TOO_MANY_REQUESTS: u16 = 429;
pub(crate) const PLATFORM_PATIENCE: Duration = Duration::from_secs(30);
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

impl HttpsAddress {
    pub fn parse(text: &str) -> Result<Self, AddressError> {
        Self::parse_with(text, is_plain_address)
    }

    fn parse_final_address(text: &str) -> Result<Self, AddressError> {
        Self::parse_with(text, is_plain_final_address)
    }

    fn parse_with(text: &str, is_allowed: fn(&str) -> bool) -> Result<Self, AddressError> {
        if !(has_https_scheme(text) && is_allowed(text)) {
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

const ESCAPED_SPACE: &str = "%20";

fn is_plain_text(text: &str) -> bool {
    text.bytes()
        .all(|byte| byte.is_ascii_graphic() && byte != b'#' && byte != b'%')
}

fn is_plain_address(text: &str) -> bool {
    let after_scheme = text.get(SCHEME.len()..).unwrap_or_default();
    let start = after_scheme.find(['/', '?']).unwrap_or(after_scheme.len());
    let is_authority_plain = after_scheme.get(..start).is_some_and(is_plain_text);
    let is_object_plain = after_scheme
        .get(start..)
        .is_some_and(|object| object.split(ESCAPED_SPACE).all(is_plain_text));
    is_authority_plain && is_object_plain
}

fn is_plain_final_address(text: &str) -> bool {
    let after_scheme = text.get(SCHEME.len()..).unwrap_or_default();
    let start = after_scheme.find(['/', '?']).unwrap_or(after_scheme.len());
    let is_authority_plain = after_scheme.get(..start).is_some_and(is_plain_text);
    let is_object_plain = after_scheme.get(start..).is_some_and(|object| {
        object
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'#')
    });
    is_authority_plain && is_object_plain
}

fn has_a_public_address(text: &str) -> bool {
    let has_a_public_ipv4_address = text
        .split(|character: char| !character.is_ascii_digit() && character != '.')
        .any(|run| {
            run.split('.')
                .collect::<Vec<_>>()
                .array_windows()
                .filter_map(dotted_quad)
                .any(special::is_public)
        });
    let has_a_public_ipv6_address = text
        .split(|character: char| {
            !character.is_ascii_hexdigit() && character != ':' && character != '.'
        })
        .any(|run| {
            (0..run.len())
                .filter_map(|start| run.get(start..))
                .any(starts_with_a_public_ipv6_address)
        });
    has_a_public_ipv4_address || has_a_public_ipv6_address
}

fn starts_with_a_public_ipv6_address(run: &str) -> bool {
    let trimmed_run = run.trim_matches('.');
    let without_a_trailing_colon = trimmed_run.strip_suffix(':').unwrap_or(trimmed_run);
    [run, trimmed_run, without_a_trailing_colon]
        .into_iter()
        .filter_map(|candidate| candidate.parse::<Ipv6Addr>().ok())
        .any(special::is_public)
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

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn is_no_later_than(&self, other: &Self, received: SystemTime) -> bool {
        match (
            date::http_date(self.text(), received),
            date::http_date(other.text(), received),
        ) {
            (Some(page), Some(asked)) => page <= asked,
            _ => false,
        }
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, VariantArray)]
pub enum Accept {
    RdapJson,
    Anything,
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
    Stack(Message),
    Unreachable(Unreached),
    RefusedRedirect,
    LeftHttps(Message),
    Status { code: u16, wait: Option<Duration> },
    TooLarge(Ceiling),
    Interrupted(Message),
    Short { promised: u64, sent: u64 },
    TimedOut,
    Stopped,
    Lost,
    Unsaved(Message),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unreached {
    Said(Message),
    NoStatusCode,
    NoNetwork,
}

pub trait Exchange: Send {
    fn exchange(&mut self, outgoing: &Outgoing<'_>) -> Result<Incoming<'_>, Unreached>;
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
        self.fetch_and_host(request, sink).0
    }

    pub(crate) fn fetch_and_host(
        &mut self,
        request: &Request<'_>,
        sink: &mut dyn Write,
    ) -> (Result<Fetched, FetchError>, Option<HostName>) {
        if request
            .stop
            .is_some_and(|stop| stop.load(Ordering::Acquire))
        {
            return (Err(FetchError::Stopped), None);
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
        let exchange = self.exchange.exchange(&outgoing);
        let Incoming {
            status,
            final_address,
            received,
            headers,
            mut body,
        } = match exchange {
            Ok(incoming) => incoming,
            Err(reason) => return (Err(FetchError::Unreachable(reason)), None),
        };
        let Ok(answered) = HttpsAddress::parse_final_address(&final_address) else {
            return (
                Err(FetchError::LeftHttps(Message::new(final_address))),
                None,
            );
        };
        let host = answered.host().clone();
        if is_overdue(deadline) {
            return (Err(FetchError::TimedOut), Some(host));
        }
        match status {
            NOT_MODIFIED if has_sent_a_validator => (Ok(Fetched::Unchanged), Some(host)),
            OK => {
                let received = receive(
                    &mut body,
                    headers.content_length,
                    request.ceiling,
                    sink,
                    deadline,
                    request.stop,
                );
                match received {
                    Ok(_) => (
                        Ok(Fetched::Changed {
                            validators: Validators {
                                entity_tag: headers
                                    .entity_tag
                                    .filter(|tag| is_field_value(tag.text())),
                                last_modified: headers
                                    .last_modified
                                    .filter(|date| is_field_value(date.text())),
                            },
                        }),
                        Some(host),
                    ),
                    Err(error) => (Err(error), Some(host)),
                }
            }
            status if is_unhandled_redirect(status) => {
                (Err(FetchError::RefusedRedirect), Some(host))
            }
            code => {
                drop(body);
                (
                    Err(FetchError::Status {
                        code,
                        wait: headers
                            .retry_after
                            .and_then(|text| wait_asked_for(text.text(), received)),
                    }),
                    Some(host),
                )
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
        return Err(FetchError::Short {
            promised,
            sent: bytes,
        });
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
            return Err(io::Error::from(io::ErrorKind::Other));
        }
        if is_overdue(self.deadline) {
            self.reached = Some(FetchError::TimedOut);
            return Err(io::Error::from(io::ErrorKind::TimedOut));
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
            Self::Failed => FetchError::Unsaved(Message::new(error.to_string())),
            Self::Writing(_) => FetchError::Interrupted(Message::new(error.to_string())),
        }
    }
}

impl Write for Saving<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = match self {
            Self::Writing(sink) => sink.write(bytes),
            Self::Failed => return Err(io::Error::from(io::ErrorKind::WriteZero)),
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
            Self::Failed => return Err(io::Error::from(io::ErrorKind::WriteZero)),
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
mod tests;
