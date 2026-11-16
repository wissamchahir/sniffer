use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use super::address::{HostName, HttpsAddress};
use super::headers::{Header, Headers};
use super::validators::{Validators, is_field_value};
use crate::VariantArray;
use crate::message::Message;

const OK: u16 = 200;
const NOT_MODIFIED: u16 = 304;
pub(crate) const NOT_FOUND: u16 = 404;
pub(crate) const TOO_MANY_REQUESTS: u16 = 429;
pub(crate) const PLATFORM_PATIENCE: Duration = Duration::from_secs(30);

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
    pub(super) address: &'request HttpsAddress,
    pub(super) headers: Vec<Header>,
    pub(super) budget: Duration,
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

pub struct Incoming<'response> {
    pub(super) status: u16,
    pub(super) final_address: String,
    pub(super) received: SystemTime,
    pub(super) headers: Headers,
    pub(super) body: Box<dyn Read + 'response>,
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
            Conditional::IfChanged(validators) => condition(validators),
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

fn condition(validators: &Validators) -> Option<Header> {
    validators
        .entity_tag
        .as_ref()
        .filter(|tag| is_field_value(tag.text()))
        .map(|tag| Header::IfNoneMatch(tag.clone()))
        .or_else(|| {
            validators
                .last_modified
                .as_ref()
                .filter(|date| is_field_value(date.text()))
                .map(|date| Header::IfModifiedSince(date.clone()))
        })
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

pub(super) enum Saving<'sink> {
    Writing(&'sink mut dyn Write),
    Failed,
}

impl Saving<'_> {
    pub(super) fn failure(&self, error: &io::Error) -> FetchError {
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

pub(super) fn wait_asked_for(text: &str, received: SystemTime) -> Option<Duration> {
    if text.bytes().all(|byte| byte.is_ascii_digit()) {
        return text.parse().ok().map(Duration::from_secs);
    }
    super::date::http_date(text, received)
        .map(|at| at.duration_since(received).unwrap_or(Duration::ZERO))
}
