use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::special;

const SCHEME: &str = "https://";
const HTTPS_PORT: u16 = 443;
const IPV6_LITERAL_NAME: [&str; 2] = ["net", "ipv6-literal"];

const ESCAPED_SPACE: &str = "%20";

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HostName(String);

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

    pub(super) fn parse_final_address(text: &str) -> Result<Self, AddressError> {
        Self::parse_with(text, is_plain_final_address)
    }

    fn parse_with(text: &str, is_allowed: fn(&str, &str) -> bool) -> Result<Self, AddressError> {
        let after_scheme = after_https_scheme(text).ok_or(AddressError::NotHttps)?;
        let (authority, object) = after_scheme
            .find(['/', '?'])
            .map_or((after_scheme, ""), |start| after_scheme.split_at(start));
        if !is_allowed(authority, object) {
            return Err(AddressError::NotHttps);
        }
        let (host, port) = split_port(authority).ok_or(AddressError::NotHttps)?;
        let host_name = HostName::parse(host).ok_or(AddressError::NotHttps)?;
        Ok(Self {
            text: text.to_owned(),
            host: host_name,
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
        rooted if rooted.starts_with('/') => rooted.to_owned(),
        relative => format!("/{relative}"),
    }
}

fn after_https_scheme(text: &str) -> Option<&str> {
    let (scheme, rest) = (text.get(..SCHEME.len())?, text.get(SCHEME.len()..)?);
    scheme.eq_ignore_ascii_case(SCHEME).then_some(rest)
}

fn is_plain_text(text: &str) -> bool {
    text.bytes()
        .all(|byte| byte.is_ascii_graphic() && byte != b'#' && byte != b'%')
}

fn is_plain_address(authority: &str, object: &str) -> bool {
    is_plain_text(authority) && object.split(ESCAPED_SPACE).all(is_plain_text)
}

fn is_plain_final_address(authority: &str, object: &str) -> bool {
    is_plain_text(authority)
        && object
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'#')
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
