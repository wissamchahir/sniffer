use std::ops::Deref;

use super::super::AS_PREFIX;
use super::super::csv::rows;
use super::super::index::{Networks, Share, Shares};
use super::{ParseError, text};
use crate::location::AsNumber;

const DECIMAL_BASE: u32 = 10;
const FIRST_DIGIT_THAT_ROUNDS_UP: u8 = 5;
const HUNDREDTHS_PER_PERCENT: u32 = 100;

pub(crate) fn hosting_networks(download: &[u8]) -> Result<Networks, ParseError> {
    let mut rows = rows(text(download)?);
    if rows
        .next()
        .is_none_or(|header| header.fields.first().map(Deref::deref) != Some("ASN"))
    {
        return Err(ParseError::NoHostingColumn);
    }
    rows.filter(|row| !row.is_blank())
        .map(|row| {
            row.fields
                .first()
                .and_then(|network| network_number(network.trim()))
                .map(|network| (network, ()))
                .ok_or(ParseError::NoAsNumber { line: row.line })
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Networks::keeping_the_first)
}

pub(crate) fn shares(download: &[u8]) -> Result<Shares, ParseError> {
    let report = String::from_utf8_lossy(download);
    let mut rows = rows(&report);
    let (network_column, share_column) = rows
        .by_ref()
        .find_map(|row| {
            let header = row.fields;
            Some((
                header.iter().position(|name| name == "AS")?,
                header.iter().position(|name| name == "% of Country")?,
            ))
        })
        .ok_or(ParseError::NoShareColumns)?;
    rows.filter(|row| !row.is_blank())
        .map(|row| {
            row.fields
                .get(network_column)
                .and_then(|network| network_number(network.strip_prefix(AS_PREFIX)?))
                .zip(
                    row.fields
                        .get(share_column)
                        .and_then(|share| hundredths(share)),
                )
                .ok_or(ParseError::NoAsShare { line: row.line })
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Shares::keeping_the_highest)
}

fn is_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

fn network_number(digits: &str) -> Option<AsNumber> {
    if !is_digits(digits) {
        return None;
    }
    digits.parse().ok().map(AsNumber)
}

fn hundredths(share: &str) -> Option<Share> {
    let (whole, fraction) = share.split_once('.').unwrap_or((share, "0"));
    if !(is_digits(whole) && is_digits(fraction)) {
        return None;
    }
    let mut digits = fraction.bytes().map(|digit| digit.saturating_sub(b'0'));
    let first = digits.next()?;
    let second = digits.next().unwrap_or(0);
    let mut kept = u32::from(first)
        .saturating_mul(DECIMAL_BASE)
        .saturating_add(u32::from(second));
    if digits
        .next()
        .is_some_and(|third| third >= FIRST_DIGIT_THAT_ROUNDS_UP)
    {
        kept = kept.saturating_add(1);
    }
    whole
        .parse::<u32>()
        .ok()?
        .checked_mul(HUNDREDTHS_PER_PERCENT)?
        .checked_add(kept)
        .map(Share::of)
}
