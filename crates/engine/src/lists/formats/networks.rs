use std::ops::Deref;

use super::super::AS_PREFIX;
use super::super::csv::rows;
use super::super::index::{Networks, Share, Shares};
use super::{ParseError, text};
use crate::location::AsNumber;

pub(crate) fn hosting_networks(download: &[u8]) -> Result<Networks, ParseError> {
    let mut rows = rows(text(download)?);
    if rows
        .next()
        .is_none_or(|header| header.fields.first().map(Deref::deref) != Some("ASN"))
    {
        return Err(ParseError::NoColumn {
            list: "the list".to_owned(),
            column: "ASN".to_owned(),
        });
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
        .ok_or_else(|| ParseError::NoColumns {
            list: "the report".to_owned(),
            columns: "AS and % of Country".to_owned(),
        })?;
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

fn network_number(digits: &str) -> Option<AsNumber> {
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().map(AsNumber)
}

fn hundredths(share: &str) -> Option<Share> {
    let (whole, fraction) = share.split_once('.').unwrap_or((share, "0"));
    let is_digits =
        |digits: &str| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit());
    if !(is_digits(whole) && is_digits(fraction)) {
        return None;
    }
    let mut digits = fraction.bytes().map(|digit| digit - b'0');
    let first = digits.next()?;
    let second = digits.next().unwrap_or(0);
    let mut kept = u32::from(first) * 10 + u32::from(second);
    if digits.next().is_some_and(|third| third >= 5) {
        kept += 1;
    }
    whole
        .parse::<u32>()
        .ok()?
        .checked_mul(100)?
        .checked_add(kept)
        .map(Share::of)
}
