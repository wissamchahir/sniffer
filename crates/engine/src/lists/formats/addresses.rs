use super::super::index::Blocks;
use super::{ParseError, text};
use crate::block::{IpRange, Subnet};
use crate::json::{DEEPEST_NESTING, Part, texts_at};
use crate::location::{Geofeed, Stated};

const WIDEST_IPV4_PREFIX_LENGTH: u8 = 8;
const WIDEST_IPV6_PREFIX_LENGTH: u8 = 12;

#[derive(Debug)]
pub(crate) enum AddressFormat {
    Json {
        paths: &'static [&'static [Part<'static>]],
        after: After,
    },
    Geofeed,
    Lines,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum After {
    Nothing,
    Signature,
}
pub(crate) fn addresses(format: &AddressFormat, download: &[u8]) -> Result<Blocks, ParseError> {
    let ranges = match format {
        AddressFormat::Json { paths, after } => {
            let text = text(download)?;
            let document = match after {
                After::Nothing => text,
                After::Signature => text
                    .split_once("\n\n")
                    .map_or(text, |(document, _)| document),
            };
            texts_at(document, DEEPEST_NESTING, paths)
                .map_err(ParseError::from)?
                .iter()
                .map(|address| {
                    let block = Subnet::try_from(address.as_ref())
                        .ok()
                        .ok_or_else(|| ParseError::NotAnAddress(address.to_string()))?;
                    range(block, address.as_ref())
                })
                .collect::<Result<Vec<_>, _>>()?
        }
        AddressFormat::Geofeed => {
            let found = lines(text(download)?, |line| {
                line.split_once(',')
                    .map(|(block, rest)| (block.trim(), rest))
            })?;
            let rows = found
                .iter()
                .filter_map(|line| {
                    let mut fields = line.rest.split(',');
                    let country = fields.next().unwrap_or_default();
                    let city = fields.nth(1).unwrap_or_default();
                    Some((line.block, Stated::read(country, city)?))
                })
                .collect();
            let ranges = found.into_iter().map(|line| line.range).collect();
            return Ok(Blocks::stating(ranges, Geofeed::new(rows)));
        }
        AddressFormat::Lines => lines(text(download)?, |line| Some((line, "")))?
            .into_iter()
            .map(|line| line.range)
            .collect(),
    };
    Ok(Blocks::new(ranges))
}

struct Line<'text> {
    range: IpRange,
    block: Subnet,
    rest: &'text str,
}

fn lines<'text>(
    text: &'text str,
    split: impl Fn(&'text str) -> Option<(&'text str, &'text str)>,
) -> Result<Vec<Line<'text>>, ParseError> {
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed_line = line.trim();
        if trimmed_line.is_empty() || trimmed_line.starts_with('#') {
            continue;
        }
        let refusal = || ParseError::NoAddressBlock {
            line: index.saturating_add(1),
        };
        let (block, rest) = split(trimmed_line).ok_or_else(refusal)?;
        let parsed = Subnet::try_from(block).ok().ok_or_else(refusal)?;
        found.push(Line {
            range: range(parsed, block)?,
            block: parsed,
            rest,
        });
    }
    Ok(found)
}

fn range(block: Subnet, printed: &str) -> Result<IpRange, ParseError> {
    let widest = if block.is_ipv4() {
        WIDEST_IPV4_PREFIX_LENGTH
    } else {
        WIDEST_IPV6_PREFIX_LENGTH
    };
    if block.prefix_length() < widest {
        return Err(ParseError::BlockTooWide {
            block: printed.to_owned(),
            widest,
        });
    }
    Ok(IpRange::of(block))
}
