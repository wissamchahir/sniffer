use super::super::index::Blocks;
use super::{ParseError, text};
use crate::block::{AddressBlock, IpRange};
use crate::json::{DEEPEST_NESTING, Part, texts_at};

const WIDEST_IPV4_PREFIX_LENGTH: u8 = 8;
const WIDEST_IPV6_PREFIX_LENGTH: u8 = 12;

pub(crate) enum AddressFormat<'list> {
    Json {
        paths: &'list [&'list [Part<'list>]],
        after: After,
    },
    Geofeed,
    Lines,
    Fixed(&'list [&'list str]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum After {
    Nothing,
    Signature,
}
pub(crate) fn addresses(format: &AddressFormat<'_>, download: &[u8]) -> Result<Blocks, ParseError> {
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
                .map_err(|error| ParseError::Json(error.to_string()))?
                .iter()
                .map(|address| {
                    let block = AddressBlock::try_from(address.as_ref())
                        .map_err(|_| ParseError::NotAnAddress(address.to_string()))?;
                    range(block, address.as_ref())
                })
                .collect::<Result<Vec<_>, _>>()?
        }
        AddressFormat::Geofeed => lines(text(download)?, |line| {
            line.split_once(',').map(|(block, _)| block.trim())
        })?,
        AddressFormat::Lines => lines(text(download)?, Some)?,
        AddressFormat::Fixed(blocks) => blocks
            .iter()
            .map(|block| {
                let parsed = AddressBlock::try_from(*block)
                    .map_err(|_| ParseError::NotAnAddress((*block).to_owned()))?;
                range(parsed, block)
            })
            .collect::<Result<Vec<_>, _>>()?,
    };
    Ok(Blocks::new(ranges))
}

fn lines<'text>(
    text: &'text str,
    block: impl Fn(&'text str) -> Option<&'text str>,
) -> Result<Vec<IpRange>, ParseError> {
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let refusal = || ParseError::NoAddressBlock { line: index + 1 };
        let block = block(line).ok_or_else(refusal)?;
        let parsed = AddressBlock::try_from(block).map_err(|_| refusal())?;
        found.push(range(parsed, block)?);
    }
    Ok(found)
}

fn range(block: AddressBlock, printed: &str) -> Result<IpRange, ParseError> {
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
