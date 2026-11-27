#[cfg(test)]
mod tests;

use super::arguments::{Cell, Tool};

pub(crate) fn arguments(cell: &Cell, seconds: u64) -> Vec<String> {
    let adapter = cell.adapter.clone().unwrap_or_default();
    match cell.tool {
        Tool::Sniffer => vec![
            "watch".to_owned(),
            "--adapter".to_owned(),
            adapter,
            "--for".to_owned(),
            seconds.to_string(),
            "--json".to_owned(),
        ],
        Tool::Tshark => vec![
            "-i".to_owned(),
            format!(r"\Device\NPF_{adapter}"),
            "-l".to_owned(),
            "-a".to_owned(),
            format!("duration:{seconds}"),
        ],
        Tool::Session => Vec::new(),
    }
}
