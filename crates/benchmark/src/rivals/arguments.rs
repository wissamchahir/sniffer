#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use strum::VariantArray;

use super::failure::RivalsFailure;

#[derive(Clone, Copy, Debug, Eq, PartialEq, VariantArray)]
pub(crate) enum Tool {
    Sniffer,
    Tshark,
    Session,
}

impl Tool {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Sniffer => "sniffer",
            Self::Tshark => "tshark",
            Self::Session => "session",
        }
    }

    pub(crate) const fn flag(self) -> &'static str {
        match self {
            Self::Sniffer => "sniffer",
            Self::Tshark => "tshark",
            Self::Session => "session-sniffer",
        }
    }

    const fn captures_an_adapter(self) -> bool {
        match self {
            Self::Sniffer | Self::Tshark => true,
            Self::Session => false,
        }
    }

    fn named(name: &str) -> Result<Self, RivalsFailure> {
        Self::VARIANTS
            .iter()
            .copied()
            .find(|tool| tool.name() == name)
            .ok_or_else(|| RivalsFailure::UnknownTool(name.to_owned()))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, VariantArray)]
pub(crate) enum Scenario {
    Idle,
    Rate,
    Long,
    Start,
    NewPeer,
}

impl Scenario {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Rate => "rate",
            Self::Long => "long",
            Self::Start => "start",
            Self::NewPeer => "newpeer",
        }
    }

    fn named(name: &str) -> Result<Self, RivalsFailure> {
        Self::VARIANTS
            .iter()
            .copied()
            .find(|scenario| scenario.name() == name)
            .ok_or_else(|| RivalsFailure::UnknownScenario(name.to_owned()))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Cell {
    pub(crate) tool: Tool,
    pub(crate) scenario: Scenario,
    pub(crate) address: Ipv4Addr,
    pub(crate) rate: u64,
    pub(crate) second: Option<Ipv4Addr>,
    pub(crate) program: PathBuf,
    pub(crate) adapter: Option<String>,
}

#[derive(Default)]
struct Given {
    sniffer: Option<PathBuf>,
    tshark: Option<PathBuf>,
    session: Option<PathBuf>,
    adapter: Option<String>,
    positional: Vec<String>,
}

impl Cell {
    pub(crate) fn parse(
        arguments: impl IntoIterator<Item = OsString>,
    ) -> Result<Self, RivalsFailure> {
        let mut given = Given::default();
        let mut remaining = arguments.into_iter();
        while let Some(argument) = remaining.next() {
            let text = argument.into_string().map_err(RivalsFailure::NotText)?;
            if !text.starts_with("--") {
                given.positional.push(text);
                continue;
            }
            let value = remaining
                .next()
                .ok_or_else(|| RivalsFailure::MissingValue(text.clone()))?
                .into_string()
                .map_err(RivalsFailure::NotText)?;
            match text.as_str() {
                "--sniffer" => given.sniffer = Some(PathBuf::from(value)),
                "--tshark" => given.tshark = Some(PathBuf::from(value)),
                "--session-sniffer" => given.session = Some(PathBuf::from(value)),
                "--adapter" => given.adapter = Some(value),
                _ => return Err(RivalsFailure::UnknownFlag(text)),
            }
        }
        given.into_cell()
    }
}

impl Given {
    fn into_cell(self) -> Result<Cell, RivalsFailure> {
        let [tool_name, scenario_name, address_text, rest @ ..] = self.positional.as_slice() else {
            return Err(RivalsFailure::Usage);
        };
        if rest.len() > 2 {
            return Err(RivalsFailure::Usage);
        }
        let tool = Tool::named(tool_name)?;
        let scenario = Scenario::named(scenario_name)?;
        let address = address_of(address_text)?;
        let rate = match rest.first() {
            Some(text) => text
                .parse::<u64>()
                .map_err(|_parse| RivalsFailure::BadRate(text.clone()))?,
            None => 0,
        };
        let second = rest.get(1).map(|text| address_of(text)).transpose()?;
        let program = match tool {
            Tool::Sniffer => self.sniffer,
            Tool::Tshark => self.tshark,
            Tool::Session => self.session,
        }
        .ok_or(RivalsFailure::MissingProgram(tool))?;
        if tool.captures_an_adapter() && self.adapter.is_none() {
            return Err(RivalsFailure::MissingAdapter(tool));
        }
        if matches!(scenario, Scenario::Rate | Scenario::Long) && rate == 0 {
            return Err(RivalsFailure::RateRequired);
        }
        if scenario == Scenario::NewPeer {
            let other = second.ok_or(RivalsFailure::MissingSecondAddress)?;
            if other == address {
                return Err(RivalsFailure::SameAddress(address));
            }
        }
        Ok(Cell {
            tool,
            scenario,
            address,
            rate,
            second,
            program,
            adapter: self.adapter,
        })
    }
}

fn address_of(text: &str) -> Result<Ipv4Addr, RivalsFailure> {
    text.parse()
        .map_err(|_parse| RivalsFailure::BadAddress(text.to_owned()))
}
