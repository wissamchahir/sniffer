mod render;

use std::io::Write;
use std::net::IpAddr;
use std::time::Duration;

use sniffer_engine::adapter::Choice;
use sniffer_engine::capturing::Snapshot;
use sniffer_engine::hiding::{HideError, Refusal, RuleKind, Target};
use sniffer_engine::http::HttpsAddress;
use sniffer_engine::location::Locations;
use sniffer_engine::sniffer::{Need, Readiness, Sniffer};

use crate::capture::stopped;
use crate::command::{
    CONFIRM_FLAG, CommandFailure, FROM_FLAG, Host, Options, Subcommand, TRY_FLAG, adapter_choice,
    deadline_at, flags, options, seconds, unwritable, with_engine,
};
use crate::sightings::{self, SightingsLayout};
use crate::waiting;
use crate::wording;

pub(crate) const COMMANDS: &[Subcommand] = &[
    Subcommand {
        name: "lists",
        usage: wording::LISTS_USAGE,
        summary: wording::LISTS_SUMMARY,
        options: wording::LISTS_OPTIONS,
        examples: wording::LISTS_EXAMPLES,
        run: lists,
    },
    Subcommand {
        name: "type",
        usage: wording::TYPE_USAGE,
        summary: wording::TYPE_SUMMARY,
        options: wording::NO_OPTIONS,
        examples: wording::TYPE_EXAMPLES,
        run: classify,
    },
    Subcommand {
        name: "types",
        usage: wording::TYPES_USAGE,
        summary: wording::TYPES_SUMMARY,
        options: wording::TYPES_OPTIONS,
        examples: wording::TYPES_EXAMPLES,
        run: capture_types,
    },
    Subcommand {
        name: "rules",
        usage: wording::RULES_USAGE,
        summary: wording::RULES_SUMMARY,
        options: wording::NO_OPTIONS,
        examples: wording::RULES_EXAMPLES,
        run: rules,
    },
    Subcommand {
        name: "unhide",
        usage: wording::UNHIDE_USAGE,
        summary: wording::UNHIDE_SUMMARY,
        options: wording::NO_OPTIONS,
        examples: wording::UNHIDE_EXAMPLES,
        run: unhide,
    },
];

fn lists(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &flags(wording::LISTS_OPTIONS))?;
    let longest = seconds(&options)?;
    let asked = match (options.get(TRY_FLAG), options.get(FROM_FLAG)) {
        (Some(key), Some(from)) => Some((
            (*key).to_owned(),
            HttpsAddress::parse_list(from)
                .map_err(|_| CommandFailure::Usage(wording::not_an_https_source(from)))?,
        )),
        (None, None) => None,
        _ => {
            return Err(CommandFailure::Usage(wording::try_without_from()));
        }
    };
    let (text, is_failed) = with_engine(host, |sniffer| {
        let deadline = longest
            .map(|longest| deadline_at(sniffer.now().instant, longest))
            .transpose()?;
        let mut needs = vec![Need::Refreshed];
        needs.extend(asked.iter().map(|(key, from)| Need::Tried {
            key: key.clone(),
            from: from.clone(),
        }));
        let is_tried = match sniffer.ready(&needs, deadline, host.is_interrupted) {
            Readiness::Late(_) => false,
            readiness => {
                waiting::answer(readiness)?;
                true
            }
        };
        let report = sniffer.lists();
        let trial = report
            .trial
            .as_ref()
            .filter(|_| asked.is_none() || is_tried);
        let is_failed = asked.is_some() && trial.is_none_or(|trial| trial.outcome.is_err());
        Ok((
            render::lists(&report, sniffer.now().wall, trial, asked.as_ref()),
            is_failed,
        ))
    })?;
    write!(output, "{text}").map_err(|error| unwritable(&error))?;
    if is_failed {
        Err(CommandFailure::Reported)
    } else {
        Ok(())
    }
}

fn classify(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let addresses = arguments
        .iter()
        .map(|argument| {
            argument
                .parse::<IpAddr>()
                .map_err(|_| CommandFailure::Usage(wording::not_an_ip_address(argument)))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if addresses.is_empty() {
        return Err(CommandFailure::Usage(wording::NO_ADDRESS_GIVEN.to_owned()));
    }
    let text = with_engine(host, |sniffer| {
        waiting::ready(
            sniffer,
            host,
            &[Need::Lists, Need::Addresses(addresses.clone())],
        )?;
        let sightings = sniffer.sightings_of(&addresses);
        Ok(sightings::classification_rows(&sightings))
    })?;
    write!(output, "{text}").map_err(|error| unwritable(&error))
}

pub(crate) fn collect(
    sniffer: &Sniffer,
    choice: &Choice,
    longest: Duration,
    host: &Host<'_>,
) -> Result<Snapshot, CommandFailure> {
    waiting::ready(sniffer, host, &[Need::Started(Some(choice.clone()))])?;
    if !sniffer.capture().state.is_over() {
        let deadline = Some(deadline_at(sniffer.now().instant, longest)?);
        match sniffer.ready(&[Need::Failed], deadline, host.is_interrupted) {
            Readiness::Late(_) => {}
            readiness => waiting::answer(readiness)?,
        }
    }
    stopped(sniffer)?;
    Ok(sniffer.capture())
}

fn report(
    sniffer: &Sniffer,
    capture: &Snapshot,
    locations: &Locations,
    output: &mut dyn Write,
) -> Result<(), CommandFailure> {
    let sightings = sniffer.sightings();
    let text = sightings::render(
        capture,
        &sightings,
        sniffer.now().wall,
        locations,
        SightingsLayout::Types,
        None,
        None,
    );
    write!(output, "{text}").map_err(|error| unwritable(&error))
}

fn capture_types(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &flags(wording::TYPES_OPTIONS))?;
    let longest =
        seconds(&options)?.ok_or_else(|| CommandFailure::Usage(wording::no_duration()))?;
    let approvals = approvals(&options)?;
    let confirmations = confirmations(&options)?;
    let choice = adapter_choice(&options).unwrap_or(Choice::Automatic);
    with_engine(host, |sniffer| {
        waiting::ready(sniffer, host, &[Need::Notebook, Need::Lists])?;
        let locations = sniffer.locations();
        hide(sniffer, &approvals, &confirmations)?;
        let capture = collect(sniffer, &choice, longest, host)?;
        report(sniffer, &capture, &locations, output)?;
        if capture.state.is_over() {
            Err(CommandFailure::Reported)
        } else {
            Ok(())
        }
    })
}

fn rules(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    options(arguments, &[])?;
    let text = with_engine(host, |sniffer| {
        let kept = crate::storage::rules(sniffer)?;
        if kept.is_empty() {
            return Ok(format!("{}\n", wording::NO_RULES_KEPT));
        }
        Ok(kept.iter().fold(String::new(), |mut text, rule| {
            text.push_str(&wording::rule_line(rule));
            text.push('\n');
            text
        }))
    })?;
    write!(output, "{text}").map_err(|error| unwritable(&error))
}

fn unhide(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let [kind, given] = arguments else {
        return Err(CommandFailure::Usage(wording::UNHIDE_ARGUMENTS.to_owned()));
    };
    let kind = RuleKind::named(kind)
        .ok_or_else(|| CommandFailure::Usage(wording::not_a_rule_kind(kind)))?;
    let target = parsed_target(kind, given).ok_or_else(|| {
        CommandFailure::Usage(wording::not_an_unhide_rule(
            kind.name(),
            &wording::rule_expects(kind),
            given,
        ))
    })?;
    with_engine(host, |sniffer| {
        let id = crate::storage::rules(sniffer)?
            .iter()
            .find(|rule| rule.target == target)
            .map(|rule| rule.id)
            .ok_or_else(|| CommandFailure::Unable(wording::no_rule_hides(&target)))?;
        sniffer
            .remove_rule(id)
            .map_err(|problem| CommandFailure::Unable(wording::storage_problem(&problem)))?;
        writeln!(output, "{}", wording::unhidden(&target)).map_err(|error| unwritable(&error))
    })
}

fn parsed_target(kind: RuleKind, given: &str) -> Option<Target> {
    Target::parse(kind, given).or_else(|| {
        (kind == RuleKind::Type)
            .then(|| wording::ip_type_named(given.trim()))
            .flatten()
            .map(Target::Type)
    })
}

struct Approval {
    named: String,
    target: Target,
}

struct Confirmation<'given> {
    given: &'given str,
    target: Target,
}

fn approvals(options: &Options<'_>) -> Result<Vec<Approval>, CommandFailure> {
    options
        .iter()
        .filter_map(|(name, given)| RuleKind::of_option(name).map(|kind| (kind, given)))
        .map(|(kind, given)| {
            let refused = || {
                CommandFailure::Usage(wording::not_a_rule(
                    kind.option(),
                    &wording::rule_expects(kind),
                    given,
                ))
            };
            let target = parsed_target(kind, given).ok_or_else(refused)?;
            Ok(Approval {
                named: format!("{} {given}", kind.option()),
                target,
            })
        })
        .collect()
}

fn confirmations<'given>(
    options: &Options<'given>,
) -> Result<Vec<Confirmation<'given>>, CommandFailure> {
    confirmed(options)
        .into_iter()
        .map(|given| {
            Target::from_entry(given)
                .map(|target| Confirmation { given, target })
                .ok_or_else(|| stray(given))
        })
        .collect()
}

fn stray(given: &str) -> CommandFailure {
    CommandFailure::Usage(wording::stray_confirmation(given))
}

fn confirmed<'given>(options: &Options<'given>) -> Vec<&'given str> {
    let Some(given) = options.get(CONFIRM_FLAG) else {
        return Vec::new();
    };
    let mut confirmations = Vec::new();
    let mut start = 0;
    for (comma, _) in given.match_indices(',') {
        let rest = given.get(comma + 1..).unwrap_or_default();
        let is_rule = rest
            .split_once(':')
            .is_some_and(|(kind, _)| RuleKind::named(kind).is_some());
        if is_rule {
            confirmations.push(given.get(start..comma).unwrap_or_default());
            start = comma + 1;
        }
    }
    confirmations.push(given.get(start..).unwrap_or_default());
    confirmations
}

fn hide(
    sniffer: &Sniffer,
    approvals: &[Approval],
    confirmations: &[Confirmation<'_>],
) -> Result<(), CommandFailure> {
    let targets = approvals
        .iter()
        .map(|approval| approval.target.clone())
        .collect();
    let confirmed: Vec<Target> = confirmations
        .iter()
        .map(|confirmation| confirmation.target.clone())
        .collect();
    match sniffer.hide(targets, &confirmed) {
        Ok(_) => Ok(()),
        Err(HideError::Refused(Refusal::Unconfirmed { target, networks })) => {
            let named = approvals
                .iter()
                .find(|approval| approval.target == target)
                .map_or_default(|approval| approval.named.as_str());
            Err(CommandFailure::Usage(wording::unconfirmed(
                named, &networks, &target,
            )))
        }
        Err(HideError::Refused(Refusal::Stray(target))) => Err(stray(
            confirmations
                .iter()
                .find(|confirmation| confirmation.target == target)
                .map_or_default(|confirmation| confirmation.given),
        )),
        Err(HideError::Unsaved(problem)) => {
            Err(CommandFailure::Unable(wording::storage_problem(&problem)))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
