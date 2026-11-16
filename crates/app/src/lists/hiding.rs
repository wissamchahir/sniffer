use std::io::Write;

use sniffer_engine::hiding::{HideError, Refusal, RuleKind, Target};
use sniffer_engine::sniffer::Sniffer;

use crate::command::{
    CONFIRM_FLAG, CommandFailure, Host, Options, options, unwritable, with_engine,
};
use crate::wording;

pub(super) fn rules(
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

pub(super) fn unhide(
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

pub(super) fn parsed_target(kind: RuleKind, given: &str) -> Option<Target> {
    Target::parse(kind, given).or_else(|| {
        (kind == RuleKind::Type)
            .then(|| wording::ip_type_named(given.trim()))
            .flatten()
            .map(Target::Type)
    })
}

pub(super) struct Approval {
    named: String,
    target: Target,
}

pub(super) struct Confirmation<'given> {
    given: &'given str,
    target: Target,
}

pub(super) fn approvals(options: &Options<'_>) -> Result<Vec<Approval>, CommandFailure> {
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

pub(super) fn confirmations<'given>(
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

pub(super) fn confirmed<'given>(options: &Options<'given>) -> Vec<&'given str> {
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

pub(super) fn hide(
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
