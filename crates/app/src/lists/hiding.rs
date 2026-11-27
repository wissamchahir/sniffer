use std::io::Write;

use sniffer_engine::hiding::{HideError, Refusal, Rule, RuleKind, Target};
use sniffer_engine::sniffer::Sniffer;

use crate::command::{
    CONFIRM_FLAG, CommandFailure, Host, Options, chosen_format, options, print, with_engine,
};
use crate::json::Json;
use crate::wording;

pub(super) struct Approval {
    named: String,
    target: Target,
}

pub(super) struct Confirmation<'given> {
    given: &'given str,
    target: Target,
}

pub(super) fn rules(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    options(&remaining_arguments, wording::JSON_ONLY)?;
    let kept = with_engine(host, |sniffer| Ok(sniffer.rules()?))?;
    print(
        output,
        format,
        || {
            if kept.is_empty() {
                return format!("{}\n", wording::NO_RULES_KEPT);
            }
            kept.iter().fold(String::new(), |mut text, rule| {
                text.push_str(&wording::rule_line(rule));
                text.push('\n');
                text
            })
        },
        || Json::Object(vec![("rules", Json::list(&kept, rule_json))]),
    )
}

pub(super) fn unhide(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let (format, remaining_arguments) = chosen_format(arguments)?;
    let [kind, given] = remaining_arguments.as_slice() else {
        return Err(CommandFailure::Usage(wording::UNHIDE_ARGUMENTS.to_owned()));
    };
    let rule_kind = RuleKind::named(kind)
        .ok_or_else(|| CommandFailure::Usage(wording::not_a_rule_kind(kind)))?;
    let target = parsed_target(rule_kind, given).ok_or_else(|| {
        CommandFailure::Usage(wording::not_an_unhide_rule(
            rule_kind.name(),
            &wording::rule_expects(rule_kind),
            given,
        ))
    })?;
    with_engine(host, |sniffer| {
        let id = sniffer
            .rules()?
            .iter()
            .find(|rule| rule.target == target)
            .map(|rule| rule.id)
            .ok_or_else(|| CommandFailure::Unable(wording::no_rule_hides(&target)))?;
        sniffer.remove_rule(id)?;
        print(
            output,
            format,
            || format!("{}\n", wording::unhidden(&target)),
            || {
                Json::Object(vec![
                    ("kind", Json::text(target.kind().name())),
                    ("pattern", Json::Text(target.pattern())),
                ])
            },
        )
    })
}

pub(super) fn parsed_target(kind: RuleKind, given: &str) -> Option<Target> {
    if let Some(target) = Target::parse(kind, given) {
        return Some(target);
    }
    if kind != RuleKind::Type {
        return None;
    }
    wording::ip_type_named(given.trim()).map(Target::Type)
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
            given
                .split_once(':')
                .and_then(|(kind, pattern)| parsed_target(RuleKind::named(kind)?, pattern))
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
        let rest = given.get(comma.saturating_add(1)..).unwrap_or_default();
        if begins_rule(rest) {
            confirmations.push(given.get(start..comma).unwrap_or_default());
            start = comma.saturating_add(1);
        }
    }
    confirmations.push(given.get(start..).unwrap_or_default());
    confirmations
}

fn begins_rule(text: &str) -> bool {
    text.split_once(':')
        .is_some_and(|(kind, _)| RuleKind::named(kind).is_some())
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
        Err(HideError::Unsaved(problem)) => Err(problem.into()),
    }
}

fn rule_json(rule: &Rule) -> Json {
    Json::Object(vec![
        ("rule", Json::Number(rule.id.0)),
        ("kind", Json::text(rule.target.kind().name())),
        ("pattern", Json::Text(rule.target.pattern())),
        ("is_on", Json::Flag(rule.is_on)),
    ])
}
