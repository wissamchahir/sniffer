use crate::hiding::{Rule, RuleBook, RuleId, RuleKind, Target};
use crate::storage::database::{Database, DatabaseError, DatabaseRefusal, Row, Value};

use super::{EditError, read};

pub(crate) fn load(database: &Database) -> Result<(RuleBook, usize), DatabaseError> {
    let rules = read(
        database,
        "SELECT id, kind, value, is_on FROM rules ORDER BY id",
        &[],
        read_rule,
    )?;
    Ok((RuleBook::from_rules(rules.rows), rules.skipped))
}

fn read_rule(row: &Row<'_>) -> Result<Rule, DatabaseError> {
    let id = u64::try_from(row.required_integer(0)?)
        .ok()
        .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::RuleWithoutNumber))?;
    let kind = RuleKind::named(&row.required_text(1)?)
        .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::UnknownRuleKind))?;
    let target = Target::stored(kind, &row.required_text(2)?)
        .ok_or_else(|| DatabaseError::refused(DatabaseRefusal::UnreadableRule))?;
    Ok(Rule {
        id: RuleId(id),
        target,
        is_on: row.required_integer(3)? != 0,
    })
}

fn returned_rule(
    database: &Database,
    sql: &str,
    values: &[Value<'_>],
) -> Result<Option<Rule>, DatabaseError> {
    let mut returned = None;
    database.prepare(sql)?.rows(values, |row| {
        returned = Some(read_rule(row)?);
        Ok(())
    })?;
    Ok(returned)
}

pub(crate) fn add(database: &Database, target: &Target) -> Result<Rule, EditError> {
    let added = returned_rule(
        database,
        "INSERT INTO rules(kind, value, is_on) VALUES (?, ?, 1) RETURNING id, kind, value, is_on",
        &[
            Value::Text(target.kind().name()),
            Value::Text(&target.pattern()),
        ],
    );
    match added {
        Err(error) if error.is_constraint() => Err(EditError::DuplicateRule),
        written => written?.ok_or(EditError::RuleNotReturned),
    }
}

fn number(id: RuleId) -> Result<i64, EditError> {
    i64::try_from(id.0).ok().ok_or(EditError::NoSuchRule)
}

pub(crate) fn change(database: &Database, id: RuleId, is_on: bool) -> Result<Rule, EditError> {
    let rule_id = number(id)?;
    returned_rule(
        database,
        "UPDATE rules SET is_on = ? WHERE id = ? RETURNING id, kind, value, is_on",
        &[Value::Integer(i64::from(is_on)), Value::Integer(rule_id)],
    )?
    .ok_or(EditError::NoSuchRule)
}

pub(crate) fn remove(database: &Database, id: RuleId) -> Result<RuleId, EditError> {
    let rule_number = number(id)?;
    let removed = database
        .prepare("DELETE FROM rules WHERE id = ?")?
        .run(&[Value::Integer(rule_number)])?;
    if removed == 0 {
        Err(EditError::NoSuchRule)
    } else {
        Ok(id)
    }
}
