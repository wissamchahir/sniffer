use crate::database::{Database, DatabaseError, Row, Value};
use crate::hiding::{Rule, RuleBook, RuleId, RuleKind, Target};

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
        .map_err(|_| DatabaseError::refused("the storage holds a hide rule without a number"))?;
    let kind = RuleKind::named(&row.required_text(1)?).ok_or_else(|| {
        DatabaseError::refused("the storage holds a hide rule of an unknown kind")
    })?;
    let target = Target::stored(kind, &row.required_text(2)?).ok_or_else(|| {
        DatabaseError::refused("the storage holds a hide rule Sniffer can't read")
    })?;
    Ok(Rule {
        id: RuleId(id),
        target,
        is_on: row.required_integer(3)? != 0,
    })
}

pub(crate) fn add(database: &Database, target: &Target) -> Result<Rule, EditError> {
    let mut added = None;
    let outcome = database
        .prepare("INSERT INTO rules(kind, value, is_on) VALUES (?, ?, 1) RETURNING id, kind, value, is_on")?
        .rows(
            &[
                Value::Text(target.kind().name()),
                Value::Text(&target.pattern()),
            ],
            |row| {
                added = Some(read_rule(row)?);
                Ok(())
            },
        );
    match outcome {
        Err(error) if error.is_constraint() => Err(EditError::DuplicateRule),
        written => {
            written?;
            added.ok_or(EditError::RuleNotReturned)
        }
    }
}

pub(crate) fn change(database: &Database, id: RuleId, is_on: bool) -> Result<Rule, EditError> {
    let id = i64::try_from(id.0).map_err(|_| EditError::NoSuchRule)?;
    let mut found = None;
    let changed = database
        .prepare("UPDATE rules SET is_on = ? WHERE id = ? RETURNING id, kind, value, is_on")?
        .rows(
            &[Value::Integer(i64::from(is_on)), Value::Integer(id)],
            |row| {
                found = Some(read_rule(row)?);
                Ok(())
            },
        );
    changed?;
    found.ok_or(EditError::NoSuchRule)
}

pub(crate) fn remove(database: &Database, id: RuleId) -> Result<RuleId, EditError> {
    let number = i64::try_from(id.0).map_err(|_| EditError::NoSuchRule)?;
    let removed = database
        .prepare("DELETE FROM rules WHERE id = ?")?
        .run(&[Value::Integer(number)])?;
    if removed == 0 {
        Err(EditError::NoSuchRule)
    } else {
        Ok(id)
    }
}
