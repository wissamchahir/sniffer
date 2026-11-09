use crate::lists::hiding::{Rule, RuleError, RuleId, RuleStore, Target};
use crate::service::{Commands, Handle, View};

use super::Stored;
use super::notebook::{Edit, EditError, HideRule, RuleKey};
use super::reply::{Problem, StorageReply};
use super::service::{Command, StorageService};

pub struct StoredRules {
    commands: Commands<StorageService>,
    view: View<Stored>,
}

impl StoredRules {
    pub fn open(storage: &Handle<StorageService>) -> Result<Self, Problem> {
        let unavailable = storage.read(|stored| stored.notebook_problem.clone());
        if let Some(problem) = unavailable {
            return Err(problem);
        }
        Ok(Self {
            commands: storage.commands(),
            view: storage.view(),
        })
    }

    fn save(&self, edit: Edit) -> Result<(), RuleError> {
        let (reply, answer) = StorageReply::channel();
        self.commands.has_sent(Command::Edit(edit, reply));
        answer
            .recv()
            .unwrap_or(Err(Problem::Stopped))
            .map_err(RuleError::from)
    }

    fn rules(&self) -> Vec<Rule> {
        self.view.read(|stored| stored.notebook.rules().to_vec())
    }

    fn found(&self, id: RuleId) -> Result<Rule, RuleError> {
        self.rules()
            .into_iter()
            .find(|rule| rule.id == id)
            .ok_or(RuleError::NoSuchRule(id))
    }

    fn change(&mut self, id: RuleId, is_on: bool) -> Result<(), RuleError> {
        let rule = self.found(id)?;
        self.save(Edit::ChangeRule(HideRule {
            key: RuleKey::of(&rule.target),
            is_on,
        }))
    }
}

impl From<Problem> for RuleError {
    fn from(problem: Problem) -> Self {
        match problem {
            Problem::Edit(EditError::DuplicateRule) => Self::DuplicateRule,
            Problem::Stopped => Self::Stopped,
            problem => Self::Failed(problem.to_string()),
        }
    }
}

impl RuleStore for StoredRules {
    fn rules(&self) -> Result<Vec<Rule>, RuleError> {
        Ok(self.rules())
    }

    fn add(&mut self, target: Target) -> Result<Rule, RuleError> {
        let key = RuleKey::of(&target);
        self.save(Edit::AddRule(HideRule {
            key: key.clone(),
            is_on: true,
        }))?;
        self.rules()
            .into_iter()
            .find(|rule| rule.target == target)
            .ok_or_else(|| RuleError::Unpublished(key.to_string()))
    }

    fn turn_on(&mut self, id: RuleId) -> Result<(), RuleError> {
        self.change(id, true)
    }

    fn turn_off(&mut self, id: RuleId) -> Result<(), RuleError> {
        self.change(id, false)
    }

    fn remove(&mut self, id: RuleId) -> Result<(), RuleError> {
        let key = RuleKey::of(&self.found(id)?.target);
        self.save(Edit::DeleteRule { key })
    }
}

#[cfg(test)]
mod tests {
    use super::RuleError;
    use crate::storage::notebook::EditError;
    use crate::storage::reply::{Problem, ProblemFailure};

    #[test]
    fn keeps_a_duplicate_rule_and_a_stopped_store_apart_from_a_storage_failure() {
        assert_eq!(
            RuleError::from(Problem::Edit(EditError::DuplicateRule)),
            RuleError::DuplicateRule
        );
        assert_eq!(RuleError::from(Problem::Stopped), RuleError::Stopped);
        assert_eq!(
            RuleError::from(Problem::Failed(ProblemFailure::Refused(
                "disk I/O error".to_owned()
            ))),
            RuleError::Failed("Sniffer couldn't use its storage: disk I/O error".to_owned())
        );
    }
}
