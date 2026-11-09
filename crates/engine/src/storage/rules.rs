use crate::lists::hiding::{Rule, RuleId, RuleStore, Target};
use crate::service::{Commands, Handle, View};

use super::Stored;
use super::notebook::{Edit, HideRule, RuleKey};
use super::reply::{Problem, StorageReply};
use super::service::{Command, StorageService};

pub struct StoredRules {
    commands: Commands<StorageService>,
    view: View<Stored>,
}

impl StoredRules {
    pub fn open(storage: &Handle<StorageService>) -> Result<Self, Problem> {
        let unavailable = storage.read(|stored| stored.unavailable.clone());
        if let Some(problem) = unavailable {
            return Err(problem);
        }
        Ok(Self {
            commands: storage.commands(),
            view: storage.view(),
        })
    }

    fn save(&self, edit: Edit) -> Result<(), String> {
        let (reply, answer) = StorageReply::channel();
        self.commands.send(Command::Edit(edit, reply));
        answer
            .recv()
            .unwrap_or(Err(Problem::Stopped))
            .map_err(|problem| problem.to_string())
    }

    fn rules(&self) -> Vec<Rule> {
        self.view.read(|stored| stored.notebook.rules().to_vec())
    }

    fn found(&self, id: RuleId) -> Result<Rule, String> {
        self.rules()
            .into_iter()
            .find(|rule| rule.id == id)
            .ok_or_else(|| format!("no rule has the ID {}", id.0))
    }

    fn change(&mut self, id: RuleId, is_on: bool) -> Result<(), String> {
        let rule = self.found(id)?;
        self.save(Edit::ChangeRule(HideRule {
            key: RuleKey::of(&rule.target),
            note: rule.note,
            is_on,
        }))
    }
}

impl RuleStore for StoredRules {
    fn rules(&self) -> Result<Vec<Rule>, String> {
        Ok(self.rules())
    }

    fn add(&mut self, target: Target, note: Option<String>) -> Result<Rule, String> {
        let key = RuleKey::of(&target);
        self.save(Edit::AddRule(HideRule {
            key: key.clone(),
            note,
            is_on: true,
        }))?;
        self.rules()
            .into_iter()
            .find(|rule| rule.target == target)
            .ok_or_else(|| format!("the saved rule for {key} isn't published"))
    }

    fn turn_on(&mut self, id: RuleId) -> Result<(), String> {
        self.change(id, true)
    }

    fn turn_off(&mut self, id: RuleId) -> Result<(), String> {
        self.change(id, false)
    }

    fn remove(&mut self, id: RuleId) -> Result<(), String> {
        let key = RuleKey::of(&self.found(id)?.target);
        self.save(Edit::DeleteRule { key })
    }
}
