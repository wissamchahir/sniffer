use super::Command;
use crate::shell::Shell;
use gpui::{Context, SharedString, Window};
use std::fmt;
use std::mem;
use std::rc::Rc;

#[cfg(test)]
mod tests;

type Answered<T> =
    Rc<dyn Fn(&mut Shell, T, &mut Window, &mut Context<'_, Shell>) -> Result<(), SharedString>>;

pub(crate) struct Reply<T>(Answered<T>);

impl<T> Reply<T> {
    pub(crate) fn give(
        &self,
        shell: &mut Shell,
        answer: T,
        window: &mut Window,
        context: &mut Context<'_, Shell>,
    ) -> Result<(), SharedString> {
        (self.0)(shell, answer, window, context)
    }
}

impl<T> Clone for Reply<T> {
    fn clone(&self) -> Self {
        Self(Rc::clone(&self.0))
    }
}

impl<T> fmt::Debug for Reply<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Reply")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Prompt {
    pub(crate) title: SharedString,
    pub(crate) placeholder: SharedString,
    pub(crate) refused: Option<SharedString>,
}

impl Prompt {
    pub(crate) fn new(
        title: impl Into<SharedString>,
        placeholder: impl Into<SharedString>,
    ) -> Self {
        Self {
            title: title.into(),
            placeholder: placeholder.into(),
            refused: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Item {
    pub(crate) title: SharedString,
    pub(crate) subtitle: Option<SharedString>,
}

impl Item {
    pub(crate) fn new(title: impl Into<SharedString>) -> Self {
        Self {
            title: title.into(),
            subtitle: None,
        }
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the first commands to choose in the palette come after it"
        )
    )]
    pub(crate) fn with_subtitle(mut self, subtitle: impl Into<SharedString>) -> Self {
        self.subtitle = Some(subtitle.into());
        self
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Text {
    pub(crate) prompt: Prompt,
    pub(crate) start: SharedString,
    pub(crate) confirm: SharedString,
    pub(crate) reply: Reply<String>,
}

impl Text {
    pub(crate) fn new(
        prompt: Prompt,
        start: impl Into<SharedString>,
        confirm: impl Into<SharedString>,
        reply: impl Fn(
            &mut Shell,
            String,
            &mut Window,
            &mut Context<'_, Shell>,
        ) -> Result<(), SharedString>
        + 'static,
    ) -> Self {
        Self {
            prompt,
            start: start.into(),
            confirm: confirm.into(),
            reply: Reply(Rc::new(reply)),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct One {
    pub(crate) prompt: Prompt,
    pub(crate) items: Vec<Item>,
    pub(crate) reply: Reply<usize>,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the first commands to choose in the palette come after it"
    )
)]
impl One {
    pub(crate) fn new<T>(
        prompt: Prompt,
        choices: Vec<(Item, T)>,
        answer: impl Fn(&mut Shell, T, &mut Window, &mut Context<'_, Shell>) -> Result<(), SharedString>
        + 'static,
    ) -> Self
    where
        T: Clone + 'static,
    {
        let (items, values): (Vec<Item>, Vec<T>) = choices.into_iter().unzip();
        let reply = move |shell: &mut Shell,
                          place: usize,
                          window: &mut Window,
                          context: &mut Context<'_, Shell>| {
            match values.get(place) {
                Some(value) => answer(shell, value.clone(), window, context),
                None => Ok(()),
            }
        };
        Self {
            prompt,
            items,
            reply: Reply(Rc::new(reply)),
        }
    }
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the first commands to choose in the palette come after it"
    )
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Choice<T> {
    pub(crate) item: Item,
    pub(crate) value: T,
    pub(crate) is_ticked: bool,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the first commands to choose in the palette come after it"
    )
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Picked<T> {
    pub(crate) ticked: Vec<T>,
    pub(crate) typed: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Origin {
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the first commands to choose in the palette come after it"
        )
    )]
    Offered(usize),
    Typed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Tickable {
    pub(crate) item: Item,
    pub(crate) is_ticked: bool,
    pub(crate) origin: Origin,
}

#[derive(Clone, Debug)]
pub(crate) struct Several {
    pub(crate) prompt: Prompt,
    pub(crate) confirm: SharedString,
    pub(crate) items: Vec<Tickable>,
    pub(crate) offer: Option<fn(&str) -> String>,
    pub(crate) reply: Reply<Vec<Tickable>>,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the first commands to choose in the palette come after it"
    )
)]
impl Several {
    pub(crate) fn new<T>(
        (prompt, confirm): (Prompt, impl Into<SharedString>),
        choices: Vec<Choice<T>>,
        offer: Option<fn(&str) -> String>,
        answer: impl Fn(
            &mut Shell,
            Picked<T>,
            &mut Window,
            &mut Context<'_, Shell>,
        ) -> Result<(), SharedString>
        + 'static,
    ) -> Self
    where
        T: Clone + 'static,
    {
        let mut values = Vec::with_capacity(choices.len());
        let items = choices
            .into_iter()
            .enumerate()
            .map(|(place, choice)| {
                values.push(choice.value);
                Tickable {
                    item: choice.item,
                    is_ticked: choice.is_ticked,
                    origin: Origin::Offered(place),
                }
            })
            .collect();
        let reply = move |shell: &mut Shell,
                          ticked: Vec<Tickable>,
                          window: &mut Window,
                          context: &mut Context<'_, Shell>| {
            let mut picked = Picked {
                ticked: Vec::new(),
                typed: Vec::new(),
            };
            for tickable in ticked {
                match tickable.origin {
                    Origin::Offered(place) => {
                        picked.ticked.extend(values.get(place).cloned());
                    }
                    Origin::Typed => picked.typed.push(tickable.item.title.to_string()),
                }
            }
            answer(shell, picked, window, context)
        };
        Self {
            prompt,
            confirm: confirm.into(),
            items,
            offer,
            reply: Reply(Rc::new(reply)),
        }
    }

    pub(crate) fn ticked(&self) -> Vec<Tickable> {
        self.items
            .iter()
            .filter(|tickable| tickable.is_ticked)
            .cloned()
            .collect()
    }

    pub(crate) fn ticked_count(&self) -> usize {
        self.items
            .iter()
            .filter(|tickable| tickable.is_ticked)
            .count()
    }

    pub(crate) fn toggle(&mut self, place: usize) {
        if let Some(tickable) = self.items.get_mut(place) {
            tickable.is_ticked = !tickable.is_ticked;
        }
    }

    pub(crate) fn add(&mut self, typed: &str) {
        self.items.push(Tickable {
            item: Item::new(typed.trim().to_owned()),
            is_ticked: true,
            origin: Origin::Typed,
        });
    }

    fn offered(&self, typed: &str) -> Option<SharedString> {
        let wanted = typed.trim();
        let is_new = !wanted.is_empty()
            && self
                .items
                .iter()
                .all(|tickable| tickable.item.title.to_lowercase() != wanted.to_lowercase());
        self.offer
            .filter(|_| is_new)
            .map(|_| SharedString::from(wanted.to_owned()))
    }
}

#[derive(Clone, Debug)]
pub(crate) enum Shown {
    Commands,
    Text(Text),
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the first commands to choose in the palette come after it"
        )
    )]
    One(One),
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "the first commands to choose in the palette come after it"
        )
    )]
    Several(Several),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Row {
    Command(Command),
    Confirm,
    Item(usize),
    Offer(SharedString),
}

impl Shown {
    pub(crate) fn prompt(&self) -> Option<&Prompt> {
        match self {
            Self::Commands => None,
            Self::Text(text) => Some(&text.prompt),
            Self::One(one) => Some(&one.prompt),
            Self::Several(several) => Some(&several.prompt),
        }
    }

    fn prompt_mut(&mut self) -> Option<&mut Prompt> {
        match self {
            Self::Commands => None,
            Self::Text(text) => Some(&mut text.prompt),
            Self::One(one) => Some(&mut one.prompt),
            Self::Several(several) => Some(&mut several.prompt),
        }
    }

    pub(crate) fn start(&self) -> SharedString {
        match self {
            Self::Text(text) => text.start.clone(),
            Self::Commands | Self::One(_) | Self::Several(_) => SharedString::default(),
        }
    }

    pub(crate) fn first(&self) -> usize {
        match self {
            Self::Several(_) => 1,
            Self::Commands | Self::Text(_) | Self::One(_) => 0,
        }
    }

    pub(crate) fn rows(&self, typed: &str) -> Vec<Row> {
        let items = |titles: &mut dyn Iterator<Item = &Item>| -> Vec<Row> {
            titles
                .enumerate()
                .filter(|(_, item)| matches(&item.title, typed))
                .map(|(place, _)| Row::Item(place))
                .collect()
        };
        match self {
            Self::Commands => Vec::new(),
            Self::Text(_) => vec![Row::Confirm],
            Self::One(one) => items(&mut one.items.iter()),
            Self::Several(several) => [Row::Confirm]
                .into_iter()
                .chain(items(
                    &mut several.items.iter().map(|tickable| &tickable.item),
                ))
                .chain(several.offered(typed).map(Row::Offer))
                .collect(),
        }
    }
}

#[derive(Clone, Debug)]
struct Level {
    shown: Shown,
    chosen: usize,
}

#[derive(Clone, Debug)]
struct Left {
    level: Level,
    typed: SharedString,
}

#[derive(Clone, Debug)]
pub(crate) struct Palette {
    level: Level,
    below: Vec<Left>,
}

impl Palette {
    pub(crate) fn new(shown: Shown) -> Self {
        Self {
            level: Level {
                chosen: shown.first(),
                shown,
            },
            below: Vec::new(),
        }
    }

    pub(crate) fn shown(&self) -> &Shown {
        &self.level.shown
    }

    pub(crate) fn shown_mut(&mut self) -> &mut Shown {
        &mut self.level.shown
    }

    pub(crate) fn chosen(&self) -> usize {
        self.level.chosen
    }

    pub(crate) fn choose(&mut self, chosen: usize) {
        self.level.chosen = chosen;
    }

    pub(crate) fn is_first(&self) -> bool {
        self.below.is_empty()
    }

    pub(crate) fn push(&mut self, shown: Shown, typed: SharedString) {
        let level = Level {
            chosen: shown.first(),
            shown,
        };
        let left = mem::replace(&mut self.level, level);
        self.below.push(Left { level: left, typed });
    }

    pub(crate) fn back(&mut self) -> Option<SharedString> {
        let left = self.below.pop()?;
        self.level = left.level;
        Some(left.typed)
    }

    pub(crate) fn retyped(&mut self) {
        self.level.chosen = self.level.shown.first();
        if let Some(prompt) = self.level.shown.prompt_mut() {
            prompt.refused = None;
        }
    }

    pub(crate) fn refuse(&mut self, reason: SharedString) {
        if let Some(prompt) = self.level.shown.prompt_mut() {
            prompt.refused = Some(reason);
        }
    }
}

pub(crate) fn matches(name: &str, typed: &str) -> bool {
    let lowered = name.to_lowercase();
    typed
        .split_whitespace()
        .map(str::to_lowercase)
        .all(|word| lowered.contains(word.as_str()))
}
