use crate::choices::Addresses;
use crate::columns::Pin;
use crate::details::Fact;
use crate::filters::Field;
use crate::keymap::{Keymap, Keys};
use crate::lists::Arrange;
use crate::palette::{Command, System};
use crate::parts;
use crate::shell::Shell;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{
    AnyElement, Context, Div, Edges, ElementId, FocusHandle, IntoElement, Keystroke, MouseButton,
    Pixels, Point, Role, ScrollHandle, Stateful, Window, anchored, deferred, div, prelude::*, px,
};
use sniffer_engine::hiding::{Target, Warning};
use sniffer_engine::lists::ip_types::CompanyNetwork;
use sniffer_engine::location::AsNumber;
use sniffer_engine::storage::{ListColor, ListName};
use std::net::IpAddr;

#[cfg(test)]
mod tests;

pub(crate) const MENU_WIDTH: f32 = 240.0;
pub(crate) const CONTEXT: &str = "listing";
const QUESTION_WIDTH: f32 = 320.0;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Choice {
    Copy,
    CopyRow,
    Label,
    AddToList,
    ShowOnly(Field, String),
    Hide,
    HideNetwork(AsNumber),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Hiding {
    targets: Vec<Target>,
    warnings: Vec<Warning>,
}

impl Hiding {
    pub(crate) fn asked(targets: Vec<Target>, warnings: Vec<Warning>) -> Option<Self> {
        (!warnings.is_empty()).then_some(Self { targets, warnings })
    }

    pub(crate) fn targets(&self) -> &[Target] {
        &self.targets
    }

    pub(crate) fn warnings(&self) -> &[Warning] {
        &self.warnings
    }

    pub(crate) fn confirmations(&self) -> Vec<Target> {
        self.warnings
            .iter()
            .map(|warning| warning.target.clone())
            .collect()
    }

    pub(crate) fn networks(&self) -> Vec<CompanyNetwork> {
        let mut networks: Vec<CompanyNetwork> = Vec::new();
        for network in self.warnings.iter().flat_map(|warning| &warning.networks) {
            if !networks.contains(network) {
                networks.push(network.clone());
            }
        }
        networks
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Menu {
    pub(crate) address: IpAddr,
    pub(crate) position: Point<Pixels>,
}

#[derive(Clone, Copy)]
pub(crate) struct Room<'shell> {
    pub(crate) scroll: &'shell ScrollHandle,
    pub(crate) height: Pixels,
    handles: &'shell [FocusHandle],
    focused: Option<usize>,
}

impl<'shell> Room<'shell> {
    pub(crate) fn of(
        window: &Window,
        scroll: &'shell ScrollHandle,
        handles: &'shell [FocusHandle],
    ) -> Self {
        Self {
            scroll,
            height: px(f32::from(window.viewport_size().height) - 2.0 * tokens::GAP),
            handles,
            focused: focused(handles, window),
        }
    }

    pub(crate) fn stop(self, drawn: Stateful<Div>, stop: usize) -> Stateful<Div> {
        match self.handles.get(stop) {
            Some(handle) => drawn.track_focus(handle),
            None => drawn,
        }
    }

    pub(crate) fn name(self, text: String, stop: usize) -> Div {
        let selector = format!("Highlighted {text}");
        div()
            .min_w_0()
            .truncate()
            .when(self.focused == Some(stop), |chosen| {
                chosen.debug_selector(|| selector)
            })
            .child(text)
    }

    pub(crate) fn list(self) -> Stateful<Div> {
        div()
            .id("popup-list")
            .min_h_0()
            .overflow_y_scroll()
            .track_scroll(self.scroll)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Stop {
    pub(crate) text: String,
    pub(crate) row: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Effect {
    Row(Menu, Choice),
    Fact(Fact),
    Command(Command),
    Arrange(ListName, Arrange),
    Pin(Pin),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Entry {
    pub(crate) text: String,
    pub(crate) keys: Option<Keys>,
    pub(crate) effect: Effect,
}

impl Entry {
    pub(crate) fn command(command: Command) -> Self {
        Self {
            text: wording::command(&command),
            keys: command.keys(),
            effect: Effect::Command(command),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Swatch {
    pub(crate) color: ListColor,
    pub(crate) is_on: bool,
    pub(crate) entry: Entry,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Part {
    Note(&'static str),
    Entry(Entry),
    Rule,
    Swatches(Vec<Swatch>),
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Listing {
    pub(crate) position: Point<Pixels>,
    pub(crate) width: f32,
    pub(crate) parts: Vec<Part>,
}

impl Listing {
    pub(crate) fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.parts.iter().flat_map(|part| {
            let (one, swatches) = match part {
                Part::Entry(entry) => (Some(entry), [].as_slice()),
                Part::Swatches(swatches) => (None, swatches.as_slice()),
                Part::Note(_) | Part::Rule => (None, [].as_slice()),
            };
            one.into_iter()
                .chain(swatches.iter().map(|swatch| &swatch.entry))
        })
    }

    pub(crate) fn stops(&self) -> Vec<Stop> {
        self.parts
            .iter()
            .enumerate()
            .flat_map(|(row, part)| {
                let texts: Vec<&str> = match part {
                    Part::Entry(entry) => vec![&entry.text],
                    Part::Swatches(swatches) => swatches
                        .iter()
                        .map(|swatch| swatch.entry.text.as_str())
                        .collect(),
                    Part::Note(_) | Part::Rule => Vec::new(),
                };
                texts.into_iter().map(move |text| Stop {
                    text: text.to_owned(),
                    row,
                })
            })
            .collect()
    }

    pub(crate) fn answering(&self, pressed: Keys, keymap: &Keymap) -> Option<&Entry> {
        let sharing = keymap.sharing(pressed, System::CURRENT);
        self.entries().find(|entry| {
            entry
                .keys
                .is_some_and(|keys| keys == pressed || sharing.contains(&keys))
        })
    }
}

pub(crate) fn focused(handles: &[FocusHandle], window: &Window) -> Option<usize> {
    handles.iter().position(|handle| handle.is_focused(window))
}

pub(crate) fn starting(stops: &[Stop], after: Option<usize>, letter: &str) -> Option<usize> {
    let wanted = letter.to_lowercase();
    let first = after.map_or(0, |stop| stop.saturating_add(1));
    (first..stops.len())
        .chain(0..first.min(stops.len()))
        .find(|&stop| {
            stops
                .get(stop)
                .is_some_and(|found| found.text.to_lowercase().starts_with(&wanted))
        })
}

pub(crate) fn letter(keystroke: &Keystroke) -> Option<&str> {
    let held = keystroke.modifiers;
    if held.control || held.alt || held.platform {
        return None;
    }
    let typed = keystroke.key_char.as_deref().unwrap_or(&keystroke.key);
    let mut letters = typed.chars();
    (letters.next().is_some_and(char::is_alphanumeric) && letters.next().is_none()).then_some(typed)
}

pub(crate) fn row(menu: Menu, choices: Vec<Choice>) -> Listing {
    let parts = choices
        .into_iter()
        .map(|choice| {
            Part::Entry(Entry {
                text: wording::choice(&choice),
                keys: Command::Row(choice.clone()).keys(),
                effect: Effect::Row(menu, choice),
            })
        })
        .collect();
    Listing {
        position: menu.position,
        width: MENU_WIDTH,
        parts,
    }
}

pub(crate) fn fact(fact: Fact, position: Point<Pixels>) -> Listing {
    Listing {
        position,
        width: MENU_WIDTH,
        parts: vec![Part::Entry(Entry {
            text: wording::command(&Command::CopyFact(fact)),
            keys: Some(Keys::Copy),
            effect: Effect::Fact(fact),
        })],
    }
}

pub(crate) fn layer(
    listing: &Listing,
    room: Room<'_>,
    (tokens, icon_side): (Tokens, f32),
    context: &Context<'_, Shell>,
) -> AnyElement {
    let mut order = 0_usize..;
    let parts: Vec<AnyElement> = listing
        .parts
        .iter()
        .map(|part| match part {
            Part::Note(note) => div()
                .debug_selector(|| (*note).to_owned())
                .px(px(tokens::HEADER_INSET))
                .py(px(tokens::FACT_INSET))
                .text_color(tokens.muted)
                .child(*note)
                .into_any_element(),
            Part::Rule => div()
                .h(px(1.0))
                .my(px(tokens::FACT_INSET))
                .bg(tokens.rule)
                .into_any_element(),
            Part::Entry(line) => entry(
                line,
                order.next().unwrap_or_default(),
                (room, tokens),
                context,
            )
            .into_any_element(),
            Part::Swatches(swatches) => div()
                .flex()
                .gap(px(tokens::FACT_INSET))
                .px(px(tokens::GAP))
                .py(px(tokens::FACT_INSET))
                .children(
                    swatches
                        .iter()
                        .zip(order.by_ref())
                        .map(|(shown, at)| swatch(shown, at, (room, tokens, icon_side), context)),
                )
                .into_any_element(),
        })
        .collect();
    popover(
        listing.position,
        room.list()
            .w(px(listing.width))
            .max_h(room.height)
            .py(px(tokens::FACT_INSET))
            .children(parts),
        tokens,
        context,
    )
}

fn picking(drawn: Stateful<Div>, effect: Effect, context: &Context<'_, Shell>) -> Stateful<Div> {
    drawn.on_click(context.listener(move |shell, _, window, shell_context| {
        shell.carry_out(effect.clone(), window, shell_context);
    }))
}

fn entry(
    line: &Entry,
    stop: usize,
    (room, tokens): (Room<'_>, Tokens),
    context: &Context<'_, Shell>,
) -> Stateful<Div> {
    let text = line.text.clone();
    let selector = format!("Menu {text}");
    let hint = line.keys.and_then(|keys| keys.shown(context));
    let hinted = hint.map(|written| {
        let keyed = format!("Keys {text} {written}");
        div()
            .debug_selector(|| keyed)
            .ml_auto()
            .pl(px(tokens::GAP))
            .text_size(px(tokens::HEADING_SIZE))
            .text_color(tokens.muted)
            .child(written)
    });
    let drawn = div()
        .id(ElementId::NamedInteger(
            "menu-entry".into(),
            u64::try_from(stop).unwrap_or(u64::MAX),
        ))
        .debug_selector(|| selector)
        .role(Role::MenuItem)
        .aria_label(text.clone())
        .tab_index(0)
        .flex()
        .items_center()
        .h(px(tokens::ITEM_HEIGHT))
        .gap(px(tokens::GAP))
        .px(px(tokens::HEADER_INSET))
        .cursor_pointer()
        .hover(move |style| style.bg(tokens.hover))
        .focus_visible(move |style| style.bg(tokens.selected))
        .child(room.name(text, stop))
        .children(hinted);
    picking(room.stop(drawn, stop), line.effect.clone(), context)
}

fn swatch(
    shown: &Swatch,
    stop: usize,
    (room, tokens, icon_side): (Room<'_>, Tokens, f32),
    context: &Context<'_, Shell>,
) -> Stateful<Div> {
    let name = shown.entry.text.clone();
    let selector = format!("Color {name}");
    let is_on = shown.is_on;
    let drawn = div()
        .id(ElementId::NamedInteger(
            "menu-entry".into(),
            u64::try_from(stop).unwrap_or(u64::MAX),
        ))
        .debug_selector(|| selector)
        .role(Role::RadioButton)
        .aria_label(name)
        .aria_selected(is_on)
        .tab_index(0)
        .flex()
        .flex_none()
        .items_center()
        .justify_center()
        .size(px(tokens::ITEM_HEIGHT))
        .cursor_pointer()
        .when(is_on, |item| item.bg(tokens.selected))
        .hover(move |style| style.bg(tokens.hover))
        .focus_visible(move |style| style.bg(tokens.selected))
        .child(div().size(px(icon_side)).bg(tokens.list(shown.color)));
    picking(room.stop(drawn, stop), shown.entry.effect.clone(), context)
}

pub(crate) fn hide_layer(
    (hiding, position): (&Hiding, Point<Pixels>),
    (tokens, addresses): (Tokens, Addresses),
    context: &Context<'_, Shell>,
) -> AnyElement {
    let question = wording::hide_anyway(hiding, addresses);
    let selector = question.clone();
    let chosen = hiding.clone();
    let body = div()
        .w(px(QUESTION_WIDTH))
        .flex()
        .flex_col()
        .gap(px(tokens::GAP))
        .p(px(tokens::HEADER_INSET))
        .child(div().debug_selector(|| selector).child(question))
        .child(
            div()
                .flex()
                .justify_end()
                .gap(px(tokens::GAP))
                .child(
                    parts::button(wording::CANCEL, tokens).on_click(context.listener(
                        |shell, _, _, shell_context| {
                            shell.close_overlay(shell_context);
                        },
                    )),
                )
                .child(
                    parts::button(wording::HIDE_ANYWAY, tokens).on_click(context.listener(
                        move |shell, _, _, shell_context| {
                            shell.hide_anyway(&chosen, shell_context);
                        },
                    )),
                ),
        );
    popover(position, body, tokens, context)
}

pub(crate) fn popover(
    position: Point<Pixels>,
    body: impl IntoElement,
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> AnyElement {
    let panel = div()
        .id("menu")
        .debug_selector(|| "Popup".to_owned())
        .role(Role::Menu)
        .occlude()
        .bg(tokens.background)
        .border_1()
        .border_color(tokens.rule)
        .child(body);
    let shade = div()
        .id("menu-shade")
        .absolute()
        .top_0()
        .left_0()
        .size_full()
        .occlude()
        .on_mouse_down(
            MouseButton::Left,
            context.listener(|shell, _, _, shell_context| shell.close_overlay(shell_context)),
        )
        .on_mouse_down(
            MouseButton::Right,
            context.listener(|shell, _, _, shell_context| shell.close_overlay(shell_context)),
        );
    div()
        .absolute()
        .top_0()
        .left_0()
        .size_full()
        .child(deferred(shade).with_priority(1))
        .child(
            deferred(
                anchored()
                    .position(position)
                    .snap_to_window_with_margin(Edges::all(px(tokens::GAP)))
                    .child(panel),
            )
            .with_priority(2),
        )
        .into_any_element()
}
