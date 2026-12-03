use crate::assets::Icon;
use crate::choices::Sidebar;
use crate::lists::Dragged;
use crate::menu;
use crate::palette::Command;
use crate::parts;
use crate::peers::{self, Status};
use crate::saved;
use crate::shell::{Area, Shell};
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{
    AnyElement, ClickEvent, Context, Div, ElementId, Hsla, MouseButton, MouseDownEvent, Pixels,
    Point, Role, SharedString, Stateful, canvas, div, prelude::*, px,
};
use sniffer_engine::sightings::{Sighting, Sightings};
use sniffer_engine::storage::{ListColor, ListName, NotebookFile, SavedList};
use std::rc::Rc;

#[cfg(test)]
mod tests;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    Everyone,
    Joined,
    Left,
    NoDirectLink,
    Services,
    Hidden,
    AllSaved,
    List(SharedString),
    History,
    Devices,
    Settings,
}

impl Place {
    const SESSION: [Self; 6] = [
        Self::Everyone,
        Self::Joined,
        Self::Left,
        Self::NoDirectLink,
        Self::Services,
        Self::Hidden,
    ];
    const BROWSE: [Self; 2] = [Self::History, Self::Devices];

    pub(crate) fn holds(&self, sighting: &Sighting, status: Status) -> bool {
        match self {
            Self::Everyone => sighting.is_shown() && status != Status::Service,
            Self::Joined => sighting.is_shown() && status == Status::Joined,
            Self::Left => sighting.is_shown() && status == Status::Left,
            Self::NoDirectLink => sighting.is_shown() && status == Status::NoDirectLink,
            Self::Services => sighting.is_shown() && status == Status::Service,
            Self::Hidden => sighting.is_hidden(),
            Self::AllSaved | Self::List(_) | Self::History | Self::Devices | Self::Settings => {
                false
            }
        }
    }

    pub(crate) fn in_order(lists: impl IntoIterator<Item = Self>) -> impl Iterator<Item = Self> {
        Self::SESSION
            .into_iter()
            .chain([Self::AllSaved])
            .chain(lists)
            .chain(Self::BROWSE)
            .chain([Self::Settings])
    }

    pub(crate) fn in_session(sighting: &Sighting, status: Status) -> Option<Self> {
        Self::SESSION
            .into_iter()
            .find(|place| place.holds(sighting, status))
    }

    pub(crate) fn is_session(&self) -> bool {
        Self::SESSION.contains(self)
    }

    pub(crate) fn is_mixed(&self) -> bool {
        matches!(self, Self::Everyone | Self::Hidden)
    }

    pub(crate) fn name(&self) -> SharedString {
        match self {
            Self::Everyone => wording::EVERYONE.into(),
            Self::Joined => wording::JOINED.into(),
            Self::Left => wording::LEFT.into(),
            Self::NoDirectLink => wording::NO_DIRECT_LINK.into(),
            Self::Services => wording::SERVICES.into(),
            Self::Hidden => wording::HIDDEN.into(),
            Self::AllSaved => wording::ALL_SAVED.into(),
            Self::List(name) => name.clone(),
            Self::History => wording::HISTORY.into(),
            Self::Devices => wording::DEVICES.into(),
            Self::Settings => wording::SETTINGS.into(),
        }
    }

    pub(crate) fn commands(&self) -> Vec<Command> {
        let own = match self {
            Self::AllSaved => vec![Command::NewList, Command::Import, Command::Export],
            Self::Devices => vec![Command::Source, Command::CheckCaptureSetup],
            Self::Everyone
            | Self::Joined
            | Self::Left
            | Self::NoDirectLink
            | Self::Services
            | Self::Hidden
            | Self::List(_)
            | Self::History
            | Self::Settings => Vec::new(),
        };
        [Command::Show(self.clone())]
            .into_iter()
            .chain(own)
            .chain([Command::Sidebar(Sidebar::Hidden)])
            .collect()
    }

    fn mark(&self, tokens: Tokens, color: Option<ListColor>) -> (Icon, Hsla) {
        match self {
            Self::Everyone => (Icon::Users, tokens.muted),
            Self::Joined => (Icon::Joined, tokens.accent),
            Self::Left => (Icon::Left, tokens.faint),
            Self::NoDirectLink => (Icon::Unlinked, tokens.unlinked),
            Self::Services => (Icon::Service, tokens.faint),
            Self::Hidden => (Icon::EyeOff, tokens.faint),
            Self::AllSaved => (Icon::Notebook, tokens.muted),
            Self::List(_) => (
                Icon::List,
                color.map_or(tokens.muted, |shown| tokens.list(shown)),
            ),
            Self::History => (Icon::History, tokens.muted),
            Self::Devices => (Icon::Devices, tokens.muted),
            Self::Settings => (Icon::Gear, tokens.muted),
        }
    }
}

pub(crate) fn sidebar(
    (chosen, lists_area, is_saved_heading_hovered): (&Place, &Area, bool),
    (notebook, lists): (Option<&NotebookFile>, &[SavedList]),
    sightings: Option<&Sightings>,
    tokens: Tokens,
    icon_side: f32,
    context: &Context<'_, Shell>,
) -> Div {
    let session_places = Place::SESSION.into_iter().map(|place| (place, None));
    let saved_places = [(Place::AllSaved, None)]
        .into_iter()
        .chain(lists.iter().map(|list| {
            (
                Place::List(SharedString::from(list.name.text().to_owned())),
                Some(list.color),
            )
        }));
    let browse_places = Place::BROWSE.into_iter().map(|place| (place, None));
    let mut entries = session_places
        .chain(saved_places)
        .chain(browse_places)
        .zip(0_u64..)
        .map(|((place, color), order)| {
            let (icon, hue) = place.mark(tokens, color);
            let mark = (icon, hue, color.map(ListColor::word));
            let count = match &place {
                Place::AllSaved => notebook.map(|known| saved::count(known, None)),
                Place::List(name) => notebook.map(|known| saved::count(known, Some(name))),
                Place::Everyone
                | Place::Joined
                | Place::Left
                | Place::NoDirectLink
                | Place::Services
                | Place::Hidden => sightings.map(|known| peers::count(known, &place)),
                Place::History | Place::Devices | Place::Settings => None,
            };
            item(
                (place, order),
                mark,
                count,
                chosen,
                tokens,
                icon_side,
                context,
            )
        });
    let session: Vec<_> = entries.by_ref().take(Place::SESSION.len()).collect();
    let saved: Vec<_> = entries
        .by_ref()
        .take(lists.len().saturating_add(1))
        .collect();
    let browse: Vec<_> = entries.collect();
    let (settings_icon, settings_hue) = Place::Settings.mark(tokens, None);
    let settings = (settings_icon, settings_hue, None);
    div()
        .flex()
        .flex_col()
        .flex_none()
        .w(px(tokens::SIDEBAR_WIDTH))
        .h_full()
        .pb(px(tokens::GAP))
        .child(
            div()
                .id("sidebar-scroll")
                .flex()
                .flex_col()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .child(heading(wording::SESSION, tokens))
                .children(session)
                .child(
                    saved_heading(lists_area, tokens, context)
                        .when(is_saved_heading_hovered, |hovered| {
                            hovered.child(new_list(tokens, icon_side, context))
                        }),
                )
                .children(saved)
                .child(heading(wording::BROWSE, tokens).mt(px(tokens::GAP)))
                .children(browse),
        )
        .child(item(
            (Place::Settings, u64::MAX),
            settings,
            None,
            chosen,
            tokens,
            icon_side,
            context,
        ))
}

fn heading(text: &'static str, tokens: Tokens) -> Div {
    div()
        .flex()
        .flex_none()
        .items_center()
        .h(px(tokens::HEADING_HEIGHT))
        .pl(px(tokens::HEADING_INSET))
        .pr(px(tokens::HEADING_INSET))
        .text_size(px(tokens::HEADING_SIZE))
        .text_color(tokens.faint)
        .child(
            div()
                .debug_selector(|| text.to_owned())
                .flex_1()
                .child(text),
        )
}

fn saved_heading(lists_area: &Area, tokens: Tokens, context: &Context<'_, Shell>) -> Stateful<Div> {
    let tracked = Rc::clone(lists_area);
    heading(wording::SAVED, tokens)
        .id("saved-heading")
        .mt(px(tokens::GAP))
        .pr(px(tokens::GAP))
        .relative()
        .child(
            canvas(
                move |bounds, _, _| tracked.set(Some(bounds)),
                |_, (), _, _| {},
            )
            .absolute()
            .size_full(),
        )
        .on_hover(
            context.listener(|shell, is_hovered: &bool, _, shell_context| {
                shell.hover_saved_heading(*is_hovered, shell_context);
            }),
        )
}

fn new_list(tokens: Tokens, icon_side: f32, context: &Context<'_, Shell>) -> Stateful<Div> {
    parts::icon_button(wording::NEW_LIST, Icon::Plus, icon_side, tokens)
        .h(px(tokens::HEADING_HEIGHT))
        .w(px(tokens::HEADING_HEIGHT))
        .on_click(
            context.listener(|shell, _: &ClickEvent, window, shell_context| {
                shell.ask_list_name(window, shell_context);
            }),
        )
}

fn item(
    (place, order): (Place, u64),
    (icon, color, mark_word): (Icon, Hsla, Option<&'static str>),
    count: Option<usize>,
    chosen: &Place,
    tokens: Tokens,
    icon_side: f32,
    context: &Context<'_, Shell>,
) -> Stateful<Div> {
    let name = place.name();
    let list = match &place {
        Place::List(text) => ListName::parse(text).ok(),
        Place::Everyone
        | Place::Joined
        | Place::Left
        | Place::NoDirectLink
        | Place::Services
        | Place::Hidden
        | Place::AllSaved
        | Place::History
        | Place::Devices
        | Place::Settings => None,
    };
    let mark_selector = format!("Sidebar {name} {}", mark_word.unwrap_or_default());
    let is_chosen = place == *chosen;
    let selector = name.to_string();
    let counted = count
        .filter(|&shown| shown > 0 && !is_chosen)
        .map(|shown| (shown.to_string(), format!("{name} {shown}")));
    div()
        .id(ElementId::NamedInteger("place".into(), order))
        .debug_selector(|| selector)
        .role(Role::Button)
        .aria_label(name.clone())
        .aria_selected(is_chosen)
        .tab_index(0)
        .flex()
        .flex_none()
        .items_center()
        .gap(px(tokens::GAP))
        .h(px(tokens::ITEM_HEIGHT))
        .mx(px(tokens::GAP))
        .px(px(tokens::GAP))
        .cursor_pointer()
        .when(is_chosen, |chosen_item| chosen_item.bg(tokens.selected))
        .when(!is_chosen, |other| {
            other.hover(move |style| style.bg(tokens.hover))
        })
        .focus_visible(move |style| style.bg(tokens.selected))
        .child(icon.draw(color, icon_side).debug_selector(|| mark_selector))
        .child(div().flex_1().min_w_0().truncate().child(name))
        .children(counted.map(|(text, count_selector)| {
            div()
                .debug_selector(|| count_selector)
                .flex_none()
                .text_color(tokens.faint)
                .font_family(tokens.mono)
                .text_size(px(tokens::COUNT_SIZE))
                .child(text)
        }))
        .on_mouse_down(MouseButton::Right, {
            let pointed = place.clone();
            let arranged = list.clone();
            context.listener(
                move |shell, event: &MouseDownEvent, _, shell_context| match &arranged {
                    Some(pointed_list) => {
                        shell.open_arrange(pointed_list.clone(), event.position, shell_context);
                    }
                    None => shell.open_place_menu(pointed.clone(), event.position, shell_context),
                },
            )
        })
        .when_some(list, |item, target| {
            item.drag_over::<Dragged>(move |style, _, _, _| style.bg(tokens.selected))
                .on_drop(
                    context.listener(move |shell, dragged: &Dragged, _, shell_context| {
                        shell.drop_on_list(target.clone(), dragged, shell_context);
                    }),
                )
        })
        .on_click(context.listener(move |shell, _, _, shell_context| {
            shell.choose(place.clone(), shell_context);
        }))
}

pub(crate) fn place_layer(
    (place, position): (&Place, Point<Pixels>),
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> AnyElement {
    let entries = place
        .commands()
        .into_iter()
        .zip(0_u64..)
        .map(|(command, order)| {
            menu::entry(wording::command(&command), order, tokens).on_click(context.listener(
                move |shell, _, window, shell_context| {
                    shell.close_overlay(shell_context);
                    shell.run(command.clone(), window, shell_context);
                },
            ))
        });
    let body = div()
        .w(px(menu::MENU_WIDTH))
        .py(px(tokens::FACT_INSET))
        .children(entries);
    menu::popover(position, body, tokens, context)
}
