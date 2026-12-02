use crate::assets::Icon;
use crate::peers::{self, Status};
use crate::saved;
use crate::shell::Shell;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{Context, Div, ElementId, Hsla, Role, SharedString, Stateful, div, prelude::*, px};
use sniffer_engine::sightings::{Sighting, Sightings};
use sniffer_engine::storage::NotebookFile;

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

    fn mark(&self, tokens: Tokens, list: usize) -> (Icon, Hsla) {
        match self {
            Self::Everyone => (Icon::Users, tokens.muted),
            Self::Joined => (Icon::Joined, tokens.accent),
            Self::Left => (Icon::Left, tokens.faint),
            Self::NoDirectLink => (Icon::Unlinked, tokens.unlinked),
            Self::Services => (Icon::Service, tokens.faint),
            Self::Hidden => (Icon::EyeOff, tokens.faint),
            Self::AllSaved => (Icon::Notebook, tokens.muted),
            Self::List(_) => (Icon::List, tokens.list(list)),
            Self::History => (Icon::History, tokens.muted),
            Self::Devices => (Icon::Devices, tokens.muted),
            Self::Settings => (Icon::Gear, tokens.muted),
        }
    }
}

pub(crate) fn sidebar(
    chosen: &Place,
    notebook: Option<&NotebookFile>,
    sightings: Option<&Sightings>,
    tokens: Tokens,
    icon_side: f32,
    context: &Context<'_, Shell>,
) -> Div {
    let lists = notebook.map_or_else(Vec::new, saved::list_names);
    let session_places = Place::SESSION.into_iter().map(|place| (place, 0));
    let saved_places = [(Place::AllSaved, 0)].into_iter().chain(
        lists
            .iter()
            .map(|name| Place::List(SharedString::from(name.clone())))
            .zip(0..),
    );
    let browse_places = Place::BROWSE.into_iter().map(|place| (place, 0));
    let mut entries = session_places
        .chain(saved_places)
        .chain(browse_places)
        .zip(0_u64..)
        .map(|((place, list), order)| {
            let mark = place.mark(tokens, list);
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
    let settings = Place::Settings.mark(tokens, 0);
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
                .child(heading(wording::SAVED, tokens).mt(px(tokens::GAP)))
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
        .debug_selector(|| text.to_owned())
        .flex()
        .flex_none()
        .items_center()
        .h(px(tokens::HEADING_HEIGHT))
        .px(px(tokens::HEADING_INSET))
        .text_size(px(tokens::HEADING_SIZE))
        .text_color(tokens.faint)
        .child(text)
}

fn item(
    (place, order): (Place, u64),
    (icon, color): (Icon, Hsla),
    count: Option<usize>,
    chosen: &Place,
    tokens: Tokens,
    icon_side: f32,
    context: &Context<'_, Shell>,
) -> Stateful<Div> {
    let name = place.name();
    let is_chosen = place == *chosen;
    let selector = name.to_string();
    let counted = count.map(|shown| (shown.to_string(), format!("{name} {shown}")));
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
        .child(icon.draw(color, icon_side))
        .child(div().flex_1().min_w_0().truncate().child(name))
        .children(counted.map(|(text, count_selector)| {
            div()
                .debug_selector(|| count_selector)
                .flex_none()
                .text_color(tokens.faint)
                .font_family(tokens::MONO)
                .child(text)
        }))
        .on_click(context.listener(move |shell, _, _, shell_context| {
            shell.choose(place.clone(), shell_context);
        }))
}
