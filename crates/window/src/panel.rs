use crate::assets::Icon;
use crate::engine::Unstarted;
use crate::search::Query;
use crate::sidebar::Place;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{AnyElement, Div, Entity, FontWeight, SharedString, Stateful, div, prelude::*, px};
use gpui_component::input::{Input, InputState};

const SEARCH_WIDTH: f32 = 220.0;

pub(crate) struct Shown<'shell> {
    pub(crate) place: &'shell Place,
    pub(crate) unstarted: Option<&'shell Unstarted>,
    pub(crate) search: &'shell Entity<InputState>,
    pub(crate) query: &'shell Query,
    pub(crate) actions: Vec<AnyElement>,
    pub(crate) chips: Option<Div>,
    pub(crate) has_filters: bool,
    pub(crate) count: Option<String>,
    pub(crate) icon_side: f32,
    pub(crate) start: Option<AnyElement>,
    pub(crate) add_from_session: Option<AnyElement>,
    pub(crate) clear_filters: Option<AnyElement>,
}

pub(crate) fn panel(shown: Shown<'_>, table: Option<Stateful<Div>>, tokens: Tokens) -> Div {
    let place = shown.place;
    let has_table = table.is_some();
    let has_search = !matches!(place, Place::Devices | Place::Settings);
    let is_ready = place.is_session()
        && !shown.has_filters
        && shown.query.is_empty()
        && shown.unstarted.is_none();
    let is_empty_list = matches!(place, Place::List(_)) && shown.query.is_empty();
    let empty = if shown.has_filters {
        None
    } else if shown.query.is_empty() {
        empty_state(place, shown.unstarted)
    } else {
        Some((
            wording::no_match(shown.query).into(),
            wording::SEARCH_COVERS.into(),
        ))
    };
    div()
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .bg(tokens.background)
        .border_1()
        .border_color(tokens.rule)
        .child(
            div()
                .flex()
                .flex_none()
                .items_center()
                .h(px(tokens::HEADER_HEIGHT))
                .px(px(tokens::HEADER_INSET))
                .border_b_1()
                .border_color(tokens.rule)
                .gap(px(tokens::GAP))
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .font_weight(FontWeight::MEDIUM)
                        .child(place.name()),
                )
                .children(shown.count.map(|count| {
                    let selector = format!("Count {count}");
                    div()
                        .debug_selector(|| selector)
                        .flex_none()
                        .font_family(tokens.mono)
                        .text_size(px(tokens::FIGURES_SIZE))
                        .text_color(tokens.faint)
                        .child(count)
                }))
                .child(div().flex_1())
                .children(shown.actions)
                .when(has_search, |header| {
                    header.child(
                        div()
                            .debug_selector(|| format!("Field {}", wording::SEARCH))
                            .flex_none()
                            .w(px(SEARCH_WIDTH))
                            .border_1()
                            .border_color(tokens.rule)
                            .child(
                                Input::new(shown.search)
                                    .aria_label(wording::SEARCH)
                                    .appearance(false)
                                    .prefix(
                                        Icon::Search
                                            .draw(tokens.faint, shown.icon_side)
                                            .debug_selector(|| format!("Mark {}", wording::SEARCH)),
                                    ),
                            ),
                    )
                }),
        )
        .children(shown.chips)
        .children(table)
        .when(shown.has_filters && !has_table, |panel| {
            panel.child(
                empty_place()
                    .child(
                        div()
                            .debug_selector(|| wording::NO_FILTER_MATCH.to_owned())
                            .child(wording::NO_FILTER_MATCH),
                    )
                    .children(shown.clear_filters.map(|clear| {
                        div()
                            .debug_selector(|| format!("Action {}", wording::CLEAR_FILTERS))
                            .child(clear)
                    })),
            )
        })
        .children(empty.filter(|_| !has_table).map(|(title, steps)| {
            empty_note(title, steps, tokens)
                .children(shown.start.filter(|_| is_ready).map(|start| {
                    div()
                        .debug_selector(|| format!("Action {}", wording::READY))
                        .child(start)
                }))
                .children(shown.add_from_session.filter(|_| is_empty_list))
        }))
}

fn empty_place() -> Div {
    div()
        .flex()
        .flex_col()
        .flex_1()
        .items_center()
        .justify_center()
        .gap(px(tokens::GAP))
        .p(px(tokens::EMPTY_INSET))
        .text_center()
}

pub(crate) fn empty_note(title: SharedString, steps: SharedString, tokens: Tokens) -> Div {
    let (title_selector, steps_selector) = (title.to_string(), steps.to_string());
    empty_place()
        .child(
            div()
                .debug_selector(|| title_selector)
                .text_size(px(tokens::EMPTY_TITLE_SIZE))
                .line_height(px(tokens::EMPTY_TITLE_LINE_HEIGHT))
                .font_weight(FontWeight::MEDIUM)
                .child(title),
        )
        .child(
            div()
                .debug_selector(|| steps_selector)
                .text_color(tokens.muted)
                .child(steps),
        )
}

fn empty_state(
    place: &Place,
    unstarted: Option<&Unstarted>,
) -> Option<(SharedString, SharedString)> {
    match place {
        Place::Everyone
        | Place::Joined
        | Place::Left
        | Place::NoDirectLink
        | Place::Services
        | Place::Hidden => Some(unstarted.map_or_else(
            || (wording::READY.into(), wording::READY_STEPS.into()),
            |reason| {
                (
                    wording::CANT_CAPTURE.into(),
                    wording::unstarted(reason).into(),
                )
            },
        )),
        Place::AllSaved => Some((wording::NO_ONE_SAVED.into(), wording::HOW_TO_SAVE.into())),
        Place::List(name) => Some((
            wording::empty_list(name).into(),
            wording::HOW_TO_ADD_TO_A_LIST.into(),
        )),
        Place::Devices => Some((wording::NO_DEVICES.into(), wording::DEVICES_STEPS.into())),
        Place::History | Place::Settings => None,
    }
}
