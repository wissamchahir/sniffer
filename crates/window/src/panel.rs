use crate::assets::Icon;
use crate::sidebar::Place;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{AnyElement, Div, Entity, FontWeight, Stateful, div, prelude::*, px};
use gpui_component::input::{Input, InputState};

const SEARCH_WIDTH: f32 = 220.0;

pub(crate) struct Shown<'shell> {
    pub(crate) place: &'shell Place,
    pub(crate) search: &'shell Entity<InputState>,
    pub(crate) actions: Vec<AnyElement>,
    pub(crate) chips: Option<Div>,
    pub(crate) count: Option<String>,
    pub(crate) icon_side: f32,
    pub(crate) empty: Option<AnyElement>,
}

pub(crate) fn panel(shown: Shown<'_>, table: Option<Stateful<Div>>, tokens: Tokens) -> Div {
    let place = shown.place;
    let has_search = !matches!(place, Place::Devices | Place::Settings);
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
        .children(shown.empty)
}
