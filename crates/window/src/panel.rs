use crate::engine::Unstarted;
use crate::sidebar::Place;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{Div, FontWeight, SharedString, Stateful, div, prelude::*, px};

pub(crate) fn panel(
    place: &Place,
    unstarted: Option<&Unstarted>,
    table: Option<Stateful<Div>>,
    tokens: Tokens,
) -> Div {
    let has_table = table.is_some();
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
                .font_weight(FontWeight::MEDIUM)
                .child(place.name()),
        )
        .children(table)
        .children(
            empty_state(place, unstarted)
                .filter(|_| !has_table)
                .map(|(title, steps)| {
                    let (title_selector, steps_selector) = (title.to_string(), steps.to_string());
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .items_center()
                        .justify_center()
                        .gap(px(tokens::GAP))
                        .p(px(tokens::EMPTY_INSET))
                        .text_center()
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
                }),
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
        Place::History | Place::Devices | Place::Settings => None,
    }
}
