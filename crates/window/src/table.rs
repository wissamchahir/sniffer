use crate::peers::{self, Column, Sort, Status};
use crate::shell::Shell;
use crate::sidebar::Place;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{
    AnyElement, Context, Div, ElementId, Hsla, Role, Stateful, Window, div, prelude::*, px,
    uniform_list,
};
use sniffer_engine::setting::PlaceColumns;
use sniffer_engine::watch::View;
use std::ops::Range;

#[cfg(test)]
mod tests;

const HEADING_HEIGHT: f32 = 28.0;
const ROW_HEIGHT: f32 = 28.0;
const CELL_INSET: f32 = 8.0;
const SELECTION_BAR: f32 = 2.0;

pub(crate) struct Layout {
    pub(crate) columns: Vec<(Column, f32)>,
}

impl Layout {
    pub(crate) fn of(places: PlaceColumns) -> Self {
        Self {
            columns: Column::shown(places)
                .into_iter()
                .map(|column| (column, width(column)))
                .collect(),
        }
    }
}

pub(crate) struct Peer<'view> {
    pub(crate) view: &'view View,
    pub(crate) index: usize,
    pub(crate) place: &'view Place,
    pub(crate) is_selected: bool,
}

pub(crate) struct Shown<'shell> {
    pub(crate) place: &'shell Place,
    pub(crate) places: PlaceColumns,
    pub(crate) sort: Option<Sort>,
}

fn width(column: Column) -> f32 {
    match column {
        Column::Address => 148.0,
        Column::Label => 156.0,
        Column::Network => 150.0,
        Column::Note => 200.0,
        Column::City | Column::Type => 100.0,
        Column::Country => 120.0,
        Column::LastPacket | Column::SeenBefore => 94.0,
        Column::Received | Column::Sent | Column::ReceivedRate | Column::SentRate => 86.0,
        Column::Stayed => 70.0,
    }
}

pub(crate) fn table(
    view: &View,
    shown: &Shown<'_>,
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> Option<Div> {
    let rows = peers::rows(&view.sightings, shown.place, shown.sort, view.now);
    if rows.is_empty() {
        return None;
    }
    let layout = Layout::of(shown.places);
    let headings = layout
        .columns
        .iter()
        .map(|&(column, width)| heading(column, width, shown.sort, tokens, context));
    let header = div()
        .flex()
        .flex_none()
        .h(px(HEADING_HEIGHT))
        .border_b_1()
        .border_color(tokens.rule)
        .text_size(px(tokens::HEADING_SIZE))
        .text_color(tokens.muted)
        .children(headings);
    let count = rows.len();
    let list = uniform_list(
        "peers",
        count,
        context.processor(
            move |shell: &mut Shell, range: Range<usize>, _: &mut Window, row_context| {
                shell.peer_rows(&rows, range, row_context)
            },
        ),
    )
    .flex_1()
    .min_h_0();
    Some(
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .overflow_hidden()
            .child(header)
            .child(list),
    )
}

fn heading(
    column: Column,
    width: f32,
    sort: Option<Sort>,
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> Stateful<Div> {
    let order = sort
        .filter(|sorted| sorted.column == column)
        .map(|sorted| sorted.is_descending);
    let text = wording::sorted_heading(column, order);
    let selector = format!("heading {text}");
    let id = ElementId::Name(format!("heading {}", wording::heading(column)).into());
    cell(column, width)
        .id(id)
        .debug_selector(|| selector)
        .role(Role::Button)
        .aria_label(wording::sort_by(column))
        .cursor_pointer()
        .when(order.is_some(), |sorted| sorted.text_color(tokens.text))
        .hover(move |style| style.text_color(tokens.text).bg(tokens.hover))
        .child(text)
        .on_click(context.listener(move |shell, _, _, shell_context| {
            shell.sort_by(column, shell_context);
        }))
}

fn cell(column: Column, width: f32) -> Div {
    div()
        .flex()
        .flex_none()
        .items_center()
        .w(px(width))
        .h_full()
        .px(px(CELL_INSET))
        .overflow_hidden()
        .whitespace_nowrap()
        .when(column.is_number(), |number| {
            number.justify_end().font_family(tokens::MONO)
        })
}

pub(crate) fn row(
    peer: &Peer<'_>,
    layout: &Layout,
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> Option<Stateful<Div>> {
    let sightings = &peer.view.sightings;
    let sighting = sightings.rows.get(peer.index)?;
    let status = Status::of(sighting, sightings);
    let address = sighting.address;
    let cells = layout.columns.iter().map(|&(column, width)| {
        let text = wording::cell(&column.value(sighting, status, peer.view.now));
        let selector = format!("{} of {address}: {text}", wording::heading(column));
        let color = ink(peer.place, status, column, tokens);
        cell(column, width)
            .debug_selector(|| selector)
            .when_some(color, Div::text_color)
            .child(div().min_w_0().truncate().child(text))
            .into_any_element()
    });
    Some(
        div()
            .id(("peer", peer.index))
            .role(Role::Row)
            .aria_label(address.to_string())
            .aria_selected(peer.is_selected)
            .relative()
            .flex()
            .items_center()
            .w_full()
            .h(px(ROW_HEIGHT))
            .border_b_1()
            .border_color(tokens.rule)
            .when(peer.is_selected, |selected| {
                selected.bg(tokens.selected).child(
                    div()
                        .absolute()
                        .left_0()
                        .top_0()
                        .w(px(SELECTION_BAR))
                        .h_full()
                        .bg(tokens.accent),
                )
            })
            .when(!peer.is_selected, |other| {
                other.hover(move |style| style.bg(tokens.hover))
            })
            .children(cells.collect::<Vec<AnyElement>>())
            .on_click(context.listener(move |shell, _, _, shell_context| {
                shell.select(address, shell_context);
            })),
    )
}

fn ink(place: &Place, status: Status, column: Column, tokens: Tokens) -> Option<Hsla> {
    if !place.is_mixed() {
        return None;
    }
    if status.is_quiet() {
        Some(tokens.faint)
    } else if status == Status::NoDirectLink && column == Column::Address {
        Some(tokens.unlinked)
    } else {
        None
    }
}
