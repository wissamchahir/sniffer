use crate::assets::Icon;
use crate::choices::{Resize, Toward};
use crate::menu::{Effect, Entry, Listing, Part, Room, Stop};
use crate::palette::Command;
use crate::parts;
use crate::peers::Column;
use crate::shell::Shell;
use crate::table::{Layout, PINNED_LIMIT};
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{Context, Div, ElementId, Pixels, Point, Role, Toggled, div, prelude::*, px};
use sniffer_engine::setting::PlaceColumns;
use std::collections::BTreeSet;

#[cfg(test)]
mod tests;

const CHOOSER_WIDTH: f32 = 300.0;
const HEADING_MENU_WIDTH: f32 = 260.0;
const LOCKED_OPACITY: f32 = 0.6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pin {
    UpTo(usize, Column),
    None,
}

pub(crate) fn pins(layout: &Layout, pinned: usize) -> impl Iterator<Item = Pin> {
    layout
        .left
        .iter()
        .chain(&layout.middle)
        .zip(1..=PINNED_LIMIT)
        .filter(move |&(_, count)| count != pinned)
        .map(|(&(column, _), count)| Pin::UpTo(count, column))
        .chain((pinned > 0).then_some(Pin::None))
}

fn switchable(columns: &[Column]) -> impl Iterator<Item = (usize, Column)> {
    columns
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, column)| *column != Column::Address)
}

pub(crate) fn stops(columns: &[Column]) -> Vec<Stop> {
    switchable(columns)
        .map(|(row, column)| Stop {
            text: wording::heading(column).to_owned(),
            row,
        })
        .collect()
}

pub(crate) fn chooser(
    (places, hidden, columns): (PlaceColumns, &BTreeSet<Column>, &[Column]),
    room: Room<'_>,
    tokens: Tokens,
    icon_side: f32,
    context: &Context<'_, Shell>,
) -> Div {
    let last = columns.len().saturating_sub(1);
    let rows = columns
        .iter()
        .enumerate()
        .zip(0_u64..)
        .map(|((place, &column), order)| {
            let name = wording::heading(column);
            let is_shown = column.is_shown(places, hidden);
            let is_locked = column == Column::Address;
            let text = if is_locked {
                wording::always_shown(name)
            } else {
                name.to_owned()
            };
            let selector = format!("Column {name} {}", wording::switch(is_shown));
            let mover = |toward: Toward, icon: Icon, is_ready: bool| {
                let label = wording::move_column(name, toward);
                let named = label.clone();
                div()
                    .id(ElementId::NamedInteger(
                        match toward {
                            Toward::Start => "column-start".into(),
                            Toward::End => "column-end".into(),
                        },
                        order,
                    ))
                    .debug_selector(|| named)
                    .role(Role::Button)
                    .aria_label(label)
                    .flex()
                    .flex_none()
                    .items_center()
                    .justify_center()
                    .size(px(tokens::ITEM_HEIGHT))
                    .when(is_ready, |ready| {
                        ready
                            .tab_index(0)
                            .cursor_pointer()
                            .hover(move |style| style.bg(tokens.selected))
                            .focus_visible(move |style| style.bg(tokens.selected))
                            .child(icon.draw(tokens.muted, icon_side))
                            .on_click(context.listener(move |shell, _, _, shell_context| {
                                shell.nudge_column(column, toward, shell_context);
                            }))
                    })
            };
            let stop = switchable(columns).position(|(row, _)| row == place);
            let switch = div()
                .id(ElementId::NamedInteger("column".into(), order))
                .debug_selector(|| selector)
                .role(Role::CheckBox)
                .aria_label(name)
                .aria_toggled(if is_shown {
                    Toggled::True
                } else {
                    Toggled::False
                })
                .flex()
                .items_center()
                .gap(px(tokens::GAP))
                .h(px(tokens::ITEM_HEIGHT))
                .px(px(tokens::HEADER_INSET))
                .text_color(if is_shown { tokens.text } else { tokens.muted })
                .when(is_locked, |locked| locked.opacity(LOCKED_OPACITY))
                .when(!is_locked, |open| {
                    open.tab_index(0)
                        .cursor_pointer()
                        .hover(move |style| style.bg(tokens.hover))
                        .focus_visible(move |style| style.bg(tokens.selected))
                        .on_click(context.listener(move |shell, _, window, shell_context| {
                            shell.toggle_column(column, window, shell_context);
                        }))
                })
                .child(
                    (if is_shown {
                        Icon::Checked
                    } else {
                        Icon::Unchecked
                    })
                    .draw(
                        if is_shown {
                            tokens.accent
                        } else {
                            tokens.faint
                        },
                        icon_side,
                    ),
                )
                .map(|row| match stop {
                    Some(at) => room.stop(row, at).child(room.name(text, at)),
                    None => row.child(text),
                });
            div()
                .flex()
                .items_center()
                .child(switch.flex_1())
                .child(mover(Toward::Start, Icon::ArrowUp, place > 0))
                .child(mover(Toward::End, Icon::ArrowDown, place < last))
        });
    div()
        .w(px(CHOOSER_WIDTH))
        .max_h(room.height)
        .flex()
        .flex_col()
        .child(
            div()
                .flex()
                .flex_none()
                .gap(px(tokens::GAP))
                .p(px(tokens::GAP))
                .border_b_1()
                .border_color(tokens.rule)
                .child(
                    parts::button(wording::SHOW_ALL, tokens).on_click(context.listener(
                        |shell, _, _, shell_context| {
                            shell.show_all_columns(shell_context);
                        },
                    )),
                )
                .child(
                    parts::marked_button(wording::RESET, Icon::Reset, icon_side, tokens).on_click(
                        context.listener(|shell, _, _, shell_context| {
                            shell.reset_columns(shell_context);
                        }),
                    ),
                ),
        )
        .child(room.list().py(px(tokens::FACT_INSET)).children(rows))
}

pub(crate) fn heading_menu(
    (column, position): (Column, Point<Pixels>),
    layout: &Layout,
    pinned: usize,
) -> Listing {
    let is_far = layout
        .left
        .iter()
        .chain(&layout.middle)
        .position(|(shown, _)| *shown == column)
        .is_some_and(|found| found >= PINNED_LIMIT);
    let parts = is_far
        .then_some(Part::Note(wording::PIN_LIMIT))
        .into_iter()
        .chain(
            pins(layout, pinned)
                .filter(|pin| !matches!(pin, Pin::UpTo(_, other) if *other != column))
                .map(|pin| {
                    Part::Entry(Entry {
                        text: wording::command(&Command::Pin(pin)),
                        keys: None,
                        effect: Effect::Pin(pin),
                    })
                }),
        )
        .chain([
            Part::Rule,
            Part::Entry(Entry::command(Command::Columns)),
            Part::Rule,
        ])
        .chain(
            [
                Command::Zoom,
                Command::TextSize(Resize::Increase),
                Command::TextSize(Resize::Decrease),
                Command::TextSize(Resize::Reset),
            ]
            .map(|command| Part::Entry(Entry::command(command))),
        )
        .collect();
    Listing {
        position,
        width: HEADING_MENU_WIDTH,
        parts,
    }
}
