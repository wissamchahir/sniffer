use crate::assets::Icon;
use crate::choices::{Resize, Toward};
use crate::menu;
use crate::palette::Command;
use crate::parts;
use crate::peers::Column;
use crate::shell::Shell;
use crate::table::{Layout, PINNED_LIMIT};
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{Context, Div, ElementId, Role, Toggled, div, prelude::*, px};
use sniffer_engine::setting::PlaceColumns;
use std::collections::BTreeSet;

#[cfg(test)]
mod tests;

const CHOOSER_WIDTH: f32 = 300.0;
const HEADING_MENU_WIDTH: f32 = 260.0;
const LOCKED_OPACITY: f32 = 0.6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pin {
    UpTo(usize),
    None,
}

pub(crate) fn chooser(
    (places, hidden, columns): (PlaceColumns, &BTreeSet<Column>, &[Column]),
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
                .child(text);
            div()
                .flex()
                .items_center()
                .child(switch.flex_1())
                .child(mover(Toward::Start, Icon::ArrowUp, place > 0))
                .child(mover(Toward::End, Icon::ArrowDown, place < last))
        });
    div()
        .w(px(CHOOSER_WIDTH))
        .child(
            div()
                .flex()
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
        .child(div().py(px(tokens::FACT_INSET)).children(rows))
}

pub(crate) fn heading_menu(
    column: Column,
    layout: &Layout,
    pinned: usize,
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> Div {
    let place = layout
        .left
        .iter()
        .chain(&layout.middle)
        .position(|(shown, _)| *shown == column)
        .map(|found| found.saturating_add(1));
    let is_far = place.is_some_and(|found| found > PINNED_LIMIT);
    let pin = place.filter(|&found| found <= PINNED_LIMIT && found != pinned);
    let name = wording::heading(column);
    let mut entries = Vec::new();
    if let Some(found) = pin {
        entries.push((wording::pin_up_to(name), Pin::UpTo(found)));
    }
    if pinned > 0 {
        entries.push((wording::UNPIN_ALL.to_owned(), Pin::None));
    }
    let pins = entries
        .into_iter()
        .zip(0_u64..)
        .map(|((text, chosen), order)| {
            menu::entry(text, order, tokens).on_click(context.listener(
                move |shell, _, _, shell_context| {
                    shell.pin(chosen, shell_context);
                },
            ))
        });
    div()
        .w(px(HEADING_MENU_WIDTH))
        .py(px(tokens::FACT_INSET))
        .when(is_far, |menu| {
            let limit = wording::PIN_LIMIT;
            menu.child(
                div()
                    .debug_selector(|| limit.to_owned())
                    .px(px(tokens::HEADER_INSET))
                    .py(px(tokens::FACT_INSET))
                    .text_color(tokens.muted)
                    .child(limit),
            )
        })
        .children(pins)
        .child(div().h(px(1.0)).my(px(tokens::FACT_INSET)).bg(tokens.rule))
        .child(
            menu::entry(wording::CHOOSE_COLUMNS.to_owned(), u64::MAX, tokens).on_click(
                context.listener(|shell, _, _, shell_context| shell.open_columns(shell_context)),
            ),
        )
        .child(div().h(px(1.0)).my(px(tokens::FACT_INSET)).bg(tokens.rule))
        .children(
            [
                Command::Zoom,
                Command::TextSize(Resize::Increase),
                Command::TextSize(Resize::Decrease),
                Command::TextSize(Resize::Reset),
            ]
            .into_iter()
            .zip(u64::MAX - 4..)
            .filter_map(|(command, order)| {
                let keys = command.keys()?;
                Some(
                    menu::keyed_entry(wording::command(&command), keys, order, tokens).on_click(
                        context.listener(move |shell, _, window, shell_context| {
                            shell.run(command.clone(), window, shell_context);
                        }),
                    ),
                )
            }),
        )
}
