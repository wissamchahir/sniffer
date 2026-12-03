use crate::menu;
use crate::parts;
use crate::shell::Shell;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{AnyElement, Context, ElementId, Entity, Pixels, Point, Role, div, prelude::*, px};
use gpui_component::input::{Input, InputState};
use sniffer_engine::storage::{ListColor, ListName, SavedList};
use strum::VariantArray as _;

#[cfg(test)]
mod tests;

const LAYER_WIDTH: f32 = 240.0;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Naming {
    New,
    Rename(ListName),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Arrange {
    Rename,
    Color(ListColor),
    MoveUp,
    MoveDown,
    Delete,
}

pub(crate) fn naming_layer(
    (naming, position): (&Naming, Point<Pixels>),
    input: &Entity<InputState>,
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> AnyElement {
    let action = match naming {
        Naming::New => wording::CREATE_LIST,
        Naming::Rename(_) => wording::RENAME_LIST,
    };
    let body = div()
        .w(px(LAYER_WIDTH))
        .flex()
        .flex_col()
        .gap(px(tokens::GAP))
        .p(px(tokens::GAP))
        .child(
            div()
                .debug_selector(|| format!("Field {}", wording::LIST_NAME))
                .border_1()
                .border_color(tokens.rule)
                .child(
                    Input::new(input)
                        .aria_label(wording::LIST_NAME)
                        .appearance(false),
                ),
        )
        .child(
            div()
                .flex()
                .justify_end()
                .child(parts::button(action, tokens).on_click(context.listener(
                    |shell, _, window, shell_context| {
                        shell.finish_naming(window, shell_context);
                    },
                ))),
        );
    menu::popover(position, body, tokens, context)
}

pub(crate) fn arrange_layer(
    (list, position): (&ListName, Point<Pixels>),
    lists: &[SavedList],
    (tokens, icon_side): (Tokens, f32),
    context: &Context<'_, Shell>,
) -> AnyElement {
    let place = lists.iter().position(|saved| saved.name == *list);
    let color = place
        .and_then(|found| lists.get(found))
        .map(|saved| saved.color);
    let is_first = place == Some(0);
    let is_last = place.is_some_and(|found| found.saturating_add(1) == lists.len());
    let choices = [Arrange::Rename]
        .into_iter()
        .chain((!is_first).then_some(Arrange::MoveUp))
        .chain((!is_last).then_some(Arrange::MoveDown))
        .chain([Arrange::Delete]);
    let entries = choices.zip(0_u64..).map(|(choice, order)| {
        let chosen = list.clone();
        menu::entry(wording::arrange(choice).to_owned(), order, tokens).on_click(context.listener(
            move |shell, _, window, shell_context| {
                shell.arrange(&chosen, choice, window, shell_context);
            },
        ))
    });
    let swatches = ListColor::VARIANTS
        .iter()
        .zip(0_u64..)
        .map(|(&swatch, order)| {
            let chosen = list.clone();
            let name = wording::arrange(Arrange::Color(swatch));
            let is_on = color == Some(swatch);
            div()
                .id(ElementId::NamedInteger("list-color".into(), order))
                .debug_selector(|| format!("Color {name}"))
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
                .child(div().size(px(icon_side)).bg(tokens.list(swatch)))
                .on_click(context.listener(move |shell, _, window, shell_context| {
                    shell.arrange(&chosen, Arrange::Color(swatch), window, shell_context);
                }))
        });
    let body = div()
        .w(px(LAYER_WIDTH))
        .py(px(tokens::FACT_INSET))
        .children(entries)
        .child(
            div()
                .flex()
                .gap(px(tokens::FACT_INSET))
                .px(px(tokens::GAP))
                .py(px(tokens::FACT_INSET))
                .children(swatches),
        );
    menu::popover(position, body, tokens, context)
}

pub(crate) fn delete_layer(
    (list, position): (&ListName, Point<Pixels>),
    people: usize,
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> AnyElement {
    let question = wording::delete_list(list.text(), people);
    let selector = question.clone();
    let chosen = list.clone();
    let body = div()
        .w(px(LAYER_WIDTH))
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
                    parts::button(wording::DELETE_LIST, tokens).on_click(context.listener(
                        move |shell, _, _, shell_context| {
                            shell.delete_list(&chosen, shell_context);
                        },
                    )),
                ),
        );
    menu::popover(position, body, tokens, context)
}
