use crate::assets::Icon;
use crate::choices::Addresses;
use crate::details::Fact;
use crate::filters::Field;
use crate::palette::{Keys, System};
use crate::parts;
use crate::shell::Shell;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{
    AnyElement, Context, Div, Edges, ElementId, MouseButton, Pixels, Point, Role, Stateful, Svg,
    anchored, deferred, div, prelude::*, px,
};
use sniffer_engine::hiding::Target;
use sniffer_engine::lists::ip_types::CompanyNetwork;
use sniffer_engine::location::AsNumber;
use sniffer_engine::storage::ListColor;
use std::net::IpAddr;

#[cfg(test)]
mod tests;

const MENU_WIDTH: f32 = 240.0;
const QUESTION_WIDTH: f32 = 320.0;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Choice {
    Copy,
    CopyRow,
    Label,
    List {
        name: String,
        color: ListColor,
        is_on: bool,
    },
    NewList,
    ShowOnly(Field, String),
    Hide,
    HideNetwork(AsNumber),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Menu {
    pub(crate) address: IpAddr,
    pub(crate) position: Point<Pixels>,
}

pub(crate) fn layer(
    menu: Menu,
    choices: Vec<Choice>,
    (tokens, icon_side): (Tokens, f32),
    context: &Context<'_, Shell>,
) -> AnyElement {
    let entries = choices.into_iter().zip(0_u64..).map(|(choice, order)| {
        let text = wording::choice(&choice);
        let mark = match &choice {
            Choice::List { name, color, .. } => {
                let selector = format!("Mark {name} {}", color.word());
                Some(
                    Icon::List
                        .draw(tokens.list(*color), icon_side)
                        .debug_selector(|| selector),
                )
            }
            Choice::Copy
            | Choice::CopyRow
            | Choice::Label
            | Choice::NewList
            | Choice::ShowOnly(..)
            | Choice::Hide
            | Choice::HideNetwork(_) => None,
        };
        marked_entry(text, mark, order, tokens).on_click(context.listener(
            move |shell, _, window, shell_context| {
                shell.choose_from_menu(menu, &choice, window, shell_context);
            },
        ))
    });
    popover(
        menu.position,
        div()
            .w(px(MENU_WIDTH))
            .py(px(tokens::FACT_INSET))
            .children(entries),
        tokens,
        context,
    )
}

pub(crate) fn fact_layer(
    fact: Fact,
    position: Point<Pixels>,
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> AnyElement {
    let copy = entry(wording::COPY.to_owned(), 0, tokens).on_click(context.listener(
        move |shell, _, window, shell_context| {
            shell.copy_fact(fact, window, shell_context);
        },
    ));
    popover(
        position,
        div()
            .w(px(MENU_WIDTH))
            .py(px(tokens::FACT_INSET))
            .child(copy),
        tokens,
        context,
    )
}

pub(crate) fn hide_layer(
    (target, networks, position): (&Target, &[CompanyNetwork], Point<Pixels>),
    (tokens, addresses): (Tokens, Addresses),
    context: &Context<'_, Shell>,
) -> AnyElement {
    let question = wording::hide_anyway(target, networks, addresses);
    let selector = question.clone();
    let chosen = target.clone();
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
    body: Div,
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> AnyElement {
    let panel = div()
        .id("menu")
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

pub(crate) fn entry(text: String, order: u64, tokens: Tokens) -> Stateful<Div> {
    marked_entry(text, None, order, tokens)
}

pub(crate) fn keyed_entry(text: String, keys: Keys, order: u64, tokens: Tokens) -> Stateful<Div> {
    let hint = keys.shown(System::CURRENT);
    let selector = format!("Keys {text} {hint}");
    marked_entry(text, None, order, tokens).child(
        div()
            .debug_selector(|| selector)
            .ml_auto()
            .pl(px(tokens::GAP))
            .text_size(px(tokens::HEADING_SIZE))
            .text_color(tokens.muted)
            .child(hint),
    )
}

fn marked_entry(text: String, mark: Option<Svg>, order: u64, tokens: Tokens) -> Stateful<Div> {
    let selector = format!("Menu {text}");
    div()
        .id(ElementId::NamedInteger("menu-entry".into(), order))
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
        .children(mark)
        .child(div().min_w_0().truncate().child(text))
}
