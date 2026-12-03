use crate::menu;
use crate::parts;
use crate::shell::Shell;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{
    AnyElement, App, Context, ElementId, Entity, Pixels, Point, Role, Window, div, prelude::*, px,
};
use sniffer_engine::storage::{Attention, ListColor, ListName, SavedList};
use std::collections::BTreeSet;
use std::net::IpAddr;
use strum::VariantArray as _;

#[cfg(test)]
mod tests;

const LAYER_WIDTH: f32 = 240.0;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Dragged {
    peers: BTreeSet<IpAddr>,
}

impl Dragged {
    pub(crate) const fn of(peers: BTreeSet<IpAddr>) -> Self {
        Self { peers }
    }

    pub(crate) const fn peers(&self) -> &BTreeSet<IpAddr> {
        &self.peers
    }
}

pub(crate) struct Carried {
    count: usize,
    tokens: Tokens,
}

impl Render for Carried {
    fn render(&mut self, _: &mut Window, _: &mut Context<'_, Self>) -> impl IntoElement {
        let tokens = self.tokens;
        let text = wording::carried(self.count);
        let selector = format!("Dragging {text}");
        div()
            .debug_selector(|| selector)
            .flex()
            .items_center()
            .h(px(tokens::ITEM_HEIGHT))
            .px(px(tokens::GAP))
            .bg(tokens.selected)
            .border_1()
            .border_color(tokens.rule)
            .text_size(px(tokens::TEXT_SIZE))
            .text_color(tokens.text)
            .child(text)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Arrange {
    Rename,
    Color(ListColor),
    MoveUp,
    MoveDown,
    Attend(Attend),
    Delete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Attend {
    MarkSeen,
    MarkUnseen,
    Mute,
    Unmute,
}

impl Attend {
    pub(crate) const fn offered(held: Attention) -> [Self; 2] {
        let mark = if held.is_unseen {
            Self::MarkSeen
        } else {
            Self::MarkUnseen
        };
        let mute = if held.is_muted {
            Self::Unmute
        } else {
            Self::Mute
        };
        [mark, mute]
    }
}

pub(crate) fn carry(
    tokens: Tokens,
) -> impl Fn(&Dragged, Point<Pixels>, &mut Window, &mut App) -> Entity<Carried> + 'static {
    move |dragged, _, _, application| {
        application.new(|_| Carried {
            count: dragged.peers.len(),
            tokens,
        })
    }
}

pub(crate) fn arrange_layer(
    (list, position): (&ListName, Point<Pixels>),
    (lists, held): (&[SavedList], Attention),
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
        .chain(Attend::offered(held).map(Arrange::Attend))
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
