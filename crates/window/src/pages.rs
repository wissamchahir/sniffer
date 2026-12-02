use crate::assets::Icon;
use crate::picker::Pick;
use crate::shell::Shell;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{
    Context, Div, ElementId, FontWeight, Role, SharedString, Stateful, div, prelude::*, px,
};
use sniffer_engine::devices::{DeviceChoice, Neighbourhood};
use sniffer_engine::sightings::Sightings;
use sniffer_engine::storage::{NotebookFile, PeerSummary};
use sniffer_engine::text::{self, HardwareAddress};
use std::cmp::Reverse;

#[cfg(test)]
mod tests;

const LINE_HEIGHT: f32 = 44.0;
const LINE_INSET: f32 = 16.0;
const LINE_PADDING: f32 = 6.0;
const COUNTRY_WIDTH: f32 = 230.0;
const ADDRESS_WIDTH: f32 = 150.0;
const COUNT_WIDTH: f32 = 96.0;
const WATCH_INSET: f32 = 10.0;
const LEAST_SNIFFS: u64 = 2;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct History {
    pub(crate) summaries: Vec<PeerSummary>,
    pub(crate) sightings: Sightings,
}

impl History {
    pub(crate) fn met_again(&self) -> Vec<&PeerSummary> {
        let mut again: Vec<&PeerSummary> = self
            .summaries
            .iter()
            .filter(|summary| summary.sniffs >= LEAST_SNIFFS)
            .collect();
        again.sort_by_key(|summary| (Reverse(summary.sniffs), Reverse(summary.last_seen)));
        again
    }
}

fn line(tokens: Tokens) -> Div {
    div()
        .flex()
        .flex_none()
        .items_center()
        .gap(px(tokens::HEADER_INSET))
        .min_h(px(LINE_HEIGHT))
        .px(px(LINE_INSET))
        .py(px(LINE_PADDING))
        .border_b_1()
        .border_color(tokens.rule)
}

pub(crate) fn history(
    history: &History,
    notebook: Option<&NotebookFile>,
    tokens: Tokens,
) -> Option<Stateful<Div>> {
    let again = history.met_again();
    if again.is_empty() {
        return None;
    }
    let rows = again.into_iter().map(|summary| {
        let address = summary.address;
        let sighting = history
            .sightings
            .rows
            .iter()
            .find(|sighting| sighting.address == address);
        let country = sighting
            .and_then(|found| found.country.as_ref())
            .map_or_else(String::new, |country| {
                country.name().unwrap_or(&country.code).to_owned()
            });
        let title = notebook
            .and_then(|known| known.labels.get(&address))
            .map(|label| text::shown(label))
            .or_else(|| {
                sighting
                    .and_then(|found| found.network.as_ref())
                    .map(wording::network)
            })
            .unwrap_or_default();
        let count = wording::sniffs(summary.sniffs);
        let selector = format!("History {address}: {title}, {count}");
        line(tokens)
            .debug_selector(|| selector)
            .child(
                div()
                    .flex_none()
                    .w(px(COUNTRY_WIDTH))
                    .truncate()
                    .text_color(tokens.muted)
                    .child(country),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .font_weight(FontWeight::MEDIUM)
                    .child(title),
            )
            .child(
                div()
                    .flex_none()
                    .w(px(ADDRESS_WIDTH))
                    .truncate()
                    .font_family(tokens::MONO)
                    .text_size(px(tokens::HEADING_SIZE))
                    .text_color(tokens.muted)
                    .child(address.to_string()),
            )
            .child(
                div()
                    .flex_none()
                    .w(px(COUNT_WIDTH))
                    .text_right()
                    .font_family(tokens::MONO)
                    .text_size(px(tokens::HEADING_SIZE))
                    .child(count),
            )
    });
    Some(
        div()
            .id("history")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .children(rows),
    )
}

pub(crate) fn devices(
    neighbourhood: &Neighbourhood,
    chosen: DeviceChoice,
    tokens: Tokens,
    icon_side: f32,
    context: &Context<'_, Shell>,
) -> Option<Stateful<Div>> {
    if neighbourhood.neighbours.is_empty() {
        return None;
    }
    let all = (
        DeviceChoice::AllDevices,
        SharedString::from(wording::ALL_DEVICES),
        SharedString::from(wording::COUNTS_EVERY_DEVICE),
    );
    let rows = [all]
        .into_iter()
        .chain(neighbourhood.neighbours.iter().map(|neighbour| {
            let hardware = HardwareAddress(neighbour.hardware).to_string();
            let name = neighbour
                .maker
                .as_ref()
                .map_or_else(|| hardware.clone(), |maker| text::shown(&maker.value));
            let detail = [hardware]
                .into_iter()
                .chain(neighbour.addresses.iter().map(ToString::to_string))
                .collect::<Vec<_>>()
                .join(", ");
            (
                DeviceChoice::Device(neighbour.hardware),
                SharedString::from(name),
                SharedString::from(detail),
            )
        }))
        .zip(0_u64..)
        .map(|((device, name, detail), order)| {
            let is_on = device == chosen;
            let action = wording::watch(is_on);
            let selector = format!("{action} {name}");
            line(tokens)
                .child(Icon::Devices.draw(tokens.muted, icon_side))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(div().font_weight(FontWeight::MEDIUM).child(name.clone()))
                        .child(div().text_color(tokens.muted).child(detail)),
                )
                .child(
                    div()
                        .id(ElementId::NamedInteger("watch".into(), order))
                        .debug_selector(|| selector)
                        .role(Role::RadioButton)
                        .aria_label(format!("{action} {name}"))
                        .aria_selected(is_on)
                        .tab_index(0)
                        .flex()
                        .items_center()
                        .h(px(tokens::ITEM_HEIGHT))
                        .px(px(WATCH_INSET))
                        .border_1()
                        .border_color(if is_on { tokens.accent } else { tokens.rule })
                        .cursor_pointer()
                        .hover(move |style| style.bg(tokens.hover))
                        .focus_visible(move |style| style.bg(tokens.selected))
                        .child(action)
                        .on_click(context.listener(move |shell, _, _, shell_context| {
                            shell.pick(Pick::Device(device), shell_context);
                        })),
                )
        });
    Some(
        div()
            .id("devices")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .children(rows),
    )
}
