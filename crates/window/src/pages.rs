use crate::assets::Icon;
use crate::choices::Addresses;
use crate::flags::{self, Flag};
use crate::panel;
use crate::picker::{self, Pick};
use crate::search::Query;
use crate::selection::{Click, Selection};
use crate::shell::Shell;
use crate::tokens::{self, Inks, Tokens};
use crate::wording;
use gpui::{
    ClickEvent, Context, Div, ElementId, FontWeight, Role, SharedString, Stateful, div, prelude::*,
    px,
};
use sniffer_engine::devices::{DeviceChoice, Neighbourhood};
use sniffer_engine::sightings::{Sighting, Sightings};
use sniffer_engine::storage::{NotebookFile, PeerSummary};
use sniffer_engine::text;
use std::cmp::Reverse;
use std::net::IpAddr;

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
const SELECTION_BAR: f32 = 2.0;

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

    pub(crate) fn rows(&self, query: &Query, notebook: Option<&NotebookFile>) -> Vec<&PeerSummary> {
        self.met_again()
            .into_iter()
            .filter(|summary| {
                query.matches(summary.address, self.sighting(summary.address), notebook)
            })
            .collect()
    }

    pub(crate) fn sighting(&self, address: IpAddr) -> Option<&Sighting> {
        self.sightings
            .rows
            .iter()
            .find(|sighting| sighting.address == address)
    }
}

pub(crate) struct Remembered<'shell> {
    pub(crate) history: Option<&'shell History>,
    pub(crate) notebook: Option<&'shell NotebookFile>,
    pub(crate) addresses: Addresses,
    pub(crate) query: &'shell Query,
    pub(crate) selection: Option<&'shell Selection>,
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

fn words(name: SharedString, detail: SharedString, tokens: Tokens) -> Div {
    let (name_selector, detail_selector) = (name.to_string(), detail.to_string());
    div()
        .flex_1()
        .min_w_0()
        .child(
            div()
                .debug_selector(|| name_selector)
                .font_weight(FontWeight::MEDIUM)
                .child(name),
        )
        .child(
            div()
                .debug_selector(|| detail_selector)
                .text_color(tokens.muted)
                .child(detail),
        )
}

fn page(id: &'static str, rows: impl IntoIterator<Item = impl IntoElement>) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .children(rows)
}

pub(crate) fn history(
    remembered: &Remembered<'_>,
    scale: f32,
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> Stateful<Div> {
    let Some(history) = remembered.history else {
        return page("history", Vec::<Div>::new());
    };
    let notebook = remembered.notebook;
    let matching = history.rows(remembered.query, notebook);
    if matching.is_empty() {
        let (title, steps) = if history.met_again().is_empty() {
            (wording::NO_HISTORY.into(), wording::HISTORY_STEPS.into())
        } else {
            (
                wording::no_match(remembered.query).into(),
                wording::SEARCH_COVERS.into(),
            )
        };
        return page("history", [panel::empty_note(title, steps, tokens)]);
    }
    let rows = matching.into_iter().zip(0_u64..).map(|(summary, order)| {
        let address = summary.address;
        let sighting = history.sighting(address);
        let found_country = sighting.and_then(|found| found.country.as_ref());
        let country = found_country.map_or_else(String::new, |country| {
            country.name().unwrap_or(&country.code).to_owned()
        });
        let flag = found_country.map(|known| flags::mark(Flag::of(&known.code), scale, tokens));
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
        let is_selected = remembered
            .selection
            .is_some_and(|selection| selection.contains(address));
        line(tokens)
            .id(ElementId::NamedInteger("remembered".into(), order))
            .debug_selector(|| selector)
            .role(Role::Row)
            .aria_label(wording::address(address, remembered.addresses))
            .aria_selected(is_selected)
            .relative()
            .cursor_pointer()
            .when(is_selected, |selected| {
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
            .when(!is_selected, |other| {
                other.hover(move |style| style.bg(tokens.hover))
            })
            .child(
                div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .gap(px(tokens::GAP))
                    .w(px(COUNTRY_WIDTH))
                    .text_color(tokens.muted)
                    .children(flag)
                    .child(div().min_w_0().truncate().child(country)),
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
                    .child(wording::address(address, remembered.addresses)),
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
            .on_click(
                context.listener(move |shell, event: &ClickEvent, window, shell_context| {
                    let click = Click::of(event.modifiers(), shell_context);
                    shell.click_row(address, click, window, shell_context);
                }),
            )
    });
    page("history", rows)
}

pub(crate) fn devices(
    (neighbourhood, own): (&Neighbourhood, Addresses),
    chosen: DeviceChoice,
    (tokens, inks): (Tokens, Inks),
    icon_side: f32,
    context: &Context<'_, Shell>,
) -> Stateful<Div> {
    let all = (
        DeviceChoice::AllDevices,
        SharedString::from(wording::ALL_DEVICES),
        SharedString::from(wording::COUNTS_EVERY_DEVICE),
    );
    let rows = [all]
        .into_iter()
        .chain(neighbourhood.neighbours.iter().map(|neighbour| {
            (
                DeviceChoice::Device(neighbour.hardware),
                SharedString::from(picker::device_name(neighbour)),
                SharedString::from(picker::device_detail(neighbour, own)),
            )
        }))
        .zip(0_u64..)
        .map(|((device, name, detail), order)| {
            let is_on = device == chosen;
            let action = wording::watch(is_on);
            let selector = format!("{action} {name}");
            line(tokens)
                .child(Icon::Devices.draw(tokens.muted, icon_side))
                .child(words(name.clone(), detail, tokens))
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
                        .border_color(if is_on { tokens.accent } else { inks.strong })
                        .cursor_pointer()
                        .hover(move |style| style.bg(tokens.hover))
                        .focus_visible(move |style| style.bg(tokens.selected))
                        .child(action)
                        .on_click(context.listener(move |shell, _, _, shell_context| {
                            shell.pick(Pick::Device(device), shell_context);
                        })),
                )
        });
    let none = neighbourhood.neighbours.is_empty().then(|| {
        line(tokens).child(words(
            wording::NO_DEVICES.into(),
            wording::DEVICES_STEPS.into(),
            tokens,
        ))
    });
    page("devices", rows.chain(none))
}
