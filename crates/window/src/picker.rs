use crate::activity::{Activity, SECONDS};
use crate::assets::Icon;
use crate::charts::{exact, exact_count};
use crate::choices::Addresses;
use crate::menu::Room;
use crate::palette::matches;
use crate::shell::{Area, Shell};
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{
    Context, Div, ElementId, Entity, FontWeight, MouseButton, Role, SharedString, Stateful, canvas,
    div, prelude::*, px,
};
use gpui_component::input::{Input, InputState};
use sniffer_engine::adapter::{Adapter, CaptureAdapter, Choice, Medium};
use sniffer_engine::capturing::{Adapters, CaptureState, Snapshot};
use sniffer_engine::devices::{DeviceChoice, Neighbour, Neighbourhood};
use sniffer_engine::mirroring::Mirroring;
use sniffer_engine::sniffer::Sniffer;
use sniffer_engine::text::{self, HardwareAddress};
use std::rc::Rc;

#[cfg(test)]
mod tests;

const PANEL_WIDTH: f32 = 380.0;
const ROW_INSET: f32 = 12.0;
const DETAIL_SIZE: f32 = 11.0;
const LINE_HEIGHT: f32 = 15.0;
const SOURCE_HEIGHT: f32 = 36.0;
const ROW_PADDING: f32 = 7.0;
const ROW_LINE_HEIGHT: f32 = 16.0;
const TILE_SIDE: f32 = 28.0;
pub(crate) const CONTEXT: &str = "picker";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Pick {
    Adapter(Choice),
    Device(DeviceChoice),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Source {
    pub(crate) adapters: Adapters,
    pub(crate) choice: Choice,
    pub(crate) running: Option<CaptureAdapter>,
    pub(crate) next: Option<CaptureAdapter>,
    pub(crate) device: DeviceChoice,
    pub(crate) mirroring: Mirroring,
    pub(crate) neighbourhood: Neighbourhood,
    pub(crate) activity: Activity,
}

impl Source {
    pub(crate) fn read(sniffer: Option<&Sniffer>, neighbourhood: Neighbourhood) -> Self {
        let Some(running_sniffer) = sniffer else {
            return Self::default();
        };
        let capture = running_sniffer.capture();
        Self {
            adapters: running_sniffer.adapters(),
            choice: capture.choice.clone(),
            running: running(&capture).cloned(),
            next: capture.source.found().cloned(),
            device: capture.device_choice,
            mirroring: capture.mirroring,
            neighbourhood,
            activity: Activity::default(),
        }
    }

    fn sections(&self, own: Addresses) -> Vec<Section> {
        let devices = [Entry {
            title: wording::ALL_DEVICES.to_owned(),
            detail: wording::COUNTS_EVERY_DEVICE.to_owned(),
            mark: Icon::Devices,
            traffic: None,
            is_on: self.device == DeviceChoice::AllDevices,
            act: Some(Act::Pick(Pick::Device(DeviceChoice::AllDevices))),
        }]
        .into_iter()
        .chain(self.neighbourhood.neighbours.iter().map(|neighbour| {
            let device = DeviceChoice::Device(neighbour.hardware);
            Entry {
                title: device_name(neighbour),
                detail: device_detail(neighbour, own),
                mark: Icon::Devices,
                traffic: None,
                is_on: self.device == device,
                act: Some(Act::Pick(Pick::Device(device))),
            }
        }));
        let automatic = Entry {
            title: wording::AUTOMATIC.to_owned(),
            mark: Icon::Radar,
            traffic: None,
            detail: self.adapters.automatic.as_ref().map_or_else(
                || wording::NO_AUTOMATIC_ADAPTER.to_owned(),
                |automatic| wording::picks(&automatic.name()),
            ),
            is_on: self.choice == Choice::Automatic,
            act: Some(Act::Pick(Pick::Adapter(Choice::Automatic))),
        };
        let adapters = [automatic].into_iter().chain(
            self.adapters
                .listed
                .iter()
                .map(|adapter| self.adapter_entry(adapter, own)),
        );
        let is_mirroring = self.mirroring == Mirroring::On;
        let mirroring = Entry {
            title: wording::MIRRORING.to_owned(),
            detail: wording::switch(is_mirroring).to_owned(),
            mark: Icon::Data,
            traffic: None,
            is_on: is_mirroring,
            act: Some(Act::Mirroring(if is_mirroring {
                Mirroring::Off
            } else {
                Mirroring::On
            })),
        };
        vec![
            Section {
                heading: Some(wording::DEVICE),
                entries: devices.collect(),
            },
            Section {
                heading: Some(wording::ADAPTER),
                entries: adapters.collect(),
            },
            Section {
                heading: None,
                entries: vec![mirroring],
            },
        ]
    }

    fn adapter_entry(&self, adapter: &Adapter, own: Addresses) -> Entry {
        let chosen = Choice::Chosen(adapter.id());
        let addresses = adapter
            .addresses
            .iter()
            .map(|interface| wording::interface_address(interface, own))
            .collect::<Vec<_>>()
            .join(", ");
        let origin = self
            .picked_by_automatic(&adapter.name)
            .and_then(|picked| wording::origin(picked.origin));
        Entry {
            title: adapter.name(),
            detail: wording::adapter_detail(origin, &addresses),
            mark: match adapter.medium {
                Medium::Ethernet => Icon::Ethernet,
                Medium::WiFi => Icon::WiFi,
                Medium::Other | Medium::Unread => Icon::Computer,
            },
            traffic: self.activity.of(&adapter.id()),
            is_on: self.choice == chosen,
            act: (!adapter.addresses.is_empty()).then_some(Act::Pick(Pick::Adapter(chosen))),
        }
    }

    pub(crate) fn shown(&self, own: Addresses, typed: &str) -> Vec<Section> {
        self.sections(own)
            .into_iter()
            .map(|section| Section {
                entries: section
                    .entries
                    .into_iter()
                    .filter(|entry| matches(&format!("{} {}", entry.title, entry.detail), typed))
                    .collect(),
                ..section
            })
            .filter(|section| !section.entries.is_empty())
            .collect()
    }

    fn picked_by_automatic(&self, name: &str) -> Option<&CaptureAdapter> {
        self.adapters
            .automatic
            .as_ref()
            .filter(|automatic| automatic.name == name)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Act {
    Pick(Pick),
    Mirroring(Mirroring),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Picker {
    pub(crate) neighbourhood: Neighbourhood,
    pub(crate) highlighted: usize,
}

pub(crate) struct Section {
    heading: Option<&'static str>,
    entries: Vec<Entry>,
}

struct Entry {
    title: String,
    detail: String,
    mark: Icon,
    traffic: Option<Vec<u64>>,
    is_on: bool,
    act: Option<Act>,
}

pub(crate) fn row_of(sections: &[Section], highlighted: usize) -> usize {
    sections
        .iter()
        .flat_map(|section| {
            section
                .heading
                .map(|_| false)
                .into_iter()
                .chain(section.entries.iter().map(|entry| entry.act.is_some()))
        })
        .enumerate()
        .filter(|(_, is_ready)| *is_ready)
        .nth(highlighted)
        .map_or(0, |(row, _)| row)
}

pub(crate) fn acts(sections: &[Section]) -> Vec<Act> {
    sections
        .iter()
        .flat_map(|section| &section.entries)
        .filter_map(|entry| entry.act.clone())
        .collect()
}

fn running(capture: &Snapshot) -> Option<&CaptureAdapter> {
    match &capture.state {
        CaptureState::Capturing { run, .. } | CaptureState::Paused { run, .. } => {
            Some(&run.adapter)
        }
        CaptureState::Stopped | CaptureState::Failed { .. } => None,
    }
}

pub(crate) fn button(
    capture: &Snapshot,
    area: &Area,
    tokens: Tokens,
    icon_side: f32,
    context: &Context<'_, Shell>,
) -> Stateful<Div> {
    let device = match capture.device_choice {
        DeviceChoice::AllDevices => wording::ALL_DEVICES.to_owned(),
        DeviceChoice::Device(hardware) => HardwareAddress(hardware).to_string(),
    };
    let adapter = running(capture)
        .or_else(|| capture.source.found())
        .map_or_else(|| wording::NO_ADAPTER.to_owned(), CaptureAdapter::name);
    let tracked = Rc::clone(area);
    div()
        .id("source")
        .debug_selector(|| format!("Source {device}, {adapter}"))
        .role(Role::ComboBox)
        .aria_label(wording::capture_source(&device, &adapter))
        .tab_index(0)
        .relative()
        .flex()
        .flex_none()
        .items_center()
        .gap(px(tokens::GAP))
        .h(px(SOURCE_HEIGHT))
        .px(px(tokens::GAP))
        .cursor_pointer()
        .line_height(px(LINE_HEIGHT))
        .hover(move |style| style.bg(tokens.hover))
        .focus_visible(move |style| style.bg(tokens.selected))
        .on_mouse_down(MouseButton::Left, |_, _, app| app.stop_propagation())
        .child(Icon::Radar.draw(tokens.muted, icon_side))
        .child(
            div()
                .min_w_0()
                .child(
                    div()
                        .truncate()
                        .font_weight(FontWeight::MEDIUM)
                        .child(device),
                )
                .child(
                    div()
                        .truncate()
                        .text_size(px(DETAIL_SIZE))
                        .text_color(tokens.muted)
                        .child(adapter),
                ),
        )
        .child(
            canvas(
                move |bounds, _, _| tracked.set(Some(bounds)),
                |_, (), _, _| {},
            )
            .absolute()
            .size_full(),
        )
        .on_click(context.listener(|shell, _, window, shell_context| {
            shell.open_picker(window, shell_context);
        }))
}

pub(crate) fn panel(
    (source, sections, highlighted): (&Source, &[Section], usize),
    field: &Entity<InputState>,
    room: Room<'_>,
    tokens: Tokens,
    icon_side: f32,
    context: &Context<'_, Shell>,
) -> Div {
    let mut place = 0_usize;
    let mut order = 0_u64;
    let mut rows = Vec::new();
    for section in sections {
        if let Some(text) = section.heading {
            rows.push(
                div()
                    .debug_selector(|| format!("Heading {text}"))
                    .flex()
                    .items_center()
                    .h(px(tokens::HEADING_HEIGHT))
                    .px(px(ROW_INSET))
                    .text_size(px(tokens::HEADING_SIZE))
                    .text_color(tokens.faint)
                    .child(text)
                    .into_any_element(),
            );
        }
        for entry in &section.entries {
            let is_highlighted = entry.act.is_some() && place == highlighted;
            place = place.saturating_add(usize::from(entry.act.is_some()));
            let id = ElementId::NamedInteger("source-row".into(), order);
            order = order.saturating_add(1);
            rows.push(
                choice(id, entry, is_highlighted, tokens, icon_side)
                    .when_some(entry.act.clone(), |row, act| {
                        row.on_click(context.listener(move |shell, _, window, shell_context| {
                            shell.act_on_source(act.clone(), window, shell_context);
                        }))
                    })
                    .into_any_element(),
            );
        }
    }
    let notice = source
        .running
        .as_ref()
        .zip(source.next.as_ref())
        .filter(|(running, next)| running.name != next.name)
        .map(|(_, next)| wording::next_adapter(&next.name()));
    div()
        .key_context(CONTEXT)
        .w(px(PANEL_WIDTH))
        .max_h(room.height)
        .flex()
        .flex_col()
        .child(
            div()
                .debug_selector(|| format!("Field {}", wording::SEARCH_SOURCES))
                .flex_none()
                .p(px(tokens::FACT_INSET))
                .border_b_1()
                .border_color(tokens.rule)
                .child(
                    Input::new(field)
                        .aria_label(wording::SEARCH_SOURCES)
                        .appearance(false)
                        .prefix(Icon::Search.draw(tokens.faint, icon_side)),
                ),
        )
        .child(room.list().children(rows))
        .when(sections.is_empty(), |panel| {
            panel.child(
                div()
                    .debug_selector(|| wording::NOTHING_MATCHES.to_owned())
                    .px(px(ROW_INSET))
                    .py(px(ROW_PADDING))
                    .text_color(tokens.muted)
                    .child(wording::NOTHING_MATCHES),
            )
        })
        .children(notice.map(|text| {
            let selector = text.clone();
            div()
                .debug_selector(|| selector)
                .px(px(ROW_INSET))
                .py(px(tokens::GAP))
                .text_size(px(tokens::HEADING_SIZE))
                .text_color(tokens.muted)
                .child(text)
        }))
}

pub(crate) fn device_name(neighbour: &Neighbour) -> String {
    neighbour.maker.as_ref().map_or_else(
        || HardwareAddress(neighbour.hardware).to_string(),
        |maker| text::shown(&maker.value),
    )
}

pub(crate) fn device_detail(neighbour: &Neighbour, own: Addresses) -> String {
    let hardware = neighbour
        .maker
        .as_ref()
        .map(|_| HardwareAddress(neighbour.hardware).to_string());
    hardware
        .into_iter()
        .chain(
            neighbour
                .addresses
                .iter()
                .map(|&address| wording::address(address, own)),
        )
        .collect::<Vec<_>>()
        .join(", ")
}

fn choice(
    id: ElementId,
    entry: &Entry,
    is_highlighted: bool,
    tokens: Tokens,
    icon_side: f32,
) -> Stateful<Div> {
    let name = SharedString::from(entry.title.clone());
    let detail = SharedString::from(entry.detail.clone());
    let is_on = entry.is_on;
    let is_ready = entry.act.is_some();
    let selector = format!("Pick {name}");
    let state_selector = format!("{name} {}", wording::chosen(is_on));
    let detail_selector = format!("detail of {name}: {detail}");
    let highlight_selector = format!("Highlighted {name}");
    let mark_selector = format!("{:?} mark of {name}", entry.mark);
    let mark_ink = if is_on { tokens.on_solid } else { tokens.faint };
    div()
        .id(id)
        .debug_selector(|| selector)
        .role(Role::RadioButton)
        .aria_label(format!("{name}, {detail}"))
        .aria_selected(is_on)
        .flex()
        .items_center()
        .gap(px(tokens::GAP))
        .px(px(ROW_INSET))
        .py(px(ROW_PADDING))
        .border_b_1()
        .border_color(tokens.rule)
        .line_height(px(ROW_LINE_HEIGHT))
        .text_color(if is_ready { tokens.text } else { tokens.faint })
        .when(is_highlighted, |row| row.bg(tokens.selected))
        .when(is_ready, |row| {
            row.cursor_pointer()
                .hover(move |style| style.bg(tokens.hover))
        })
        .child(
            div()
                .debug_selector(|| mark_selector)
                .flex()
                .flex_none()
                .items_center()
                .justify_center()
                .size(px(TILE_SIDE))
                .when(is_on, |tile| tile.bg(tokens.solid))
                .child(entry.mark.draw(mark_ink, icon_side)),
        )
        .child(
            div()
                .when(is_highlighted, |column| {
                    column.debug_selector(|| highlight_selector)
                })
                .flex_1()
                .min_w_0()
                .child(
                    div()
                        .debug_selector(|| state_selector)
                        .truncate()
                        .font_weight(FontWeight::MEDIUM)
                        .child(name),
                )
                .child(
                    div()
                        .debug_selector(|| detail_selector)
                        .truncate()
                        .font_family(tokens.mono)
                        .text_size(px(DETAIL_SIZE))
                        .text_color(tokens.faint)
                        .child(detail),
                ),
        )
        .children(
            entry
                .traffic
                .as_ref()
                .map(|seconds| traffic(&entry.title, seconds, tokens)),
        )
        .children(is_on.then(|| Icon::Check.draw(tokens.accent, icon_side)))
}

fn traffic(name: &str, seconds: &[u64], tokens: Tokens) -> Stateful<Div> {
    let peak = seconds.iter().copied().max().unwrap_or(0).max(1);
    let state = if seconds.last().is_some_and(|&packets| packets > 0) {
        wording::TRAFFIC_NOW
    } else {
        wording::NO_TRAFFIC
    };
    let selector = wording::adapter_traffic(name, state);
    let bars = seconds.iter().map(|&packets| {
        let share = exact_count(u32::try_from(packets).unwrap_or(u32::MAX))
            / exact_count(u32::try_from(peak).unwrap_or(u32::MAX));
        let (tall, color) = if packets > 0 {
            (
                share
                    .mul_add(
                        tokens::SPARKLINE_HEIGHT - tokens::CHART_DOT,
                        tokens::CHART_DOT,
                    )
                    .min(tokens::SPARKLINE_HEIGHT),
                tokens.accent,
            )
        } else {
            (tokens::CHART_HAIRLINE, tokens.faint)
        };
        div()
            .flex_none()
            .w(px(tokens::CHART_DOT))
            .h(px(tall))
            .bg(color)
    });
    div()
        .id(SharedString::from(format!("traffic of {name}")))
        .debug_selector(|| selector)
        .role(Role::Image)
        .aria_label(state)
        .flex()
        .flex_none()
        .items_end()
        .justify_end()
        .gap(px(tokens::STRIP_STEP - tokens::CHART_DOT))
        .w(px(exact(SECONDS) * tokens::STRIP_STEP))
        .h(px(tokens::SPARKLINE_HEIGHT))
        .children(bars)
}
