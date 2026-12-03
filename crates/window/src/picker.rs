use crate::assets::Icon;
use crate::choices::Addresses;
use crate::settings::Change;
use crate::shell::{Area, Shell};
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{
    Context, Div, ElementId, FontWeight, MouseButton, Role, SharedString, Stateful, canvas, div,
    prelude::*, px,
};
use sniffer_engine::adapter::{Adapter, CaptureAdapter, Choice};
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
        }
    }

    fn rows(&self) -> Vec<Row> {
        let devices = [Row::Heading(wording::DEVICE), Row::AllDevices]
            .into_iter()
            .chain(
                self.neighbourhood
                    .neighbours
                    .iter()
                    .cloned()
                    .map(Row::Neighbour),
            );
        let adapters = [Row::Heading(wording::ADAPTER), Row::Automatic]
            .into_iter()
            .chain(
                self.adapters
                    .listed
                    .iter()
                    .cloned()
                    .map(|adapter| Row::Adapter(Box::new(adapter))),
            );
        devices.chain(adapters).chain([Row::Mirroring]).collect()
    }

    fn picked_by_automatic(&self, name: &str) -> Option<&CaptureAdapter> {
        self.adapters
            .automatic
            .as_ref()
            .filter(|automatic| automatic.name == name)
    }
}

enum Row {
    Heading(&'static str),
    AllDevices,
    Neighbour(Neighbour),
    Automatic,
    Adapter(Box<Adapter>),
    Mirroring,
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
    source: &Source,
    (tokens, own): (Tokens, Addresses),
    icon_side: f32,
    context: &Context<'_, Shell>,
) -> Div {
    let rows = source.rows().into_iter().zip(0_u64..).map(|(row, order)| {
        let id = ElementId::NamedInteger("source-row".into(), order);
        match row {
            Row::Heading(text) => div()
                .debug_selector(|| format!("Heading {text}"))
                .flex()
                .items_center()
                .h(px(tokens::HEADING_HEIGHT))
                .px(px(ROW_INSET))
                .text_size(px(tokens::HEADING_SIZE))
                .text_color(tokens.faint)
                .child(text)
                .into_any_element(),
            Row::AllDevices => {
                let is_on = source.device == DeviceChoice::AllDevices;
                choice(
                    id,
                    wording::ALL_DEVICES.into(),
                    wording::COUNTS_EVERY_DEVICE.into(),
                    is_on,
                    true,
                    tokens,
                    icon_side,
                )
                .on_click(context.listener(|shell, _, _, shell_context| {
                    shell.pick(Pick::Device(DeviceChoice::AllDevices), shell_context);
                }))
                .into_any_element()
            }
            Row::Neighbour(neighbour) => {
                let device = DeviceChoice::Device(neighbour.hardware);
                choice(
                    id,
                    device_name(&neighbour).into(),
                    device_detail(&neighbour, own).into(),
                    source.device == device,
                    true,
                    tokens,
                    icon_side,
                )
                .on_click(context.listener(move |shell, _, _, shell_context| {
                    shell.pick(Pick::Device(device), shell_context);
                }))
                .into_any_element()
            }
            Row::Automatic => {
                let detail = source.adapters.automatic.as_ref().map_or_else(
                    || wording::NO_AUTOMATIC_ADAPTER.to_owned(),
                    |automatic| wording::picks(&automatic.name()),
                );
                choice(
                    id,
                    wording::AUTOMATIC.into(),
                    detail.into(),
                    source.choice == Choice::Automatic,
                    true,
                    tokens,
                    icon_side,
                )
                .on_click(context.listener(|shell, _, _, shell_context| {
                    shell.pick(Pick::Adapter(Choice::Automatic), shell_context);
                }))
                .into_any_element()
            }
            Row::Adapter(adapter) => {
                let chosen = Choice::Chosen(adapter.id());
                let is_ready = !adapter.addresses.is_empty();
                let addresses = adapter
                    .addresses
                    .iter()
                    .map(|interface| wording::interface_address(interface, own))
                    .collect::<Vec<_>>()
                    .join(", ");
                let origin = source
                    .picked_by_automatic(&adapter.name)
                    .and_then(|picked| wording::origin(picked.origin));
                let detail = wording::adapter_detail(origin, &addresses);
                choice(
                    id,
                    adapter.name().into(),
                    detail.into(),
                    source.choice == chosen,
                    is_ready,
                    tokens,
                    icon_side,
                )
                .when(is_ready, |ready| {
                    ready.on_click(context.listener(move |shell, _, _, shell_context| {
                        shell.pick(Pick::Adapter(chosen.clone()), shell_context);
                    }))
                })
                .into_any_element()
            }
            Row::Mirroring => {
                let is_on = source.mirroring == Mirroring::On;
                let other = if is_on { Mirroring::Off } else { Mirroring::On };
                let state = wording::switch(is_on);
                choice(
                    id,
                    wording::MIRRORING.into(),
                    state.into(),
                    is_on,
                    true,
                    tokens,
                    icon_side,
                )
                .on_click(context.listener(move |shell, _, window, shell_context| {
                    shell.close_overlay(shell_context);
                    shell.change_setting(Change::Mirroring(other), window, shell_context);
                }))
                .into_any_element()
            }
        }
    });
    let notice = source
        .running
        .as_ref()
        .zip(source.next.as_ref())
        .filter(|(running, next)| running.name != next.name)
        .map(|(_, next)| wording::next_adapter(&next.name()));
    div()
        .w(px(PANEL_WIDTH))
        .children(rows)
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
    name: SharedString,
    detail: SharedString,
    is_on: bool,
    is_ready: bool,
    tokens: Tokens,
    icon_side: f32,
) -> Stateful<Div> {
    let selector = format!("Pick {name}");
    let state_selector = format!("{name} {}", wording::chosen(is_on));
    let detail_selector = format!("detail of {name}: {detail}");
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
        .when(is_ready, |row| {
            row.tab_index(0)
                .cursor_pointer()
                .hover(move |style| style.bg(tokens.hover))
                .focus_visible(move |style| style.bg(tokens.selected))
        })
        .child(
            div()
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
                        .font_family(tokens::MONO)
                        .text_size(px(DETAIL_SIZE))
                        .text_color(tokens.faint)
                        .child(detail),
                ),
        )
        .children(is_on.then(|| Icon::Check.draw(tokens.accent, icon_side)))
}
