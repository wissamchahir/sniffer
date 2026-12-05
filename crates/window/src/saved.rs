use crate::assets::Icon;
use crate::choices::{Addresses, TextSize};
use crate::flags::{self, Flag};
use crate::lists::{self, Dragged};
use crate::peers::Status;
use crate::search::Query;
use crate::selection::Click;
use crate::shell::Shell;
use crate::table;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{
    AnyElement, ClickEvent, Context, Div, FontWeight, MouseButton, MouseDownEvent, Role, Stateful,
    UniformListScrollHandle, Window, div, prelude::*, px, uniform_list,
};
use sniffer_engine::capturing::CaptureState;
use sniffer_engine::setting::{PlaceColumn, PlaceColumns};
use sniffer_engine::sightings::{Sighting, Sightings};
use sniffer_engine::storage::{NotebookFile, SavedList};
use sniffer_engine::text;
use sniffer_engine::watch::View;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::ops::Range;

#[cfg(test)]
mod tests;

const ROW_HEIGHT: f32 = 28.0;
const ADDRESS_WIDTH: f32 = 150.0;
const COUNTRY_WIDTH: f32 = 190.0;
const CITY_WIDTH: f32 = 110.0;
const LISTS_WIDTH: f32 = 160.0;
const CELL_INSET: f32 = 12.0;
const SELECTION_BAR: f32 = 2.0;
const NETWORK_ROOM: f32 = 700.0;
const CITY_ROOM: f32 = 900.0;
const NOTE_ROOM: f32 = 1100.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Group {
    HereNow,
    NotHere,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Row {
    Heading(Group, usize),
    Person(IpAddr),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ListsColumn {
    Lists,
    AlsoIn,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Column {
    Label,
    Address,
    Country,
    Network,
    City,
    Lists(ListsColumn),
    Note,
}

impl Column {
    fn sized(self, cell: Div) -> Div {
        match self {
            Self::Label | Self::Network | Self::Note => cell.flex_1(),
            Self::Address => cell.flex_none().w(px(ADDRESS_WIDTH)),
            Self::Country => cell.flex_none().w(px(COUNTRY_WIDTH)),
            Self::City => cell.flex_none().w(px(CITY_WIDTH)),
            Self::Lists(_) => cell.flex_none().w(px(LISTS_WIDTH)),
        }
    }
}

pub(crate) struct Saved<'shell> {
    pub(crate) notebook: &'shell NotebookFile,
    pub(crate) lists: &'shell [SavedList],
    pub(crate) sightings: Option<&'shell Sightings>,
    pub(crate) view: Option<&'shell View>,
    pub(crate) list: Option<&'shell str>,
    pub(crate) places: Option<PlaceColumns>,
    pub(crate) query: &'shell Query,
    pub(crate) row_height: f32,
    pub(crate) text: TextSize,
    pub(crate) room: f32,
    pub(crate) addresses: Addresses,
}

impl Saved<'_> {
    pub(crate) fn rows(&self) -> Vec<Row> {
        let (here, away): (Vec<IpAddr>, Vec<IpAddr>) = people(self.notebook, self.list)
            .into_iter()
            .filter(|address| {
                self.query
                    .matches(*address, self.sighting(*address), Some(self.notebook))
            })
            .partition(|address| self.is_here(*address));
        [(Group::HereNow, here), (Group::NotHere, away)]
            .into_iter()
            .filter(|(_, members)| !members.is_empty())
            .flat_map(|(group, members)| {
                let heading = Row::Heading(group, members.len());
                [heading]
                    .into_iter()
                    .chain(members.into_iter().map(Row::Person))
            })
            .collect()
    }

    fn is_here(&self, address: IpAddr) -> bool {
        self.view.is_some_and(|view| {
            let is_open = matches!(
                view.capture.state,
                CaptureState::Capturing { .. } | CaptureState::Paused { .. }
            );
            is_open
                && view.sightings.rows.iter().any(|sighting| {
                    sighting.address == address
                        && matches!(
                            Status::of(sighting, &view.sightings),
                            Status::Joined | Status::Unmeasured
                        )
                })
        })
    }

    pub(crate) fn columns(&self) -> Vec<Column> {
        let lists = self.lists_column();
        [
            Some(Column::Label),
            Some(Column::Address),
            Some(Column::Country),
            (self.room >= NETWORK_ROOM).then_some(Column::Network),
            (self.places.is_some_and(|columns| {
                columns.is_shown(PlaceColumn::City) || columns.is_shown(PlaceColumn::Region)
            }) && self.room >= CITY_ROOM)
                .then_some(Column::City),
            lists.map(Column::Lists),
            (self.room >= NOTE_ROOM).then_some(Column::Note),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    fn lists_column(&self) -> Option<ListsColumn> {
        match self.list {
            None => Some(ListsColumn::Lists),
            Some(_) => people(self.notebook, self.list)
                .into_iter()
                .any(|address| !self.other_lists(address).is_empty())
                .then_some(ListsColumn::AlsoIn),
        }
    }

    fn other_lists(&self, address: IpAddr) -> Vec<&SavedList> {
        let joined = self.notebook.lists.get(&address);
        self.lists
            .iter()
            .filter(|list| {
                let name = list.name.text();
                Some(name) != self.list && joined.is_some_and(|names| names.contains(name))
            })
            .collect()
    }

    fn sighting(&self, address: IpAddr) -> Option<&Sighting> {
        self.sightings?
            .rows
            .iter()
            .find(|sighting| sighting.address == address)
    }

    fn cell(&self, column: Column, address: IpAddr) -> String {
        let sighting = self.sighting(address);
        let text_of = |texts: &BTreeMap<IpAddr, String>| {
            texts
                .get(&address)
                .map_or_else(String::new, |text| text::shown(text))
        };
        match column {
            Column::Label => text_of(&self.notebook.labels),
            Column::Address => wording::address(address, self.addresses),
            Column::Country => sighting
                .and_then(|found| found.country.as_ref())
                .map_or_else(String::new, |country| country.shown_name().to_owned()),
            Column::Network => sighting
                .and_then(|found| found.network.as_ref())
                .map_or_else(String::new, wording::network),
            Column::City => sighting
                .and_then(|found| found.place.as_ref())
                .zip(self.places)
                .and_then(|(place, columns)| wording::city_and_region(&place.within(columns)))
                .unwrap_or_default(),
            Column::Lists(_) => self
                .other_lists(address)
                .into_iter()
                .map(|list| text::shown(list.name.text()))
                .collect::<Vec<_>>()
                .join(", "),
            Column::Note => text_of(&self.notebook.notes),
        }
    }
}

pub(crate) fn count(notebook: &NotebookFile, list: Option<&str>) -> usize {
    people(notebook, list).len()
}

pub(crate) fn people(notebook: &NotebookFile, list: Option<&str>) -> Vec<IpAddr> {
    let everyone: BTreeSet<IpAddr> = notebook
        .labels
        .keys()
        .chain(notebook.notes.keys())
        .chain(notebook.lists.keys())
        .copied()
        .filter(|address| {
            list.is_none_or(|name| {
                notebook
                    .lists
                    .get(address)
                    .is_some_and(|names| names.contains(name))
            })
        })
        .collect();
    let mut people: Vec<IpAddr> = everyone.into_iter().collect();
    people.sort_by_cached_key(|address| {
        let label = notebook
            .labels
            .get(address)
            .map(|label| label.to_lowercase());
        (label.is_none(), label, *address)
    });
    people
}

pub(crate) fn table(
    saved: &Saved<'_>,
    scroll: &UniformListScrollHandle,
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> Option<Stateful<Div>> {
    let rows = saved.rows();
    if rows.is_empty() {
        return None;
    }
    let columns = saved.columns();
    let header = columns.iter().fold(
        div()
            .flex()
            .flex_none()
            .items_center()
            .w_full()
            .h(px(saved.text.sized(ROW_HEIGHT)))
            .border_b_1()
            .border_color(tokens.rule)
            .text_size(px(saved.text.sized(tokens::HEADING_SIZE)))
            .text_color(tokens.muted),
        |header, column| {
            let name = wording::saved_heading(*column);
            header.child(
                column
                    .sized(cell())
                    .debug_selector(|| format!("heading {name}"))
                    .child(name),
            )
        },
    );
    let count = rows.len();
    let list = uniform_list(
        "saved",
        count,
        context.processor(
            move |shell: &mut Shell, range: Range<usize>, window: &mut Window, row_context| {
                shell.saved_rows(&rows, (range, window.scale_factor()), row_context)
            },
        ),
    )
    .track_scroll(scroll)
    .w_full()
    .flex_1()
    .min_h_0();
    Some(
        div()
            .id("saved-table")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .relative()
            .text_size(px(saved.text.sized(tokens::TEXT_SIZE)))
            .line_height(px(saved.text.sized(tokens::LINE_HEIGHT)))
            .child(table::wheel(context))
            .child(header)
            .child(list),
    )
}

fn cell() -> Div {
    div()
        .flex()
        .items_center()
        .min_w_0()
        .h_full()
        .px(px(CELL_INSET))
        .overflow_hidden()
        .whitespace_nowrap()
}

pub(crate) fn row(
    saved: &Saved<'_>,
    (row, place): (Row, usize),
    (is_selected, carried): (bool, BTreeSet<IpAddr>),
    (tokens, scale): (Tokens, f32),
    context: &Context<'_, Shell>,
) -> AnyElement {
    let frame = div()
        .flex()
        .flex_none()
        .items_center()
        .w_full()
        .h(px(saved.row_height))
        .border_b_1()
        .border_color(tokens.rule);
    match row {
        Row::Heading(group, count) => {
            let name = wording::group(group);
            frame
                .debug_selector(|| format!("{name} {count}"))
                .gap(px(tokens::GAP))
                .px(px(CELL_INSET))
                .text_size(px(saved.text.sized(tokens::HEADING_SIZE)))
                .child(div().font_weight(FontWeight::MEDIUM).child(name))
                .child(
                    div()
                        .font_family(tokens.mono)
                        .text_color(tokens.muted)
                        .child(count.to_string()),
                )
                .into_any_element()
        }
        Row::Person(address) => {
            let cells = saved.columns().into_iter().map(|column| {
                let text = saved.cell(column, address);
                let marks = match column {
                    Column::Lists(_) => saved
                        .other_lists(address)
                        .into_iter()
                        .map(|list| {
                            let selector = format!(
                                "Mark {address} {} {}",
                                list.name.text(),
                                list.color.word()
                            );
                            Icon::List
                                .draw(tokens.list(list.color), tokens::small_icon_side(scale))
                                .debug_selector(|| selector)
                        })
                        .collect(),
                    Column::Label
                    | Column::Address
                    | Column::Country
                    | Column::Network
                    | Column::City
                    | Column::Note => Vec::new(),
                };
                let selector = format!("{} of {address}: {text}", wording::saved_heading(column));
                let flag = (column == Column::Country)
                    .then(|| saved.sighting(address)?.country.as_ref())
                    .flatten()
                    .map(|country| flags::mark(Flag::of(&country.code), scale, tokens));
                column
                    .sized(cell())
                    .debug_selector(|| selector)
                    .when_some(flag, |marked, drawn| {
                        marked.gap(px(tokens::GAP)).child(drawn)
                    })
                    .when(column == Column::Address, |mono| {
                        mono.font_family(tokens.mono)
                            .text_size(px(saved.text.sized(tokens::FIGURES_SIZE)))
                    })
                    .when(column == Column::Label, |label| {
                        label.font_weight(FontWeight::MEDIUM)
                    })
                    .when(
                        !matches!(column, Column::Label | Column::Address | Column::Country),
                        |quiet| quiet.text_color(tokens.muted),
                    )
                    .gap(px(tokens::FACT_INSET))
                    .children(marks)
                    .child(div().min_w_0().truncate().child(text))
            });
            frame
                .id(("person", place))
                .role(Role::Row)
                .aria_label(wording::address(address, saved.addresses))
                .aria_selected(is_selected)
                .relative()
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
                .children(cells)
                .on_drag(Dragged::of(carried), lists::carry(tokens))
                .on_click(context.listener(
                    move |shell, event: &ClickEvent, window, shell_context| {
                        let click = Click::of(event.modifiers(), shell_context);
                        shell.click_row(address, click, window, shell_context);
                    },
                ))
                .on_mouse_down(
                    MouseButton::Right,
                    context.listener(
                        move |shell, event: &MouseDownEvent, window, shell_context| {
                            shell.open_menu(address, event.position, window, shell_context);
                        },
                    ),
                )
                .into_any_element()
        }
    }
}
