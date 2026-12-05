use crate::assets::Icon;
use crate::choices::{Addresses, TextSize};
use crate::choices::{Scrollbars, Widths};
use crate::filters::Filters;
use crate::flags::{self, Flag};
use crate::hover::{self, Card, Measure};
use crate::lists::{self, Dragged};
use crate::peers::{self, Column, Sort, Status};
use crate::search::Query;
use crate::selection::Click;
use crate::shell::Shell;
use crate::sidebar::Place;
use crate::sparkline::Sparkline;
use crate::tokens::{self, Inks, Tokens};
use crate::wording;
use gpui::{
    AnyElement, ClickEvent, Context, DispatchPhase, Div, ElementId, FontWeight, Hsla, MouseButton,
    MouseDownEvent, MouseMoveEvent, Pixels, Role, ScrollEvent, SharedString, Stateful,
    UniformListScrollHandle, Window, canvas, div, prelude::*, px, uniform_list,
};
use sniffer_engine::sightings::Sighting;
use sniffer_engine::storage::{NotebookFile, SavedList};
use sniffer_engine::watch::View;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::ops::Range;

#[cfg(test)]
mod tests;

const HEADING_HEIGHT: f32 = 28.0;
const CELL_INSET: f32 = 8.0;
const SORT_GAP: f32 = 2.0;
const SELECTION_BAR: f32 = 2.0;
pub(crate) const PINNED_LIMIT: usize = 3;
const FREE_ROOM: f32 = 240.0;
const EDGE: f32 = 4.0;
const PULL_REACH: f32 = 12.0;
const DIVIDER_HIT: f32 = 11.0;
const EDGE_HIT: f32 = 7.0;
const DIVIDER_HANDLE: f32 = 20.0;
const THUMB_HEIGHT: f32 = 5.0;
const NARROW_TRAFFIC_ROOM: f32 = 1_000.0;
const STRIP_ROOM: f32 = 700.0;
const STRIP_BOTTOM: f32 = 1.0;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Drag {
    Divider {
        pull: f32,
    },
    Thumb {
        from_x: f32,
        from_across: f32,
    },
    Width {
        column: Column,
        from_x: f32,
        from_width: f32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Pins {
    pub(crate) pinned: usize,
    pub(crate) across: f32,
    pub(crate) drag: Option<Drag>,
}

impl Default for Pins {
    fn default() -> Self {
        Self {
            pinned: 1,
            across: 0.0,
            drag: None,
        }
    }
}

impl Pins {
    pub(crate) fn start_divider(&mut self) {
        self.across = 0.0;
        self.drag = Some(Drag::Divider { pull: 0.0 });
    }

    pub(crate) fn start_thumb(&mut self, x: f32, layout: &Layout) {
        self.drag = Some(Drag::Thumb {
            from_x: x,
            from_across: self.across(layout),
        });
    }

    pub(crate) fn start_width(&mut self, column: Column, x: f32, from_width: f32) {
        self.drag = Some(Drag::Width {
            column,
            from_x: x,
            from_width,
        });
    }

    pub(crate) fn across(&self, layout: &Layout) -> f32 {
        self.across.clamp(0.0, layout.most())
    }

    pub(crate) fn scroll(&mut self, event: &ScrollEvent, line: Pixels, layout: &Layout) -> bool {
        let delta = event.delta.pixel_delta(line);
        let (sideways, upward) = (f32::from(delta.x), f32::from(delta.y));
        if sideways.abs() <= upward.abs() {
            return false;
        }
        self.across = (self.across(layout) - sideways).clamp(0.0, layout.most());
        true
    }

    pub(crate) fn drag(
        &mut self,
        event: &MouseMoveEvent,
        at: f32,
        (layout, widths): (&Layout, &mut Widths),
    ) -> bool {
        let Some(drag) = self.drag else {
            return false;
        };
        if event.pressed_button != Some(MouseButton::Left) {
            self.drag = None;
            return true;
        }
        match drag {
            Drag::Divider { .. } => {
                let edges = layout.pin_edges();
                let (place, edge) = edges
                    .iter()
                    .copied()
                    .enumerate()
                    .min_by(|first, second| (first.1 - at).abs().total_cmp(&(second.1 - at).abs()))
                    .unwrap_or((0, EDGE));
                self.pinned = place;
                self.drag = Some(Drag::Divider {
                    pull: capped(at - edge),
                });
            }
            Drag::Thumb {
                from_x,
                from_across,
            } => {
                let (most, room) = (layout.most(), layout.view());
                let length = layout.thumb_length();
                let moved = (at - from_x) * most / (room - length).max(1.0);
                self.across = (from_across + moved).clamp(0.0, most);
            }
            Drag::Width {
                column,
                from_x,
                from_width,
            } => widths.set(column, from_width + at - from_x),
        }
        true
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Layout {
    pub(crate) left: Vec<(Column, f32)>,
    pub(crate) middle: Vec<(Column, f32)>,
    pub(crate) room: f32,
    pub(crate) row_height: f32,
    pub(crate) text: TextSize,
    pub(crate) has_strip: bool,
}

impl Layout {
    pub(crate) fn of(
        mut middle: Vec<(Column, f32)>,
        pinned: usize,
        (room, has_details): (f32, bool),
        (row_height, text): (f32, TextSize),
    ) -> Self {
        let has_strip =
            room < STRIP_ROOM && middle.iter().any(|(column, _)| *column == Column::Traffic);
        if has_strip {
            middle.retain(|(column, _)| *column != Column::Traffic);
        }
        if has_details {
            for dropped in [Column::SeenBefore, Column::LastPacket] {
                let over = EDGE + wide(&middle) - room;
                if over > 0.0 {
                    middle.retain(|(column, _)| *column != dropped);
                }
            }
        }
        let left = middle
            .drain(..pinned.min(PINNED_LIMIT).min(middle.len()))
            .collect();
        let mut layout = Self {
            left,
            middle,
            room,
            row_height,
            text,
            has_strip,
        };
        while layout.view() < FREE_ROOM.min(wide(&layout.middle)) {
            let Some(slot) = layout.left.pop() else {
                break;
            };
            layout.middle.insert(0, slot);
        }
        layout
    }

    pub(crate) fn has_traffic(&self) -> bool {
        self.has_strip
            || self
                .left
                .iter()
                .chain(&self.middle)
                .any(|(column, _)| *column == Column::Traffic)
    }

    pub(crate) fn view(&self) -> f32 {
        (self.room - EDGE - wide(&self.left)).max(0.0)
    }

    pub(crate) fn most(&self) -> f32 {
        (wide(&self.middle) - self.view()).max(0.0)
    }

    fn edge(&self) -> f32 {
        EDGE + wide(&self.left)
    }

    fn thumb_length(&self) -> f32 {
        let room = self.view();
        (room * room / wide(&self.middle).max(1.0)).max(tokens::SHORTEST_THUMB)
    }

    fn pin_edges(&self) -> Vec<f32> {
        let mut edges = vec![EDGE];
        let mut reached = EDGE;
        for &(_, width) in self.left.iter().chain(&self.middle).take(PINNED_LIMIT) {
            let next = reached + width;
            if next + FREE_ROOM > self.room {
                break;
            }
            edges.push(next);
            reached = next;
        }
        edges
    }
}

pub(crate) struct Peer<'view> {
    pub(crate) view: &'view View,
    pub(crate) index: usize,
    pub(crate) place: &'view Place,
    pub(crate) is_selected: bool,
    pub(crate) has_card: bool,
    pub(crate) addresses: Addresses,
    pub(crate) sparkline: Option<Sparkline>,
    pub(crate) lists: Vec<&'view SavedList>,
    pub(crate) carried: BTreeSet<IpAddr>,
}

pub(crate) struct Shown {
    pub(crate) rows: Vec<usize>,
    pub(crate) scroll: UniformListScrollHandle,
    pub(crate) layout: Layout,
    pub(crate) sort: Option<Sort>,
    pub(crate) pins: Pins,
    pub(crate) scale: f32,
    pub(crate) scrollbars: Scrollbars,
}

pub(crate) struct Lifted {
    column: Column,
    width: f32,
    tokens: Tokens,
}

impl Render for Lifted {
    fn render(&mut self, _: &mut Window, _: &mut Context<'_, Self>) -> impl IntoElement {
        let tokens = self.tokens;
        cell(self.column, self.width)
            .h(px(HEADING_HEIGHT))
            .bg(tokens.selected)
            .border_1()
            .border_color(tokens.rule)
            .text_size(px(tokens::HEADING_SIZE))
            .text_color(tokens.text)
            .child(wording::heading(self.column))
    }
}

pub(crate) fn width(column: Column, room: f32) -> f32 {
    match column {
        Column::Traffic if room < NARROW_TRAFFIC_ROOM => {
            tokens::SPARKLINE_NARROW + 2.0 * CELL_INSET
        }
        Column::Traffic => tokens::SPARKLINE_WIDE + 2.0 * CELL_INSET,
        Column::Address => 148.0,
        Column::Label => 156.0,
        Column::Network => 150.0,
        Column::Note => 200.0,
        Column::City | Column::Type => 100.0,
        Column::Country => 152.0,
        Column::LastPacket | Column::SeenBefore => 94.0,
        Column::Received | Column::Sent | Column::ReceivedRate | Column::SentRate => 86.0,
        Column::Stayed => 70.0,
    }
}

pub(crate) fn rows(
    view: &View,
    (place, sort): (&Place, Option<Sort>),
    query: &Query,
    (notebook, filters): (Option<&NotebookFile>, &Filters),
) -> Vec<usize> {
    peers::rows(&view.sightings, place, sort, (view.now, view.places))
        .into_iter()
        .filter(|index| {
            view.sightings.rows.get(*index).is_some_and(|sighting| {
                query.matches(sighting.address, Some(sighting), notebook)
                    && filters.passes(sighting, notebook)
            })
        })
        .collect()
}

pub(crate) fn text(
    sighting: &Sighting,
    view: &View,
    (layout, addresses): (&Layout, Addresses),
) -> String {
    let status = Status::of(sighting, &view.sightings);
    layout
        .left
        .iter()
        .chain(&layout.middle)
        .filter(|&&(column, _)| column != Column::Traffic)
        .map(|&(column, _)| {
            wording::cell(
                &column.value(sighting, status, (view.now, view.places)),
                addresses,
            )
        })
        .collect::<Vec<_>>()
        .join("\t")
}

pub(crate) fn table(
    shown: Shown,
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> Option<Stateful<Div>> {
    let Shown {
        rows,
        scroll,
        layout: shown_layout,
        sort,
        pins,
        scale,
        scrollbars,
    } = shown;
    if rows.is_empty() {
        return None;
    }
    let layout = &shown_layout;
    let across = pins.across(layout);
    let [left, middle] = [&layout.left, &layout.middle].map(|columns| {
        columns
            .iter()
            .map(|&(column, width)| {
                heading(column, width, (sort, scale), tokens, context).into_any_element()
            })
            .collect::<Vec<_>>()
    });
    let header = div()
        .flex()
        .flex_none()
        .w_full()
        .h(px(layout.text.sized(HEADING_HEIGHT)))
        .border_b_1()
        .border_color(tokens.rule)
        .text_size(px(layout.text.sized(tokens::HEADING_SIZE)))
        .text_color(tokens.muted)
        .children(band(layout, across, [left, middle]));
    let count = rows.len();
    let list = uniform_list(
        "peers",
        count,
        context.processor(
            move |shell: &mut Shell, range: Range<usize>, window: &mut Window, row_context| {
                shell.peer_rows(&rows, range, window, row_context)
            },
        ),
    )
    .track_scroll(&scroll)
    .w_full()
    .flex_1()
    .min_h_0();
    let edge = layout.edge();
    Some(
        div()
            .id("table")
            .relative()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .overflow_hidden()
            .text_size(px(layout.text.sized(tokens::TEXT_SIZE)))
            .line_height(px(layout.text.sized(tokens::LINE_HEIGHT)))
            .child(wheel(context))
            .child(header)
            .child(list)
            .children(thumb(layout, (across, scrollbars), pins, tokens, context))
            .when(!layout.left.is_empty(), |pinned| {
                pinned.child(
                    div()
                        .absolute()
                        .top_0()
                        .left(px(edge))
                        .w(px(1.0))
                        .h_full()
                        .bg(tokens.rule),
                )
            })
            .child(divider(layout, pins, tokens, context))
            .on_scroll(
                context.listener(|shell, event: &ScrollEvent, window, shell_context| {
                    shell.scroll_across(event, window, shell_context);
                }),
            ),
    )
}

pub(crate) fn wheel(context: &Context<'_, Shell>) -> impl IntoElement {
    let shell = context.weak_entity();
    canvas(
        |_, _, _| {},
        move |bounds, (), window, _| {
            window.on_mouse_event(move |event: &ScrollEvent, phase, event_window, app| {
                if phase != DispatchPhase::Capture || !bounds.contains(&event.position) {
                    return;
                }
                let is_resized = shell
                    .update(app, |opened, shell_context| {
                        opened.resize_by_wheel(event, event_window, shell_context)
                    })
                    .unwrap_or(false);
                if is_resized {
                    app.stop_propagation();
                }
            });
        },
    )
    .absolute()
    .top_0()
    .left_0()
    .size_full()
}

pub(crate) fn band(layout: &Layout, across: f32, [left, middle]: [Vec<AnyElement>; 2]) -> [Div; 3] {
    let side = |width: f32, cells: Vec<AnyElement>| {
        div()
            .flex()
            .flex_none()
            .items_center()
            .w(px(width))
            .h_full()
            .children(cells)
    };
    let inner = side(wide(&layout.middle), middle)
        .absolute()
        .top_0()
        .left(px(-across));
    [
        div().flex_none().w(px(EDGE)).h_full(),
        side(wide(&layout.left), left),
        div()
            .relative()
            .flex_1()
            .min_w_0()
            .h_full()
            .overflow_hidden()
            .child(inner),
    ]
}

fn divider(
    layout: &Layout,
    pins: Pins,
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> Stateful<Div> {
    let pull = match pins.drag {
        Some(Drag::Divider { pull }) => Some(pull),
        Some(Drag::Thumb { .. } | Drag::Width { .. }) | None => None,
    };
    let x = layout.edge() + pull.unwrap_or(0.0);
    let color = if pull.is_some() {
        tokens.accent
    } else {
        tokens.muted
    };
    let half = (DIVIDER_HIT / 2.0).floor();
    div()
        .id("divider")
        .debug_selector(|| "divider".to_owned())
        .role(Role::Splitter)
        .aria_label(wording::pinned(layout.left.len()))
        .absolute()
        .top(px(layout.text.sized(HEADING_HEIGHT)))
        .bottom_0()
        .left(px((x - half).max(0.0)))
        .w(px(DIVIDER_HIT))
        .cursor_col_resize()
        .child(
            div()
                .absolute()
                .top(px(EDGE))
                .left(px(half - 2.0))
                .w(px(THUMB_HEIGHT))
                .h(px(DIVIDER_HANDLE))
                .bg(color),
        )
        .child(
            div()
                .absolute()
                .top_0()
                .left(px(half))
                .w(px(1.0))
                .h_full()
                .bg(color),
        )
        .on_mouse_down(
            MouseButton::Left,
            context.listener(|shell, _: &MouseDownEvent, _, shell_context| {
                shell.start_divider(shell_context);
                shell_context.stop_propagation();
            }),
        )
}

fn thumb(
    layout: &Layout,
    (across, scrollbars): (f32, Scrollbars),
    pins: Pins,
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> Option<Div> {
    let most = layout.most();
    if most <= 0.0 {
        return None;
    }
    let length = layout.thumb_length();
    let place = across / most * (layout.view() - length);
    let is_held = matches!(pins.drag, Some(Drag::Thumb { .. }));
    let handle = div()
        .id("across")
        .debug_selector(|| "across".to_owned())
        .role(Role::ScrollBar)
        .aria_label(wording::SCROLL_COLUMNS)
        .absolute()
        .left(px(place))
        .top(px((scrollbars.track() - scrollbars.thumb()) / 2.0))
        .w(px(length))
        .h(px(scrollbars.thumb()))
        .bg(if is_held { tokens.muted } else { tokens.rule })
        .hover(move |style| style.bg(tokens.muted))
        .on_mouse_down(
            MouseButton::Left,
            context.listener(|shell, event: &MouseDownEvent, window, shell_context| {
                shell.start_thumb(f32::from(event.position.x), window, shell_context);
                shell_context.stop_propagation();
            }),
        );
    let track = div()
        .relative()
        .ml(px(layout.edge()))
        .w(px(layout.view()))
        .h_full()
        .child(handle);
    Some(
        div()
            .flex_none()
            .w_full()
            .h(px(scrollbars.track()))
            .border_t_1()
            .border_color(tokens.rule)
            .child(track),
    )
}

fn capped(over: f32) -> f32 {
    over / (1.5 + over.abs() / PULL_REACH)
}

fn wide(columns: &[(Column, f32)]) -> f32 {
    columns.iter().map(|&(_, width)| width).sum()
}

fn heading(
    column: Column,
    width: f32,
    (sort, scale): (Option<Sort>, f32),
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> Stateful<Div> {
    let order = sort
        .filter(|sorted| sorted.column == column)
        .map(|sorted| sorted.is_descending);
    let text = wording::sorted_heading(column, order);
    let selector = format!("heading {text}");
    let id = ElementId::Name(format!("heading {}", wording::heading(column)).into());
    let is_sortable = column.is_sortable();
    let edge = div()
        .id(ElementId::Name(
            format!("edge {}", wording::heading(column)).into(),
        ))
        .debug_selector(|| format!("edge {}", wording::heading(column)))
        .role(Role::Splitter)
        .aria_label(wording::resize(column))
        .absolute()
        .top_0()
        .right_0()
        .w(px(EDGE_HIT))
        .h_full()
        .cursor_col_resize()
        .hover(move |style| style.bg(tokens.muted))
        .on_mouse_down(
            MouseButton::Left,
            context.listener(
                move |shell, event: &MouseDownEvent, window, shell_context| {
                    shell_context.stop_propagation();
                    shell.start_width((column, f32::from(event.position.x)), window, shell_context);
                },
            ),
        );
    cell(column, width)
        .relative()
        .id(id)
        .debug_selector(|| selector)
        .when(is_sortable, |sortable| {
            sortable
                .role(Role::Button)
                .aria_label(wording::sort_by(column))
                .cursor_pointer()
                .hover(move |style| style.text_color(tokens.text).bg(tokens.hover))
                .on_click(context.listener(move |shell, _, _, shell_context| {
                    shell.sort_by(column, shell_context);
                }))
        })
        .when(order.is_some(), |sorted| sorted.text_color(tokens.text))
        .gap(px(SORT_GAP))
        .child(wording::heading(column))
        .children(order.map(|is_descending| {
            let chevron = if is_descending {
                Icon::ChevronDown
            } else {
                Icon::ChevronUp
            };
            let mark = format!("Sorted {text}");
            chevron
                .draw(tokens.accent, tokens::small_icon_side(scale))
                .debug_selector(|| mark)
        }))
        .child(edge)
        .on_drag(column, move |&lifted, _, _, application| {
            application.new(|_| Lifted {
                column: lifted,
                width,
                tokens,
            })
        })
        .drag_over::<Column>(move |style, _, _, _| style.bg(tokens.selected))
        .on_drop(
            context.listener(move |shell, &lifted: &Column, _, shell_context| {
                shell.put_column(lifted, column, shell_context);
            }),
        )
        .on_mouse_down(
            MouseButton::Right,
            context.listener(
                move |shell, event: &MouseDownEvent, window, shell_context| {
                    shell_context.stop_propagation();
                    shell.open_heading(column, event.position, window, shell_context);
                },
            ),
        )
}

fn cell(column: Column, width: f32) -> Div {
    div()
        .flex()
        .flex_none()
        .items_center()
        .w(px(width))
        .h_full()
        .px(px(CELL_INSET))
        .overflow_hidden()
        .whitespace_nowrap()
        .when(column.is_number(), Styled::justify_end)
}

pub(crate) fn row(
    peer: &Peer<'_>,
    layout: &Layout,
    (across, scale): (f32, f32),
    (tokens, inks): (Tokens, Inks),
    (window, context): (&Window, &Context<'_, Shell>),
) -> Option<Stateful<Div>> {
    let sightings = &peer.view.sightings;
    let sighting = sightings.rows.get(peer.index)?;
    let status = Status::of(sighting, sightings);
    let address = sighting.address;
    let card = Card::of(
        sighting,
        peer.view,
        (peer.addresses, tokens),
        context.weak_entity(),
    );
    let [left, middle] = [&layout.left, &layout.middle].map(|columns| {
        columns
            .iter()
            .map(|&(column, width)| {
                if column == Column::Traffic {
                    return traffic(peer.sparkline.clone(), width, address, (tokens, inks));
                }
                let value = column.value(sighting, status, (peer.view.now, peer.view.places));
                let text = wording::cell(&value, peer.addresses);
                let selector = format!("{} of {address}: {text}", wording::heading(column));
                let color = ink(peer.place, status, column, tokens)
                    .or_else(|| value.is_unknown().then_some(tokens.faint))
                    .or_else(|| column.is_muted().then_some(tokens.muted));
                let flag = sighting
                    .country
                    .as_ref()
                    .filter(|_| column == Column::Country)
                    .map(|country| flags::mark(Flag::of(&country.code), scale, tokens));
                let marks = peer
                    .lists
                    .iter()
                    .filter(|_| column == Column::Label)
                    .map(|list| {
                        let mark =
                            format!("Mark {address} {} {}", list.name.text(), list.color.word());
                        Icon::List
                            .draw(tokens.list(list.color), tokens::small_icon_side(scale))
                            .debug_selector(|| mark)
                    })
                    .collect::<Vec<_>>();
                let room = marks.iter().fold(width - 2.0 * CELL_INSET, |left, _| {
                    left - tokens::small_icon_side(scale) - tokens::FACT_INSET
                });
                let measure = match column {
                    Column::Address => Some(Measure::of(
                        tokens.mono,
                        FontWeight::NORMAL,
                        layout.text.sized(tokens::FIGURES_SIZE),
                        room,
                    )),
                    Column::Label => Some(Measure::of(
                        tokens.sans,
                        FontWeight::MEDIUM,
                        layout.text.sized(tokens::TEXT_SIZE),
                        room,
                    )),
                    Column::Network => Some(Measure::of(
                        tokens.sans,
                        FontWeight::NORMAL,
                        layout.text.sized(tokens::TEXT_SIZE),
                        room,
                    )),
                    Column::Traffic
                    | Column::Country
                    | Column::City
                    | Column::Type
                    | Column::ReceivedRate
                    | Column::SentRate
                    | Column::Received
                    | Column::Sent
                    | Column::Stayed
                    | Column::LastPacket
                    | Column::SeenBefore
                    | Column::Note => None,
                };
                let is_cut = measure.is_some_and(|measured| measured.is_cut(&text, window));
                let truncated = div().min_w_0().truncate();
                let shown = if is_cut {
                    truncated
                        .id(SharedString::from(format!(
                            "full {}",
                            wording::heading(column)
                        )))
                        .tooltip(hover::full_text(text.clone()))
                        .child(text)
                        .into_any_element()
                } else {
                    truncated.child(text).into_any_element()
                };
                let strip = (layout.has_strip && column == Column::Address)
                    .then(|| peer.sparkline.clone())
                    .flatten()
                    .map(|sparkline| strip(sparkline, address, (tokens, inks)));
                cell(column, width)
                    .when(column.is_figures(), |figures| {
                        figures
                            .font_family(tokens.mono)
                            .text_size(px(layout.text.sized(tokens::FIGURES_SIZE)))
                    })
                    .debug_selector(|| selector)
                    .when_some(color, Div::text_color)
                    .when_some(flag, |marked, drawn| {
                        marked.gap(px(tokens::GAP)).child(drawn)
                    })
                    .when(column == Column::Label, |label| {
                        label
                            .gap(px(tokens::FACT_INSET))
                            .font_weight(FontWeight::MEDIUM)
                    })
                    .children(marks)
                    .when(strip.is_some(), Styled::relative)
                    .child(shown)
                    .children(strip)
                    .into_any_element()
            })
            .collect::<Vec<AnyElement>>()
    });
    Some(
        div()
            .id(("peer", peer.index))
            .role(Role::Row)
            .aria_label(wording::address(address, peer.addresses))
            .aria_selected(peer.is_selected)
            .relative()
            .flex()
            .items_center()
            .w_full()
            .h(px(layout.row_height))
            .border_b_1()
            .border_color(tokens.rule)
            .when(peer.is_selected, |selected| {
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
            .when(!peer.is_selected, |other| {
                other.hover(move |style| style.bg(tokens.hover))
            })
            .children(band(layout, across, [left, middle]))
            .on_drag(Dragged::of(peer.carried.clone()), lists::carry(tokens))
            .when(peer.has_card, |carded| {
                carded.hoverable_tooltip(card.shown())
            })
            .on_click(context.listener(
                move |shell, event: &ClickEvent, event_window, shell_context| {
                    let click = Click::of(event.modifiers(), shell_context);
                    shell.click_row(address, click, event_window, shell_context);
                },
            ))
            .on_mouse_down(
                MouseButton::Right,
                context.listener(
                    move |shell, event: &MouseDownEvent, event_window, shell_context| {
                        shell.open_menu(address, event.position, event_window, shell_context);
                    },
                ),
            ),
    )
}

fn traffic(
    sparkline: Option<Sparkline>,
    width: f32,
    address: IpAddr,
    (tokens, inks): (Tokens, Inks),
) -> AnyElement {
    let selector = wording::traffic_of(address);
    cell(Column::Traffic, width)
        .debug_selector(|| selector)
        .child(
            div()
                .w_full()
                .h(px(tokens::SPARKLINE_HEIGHT))
                .children(sparkline.map(|drawn| {
                    canvas(
                        |_, _, _| (),
                        move |bounds, (), window, _| {
                            window.paint_layer(|layer| drawn.paint(bounds, (tokens, inks), layer));
                        },
                    )
                    .size_full()
                })),
        )
        .into_any_element()
}

fn strip(sparkline: Sparkline, address: IpAddr, (tokens, inks): (Tokens, Inks)) -> Div {
    let selector = wording::traffic_of(address);
    div()
        .debug_selector(|| selector)
        .absolute()
        .left(px(CELL_INSET))
        .bottom(px(STRIP_BOTTOM))
        .w(px(tokens::STRIP_WIDTH))
        .h(px(tokens::STRIP_HEIGHT))
        .child(
            canvas(
                |_, _, _| (),
                move |bounds, (), window, _| {
                    window
                        .paint_layer(|layer| sparkline.paint_strip(bounds, (tokens, inks), layer));
                },
            )
            .size_full(),
        )
}

fn ink(place: &Place, status: Status, column: Column, tokens: Tokens) -> Option<Hsla> {
    if !place.is_mixed() {
        return None;
    }
    if status.is_quiet() {
        Some(tokens.faint)
    } else if status == Status::NoDirectLink && column == Column::Address {
        Some(tokens.unlinked)
    } else {
        None
    }
}
