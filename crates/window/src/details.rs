use crate::assets::Icon;
use crate::choices::{Addresses, Details, SourceLines};
use crate::flags::{self, Flag};
use crate::parts;
use crate::shell::Shell;
use crate::sparkline::{self, Chart};
use crate::tokens::{self, Inks, Tokens};
use crate::wording;
use gpui::{
    AnyElement, App, ClickEvent, ClipboardItem, Context, Div, Entity, FontWeight, MouseButton,
    MouseDownEvent, Role, SharedString, Stateful, Toggled, Window, div, prelude::*, px,
};
use gpui_component::input::{Enter, Input, InputState, Textarea, TextareaState};
use sniffer_engine::local_time::PeerTime;
use sniffer_engine::setting::{PlaceColumn, PlaceColumns};
use sniffer_engine::sightings::Sighting;
use sniffer_engine::source::Source;
use sniffer_engine::storage::{
    LONGEST_NOTE, ListColor, NotebookFile, PeerHistory, Problem, SavedList,
};
use sniffer_engine::text;
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::SystemTime;
use strum::VariantArray;

#[cfg(test)]
mod tests;

const FACT_NAME_WIDTH: f32 = 96.0;
const SOURCE_SIZE: f32 = 11.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, VariantArray)]
pub(crate) enum Section {
    Location,
    Network,
    Traffic,
    Notes,
    History,
}

impl Section {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Location => "location",
            Self::Network => "network",
            Self::Traffic => "traffic",
            Self::Notes => "notes",
            Self::History => "history",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fact {
    Country,
    City,
    Zone,
    LocalTime,
    Network,
    Organization,
    Type,
    Version,
    Hostname,
    Port,
    Hops,
    Received,
    Sent,
    LastPacket,
    Stayed,
    SeenBefore,
    Sniffs,
    PastDay,
    PastWeek,
    PastMonth,
    PastYear,
    FirstSeen,
    LastSeen,
}

impl Fact {
    fn section(self) -> Section {
        match self {
            Self::Country | Self::City | Self::Zone | Self::LocalTime => Section::Location,
            Self::Network
            | Self::Organization
            | Self::Type
            | Self::Version
            | Self::Hostname
            | Self::Port
            | Self::Hops => Section::Network,
            Self::Received | Self::Sent | Self::LastPacket | Self::Stayed | Self::SeenBefore => {
                Section::Traffic
            }
            Self::Sniffs
            | Self::PastDay
            | Self::PastWeek
            | Self::PastMonth
            | Self::PastYear
            | Self::FirstSeen
            | Self::LastSeen => Section::History,
        }
    }

    pub(crate) fn is_figures(self) -> bool {
        matches!(
            self,
            Self::Hostname
                | Self::Port
                | Self::Hops
                | Self::Received
                | Self::Sent
                | Self::LastPacket
                | Self::Stayed
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Field {
    Label,
    Note,
}

pub(crate) struct Fields {
    pub(crate) label: Entity<InputState>,
    pub(crate) note: Entity<TextareaState>,
    pub(crate) new_list: Entity<InputState>,
}

impl Fields {
    pub(crate) fn new(window: &mut Window, context: &mut Context<'_, Shell>) -> Self {
        let mut field = |placeholder: &'static str| {
            context.new(|input| InputState::new(window, input).placeholder(placeholder))
        };
        let label = field(wording::LABEL);
        let new_list = field(wording::NEW_LIST);
        let note = context.new(|input| {
            TextareaState::new(window, input)
                .auto_grow(1, LONGEST_NOTE)
                .submit_on_enter(true)
                .placeholder(wording::NOTE)
        });
        Self {
            label,
            note,
            new_list,
        }
    }

    pub(crate) fn typed(&self, field: Field, app: &App) -> SharedString {
        match field {
            Field::Label => self.label.read(app).value(),
            Field::Note => self.note.read(app).value(),
        }
    }

    pub(crate) fn fill(&self, notes: [&str; 2], window: &mut Window, app: &mut App) {
        let [label, note] = notes;
        for (input, text) in [(&self.label, label), (&self.new_list, "")] {
            let value = SharedString::from(text.to_owned());
            input.update(app, |state, input_context| {
                state.set_value(value, window, input_context);
            });
        }
        let value = SharedString::from(note.to_owned());
        self.note.update(app, |state, input_context| {
            state.set_value(value, window, input_context);
        });
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Evidence {
    Looked(Source),
    IpHeader,
    UdpHeader,
    HopLimit,
}

pub(crate) struct FactRow {
    pub(crate) fact: Fact,
    pub(crate) value: String,
    pub(crate) source: Option<Evidence>,
}

pub(crate) struct Shown<'shell> {
    pub(crate) address: IpAddr,
    pub(crate) sighting: Option<&'shell Sighting>,
    pub(crate) history: Option<&'shell PeerHistory>,
    pub(crate) is_in_capture: bool,
    pub(crate) now: SystemTime,
    pub(crate) places: Option<PlaceColumns>,
    pub(crate) peer_time: Option<PeerTime>,
    pub(crate) notebook: Result<&'shell NotebookFile, Problem>,
    pub(crate) lists: &'shell [SavedList],
    pub(crate) peers: BTreeSet<IpAddr>,
    pub(crate) fields: &'shell Fields,
    pub(crate) scale: f32,
    pub(crate) placement: Details,
    pub(crate) sources: SourceLines,
    pub(crate) addresses: Addresses,
    pub(crate) closed: &'shell BTreeSet<Section>,
}

pub(crate) fn facts(
    sighting: &Sighting,
    now: SystemTime,
    (places, addresses, peer_time): (Option<PlaceColumns>, Addresses, Option<&PeerTime>),
) -> Vec<FactRow> {
    let row = |fact: Fact, value: Option<String>, source: Option<Evidence>| {
        value.map(|known| FactRow {
            fact,
            value: known,
            source,
        })
    };
    let looked = |source: Option<Source>| source.map(Evidence::Looked);
    let traffic = sighting.traffic;
    let zoned =
        peer_time.filter(|_| places.is_some_and(|columns| columns.is_shown(PlaceColumn::Zone)));
    let city = sighting
        .place
        .as_ref()
        .zip(places)
        .and_then(|(place, columns)| wording::city_and_region(&place.within(columns)));
    [
        row(
            Fact::Country,
            sighting
                .country
                .as_ref()
                .map(|country| country.shown_name().to_owned()),
            looked(sighting.country_source),
        ),
        row(Fact::City, city, looked(sighting.place_source)),
        row(
            Fact::Zone,
            zoned.map(|known| text::shown(known.zone.value.as_str())),
            zoned.map(|known| Evidence::Looked(known.zone.source)),
        ),
        row(
            Fact::LocalTime,
            zoned.and_then(|known| known.time).map(text::local_time),
            None,
        ),
        row(
            Fact::Network,
            sighting.network.as_ref().map(wording::network),
            looked(sighting.network_source),
        ),
        row(
            Fact::Organization,
            sighting.organization.as_deref().map(text::shown),
            looked(sighting.organization_source),
        ),
        row(
            Fact::Type,
            Some(wording::ip_type(sighting.classification.ip_type()).to_owned()),
            looked(sighting.classification_source),
        ),
        row(
            Fact::Version,
            Some(wording::version(sighting.address).to_owned()),
            Some(Evidence::IpHeader),
        ),
        row(
            Fact::Hostname,
            sighting
                .hostname
                .as_ref()
                .map(|hostname| wording::hostname(hostname.name(), addresses)),
            looked(sighting.hostname_source),
        ),
        row(
            Fact::Port,
            traffic.map(|known| wording::port(known.remote_ports)),
            Some(Evidence::UdpHeader),
        ),
        row(
            Fact::Hops,
            traffic.and_then(|known| known.hops).map(wording::hops),
            Some(Evidence::HopLimit),
        ),
        row(
            Fact::Received,
            traffic.map(|known| text::size(known.received.bytes)),
            None,
        ),
        row(
            Fact::Sent,
            traffic.map(|known| text::size(known.sent.bytes)),
            None,
        ),
        row(
            Fact::LastPacket,
            traffic
                .map(|known| text::age(now.duration_since(known.last_packet).unwrap_or_default())),
            None,
        ),
        row(
            Fact::Stayed,
            sighting.session.map(|session| text::stay(session.stayed)),
            None,
        ),
        row(
            Fact::SeenBefore,
            sighting.seen_before.map(|times| match times {
                0 => wording::NEVER.to_owned(),
                _ => wording::times(times),
            }),
            None,
        ),
    ]
    .into_iter()
    .flatten()
    .collect()
}

pub(crate) fn remembered(history: &PeerHistory) -> Vec<FactRow> {
    let summary = history.summary;
    [
        (Fact::Sniffs, wording::sniffs(summary.seen.all_time)),
        (Fact::PastDay, wording::sniffs(summary.seen.day)),
        (Fact::PastWeek, wording::sniffs(summary.seen.week)),
        (Fact::PastMonth, wording::sniffs(summary.seen.month)),
        (Fact::PastYear, wording::sniffs(summary.seen.year)),
        (Fact::FirstSeen, text::date_time(summary.first_seen)),
        (Fact::LastSeen, text::date_time(summary.last_seen)),
    ]
    .into_iter()
    .map(|(fact, value)| FactRow {
        fact,
        value,
        source: None,
    })
    .collect()
}

pub(crate) fn details(
    shown: &Shown<'_>,
    chart: Option<Chart>,
    (tokens, inks): (Tokens, Inks),
    context: &Context<'_, Shell>,
) -> Div {
    let address = wording::address(shown.address, shown.addresses);
    let copied = address.clone();
    let copy_text = shown.address.to_string();
    let menu_address = shown.address;
    let rows = shown.sighting.map_or_else(Vec::new, |sighting| {
        facts(
            sighting,
            shown.now,
            (shown.places, shown.addresses, shown.peer_time.as_ref()),
        )
    });
    let mut plot = chart.map(|drawn| sparkline::peer_chart(drawn, (tokens, inks), context));
    let sections: Vec<Div> = [Section::Location, Section::Network, Section::Traffic]
        .into_iter()
        .filter_map(|section| {
            let first = (section == Section::Traffic)
                .then(|| plot.take())
                .flatten()
                .map(IntoElement::into_any_element);
            let members: Vec<AnyElement> = first
                .into_iter()
                .chain(
                    rows.iter()
                        .filter(|row| row.fact.section() == section)
                        .map(|row| {
                            let flag = shown
                                .sighting
                                .and_then(|sighting| sighting.country.as_ref())
                                .filter(|_| row.fact == Fact::Country)
                                .map(|country| {
                                    flags::mark(Flag::of(&country.code), shown.scale, tokens)
                                });
                            fact(row, (flag, shown.sources), tokens, context)
                        }),
                )
                .collect();
            (!members.is_empty()).then(|| block(section, members, (shown, tokens), context))
        })
        .collect();
    let header = div()
        .flex()
        .flex_none()
        .items_center()
        .gap(px(tokens::GAP))
        .h(px(tokens::HEADER_HEIGHT))
        .pl(px(tokens::HEADER_INSET))
        .pr(px(tokens::GAP))
        .border_b_1()
        .border_color(tokens.rule)
        .child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .font_family(tokens.mono)
                .font_weight(FontWeight::MEDIUM)
                .debug_selector(|| format!("Header {copied}"))
                .child(address),
        )
        .child(
            parts::button(wording::COPY_ADDRESS, tokens).on_click(context.listener(
                move |_, _, _, shell_context| {
                    shell_context.write_to_clipboard(ClipboardItem::new_string(copy_text.clone()));
                },
            )),
        )
        .child(
            parts::icon_button(
                wording::MORE_ACTIONS,
                Icon::More,
                tokens::icon_side(shown.scale),
                tokens,
            )
            .on_click(context.listener(
                move |shell, event: &ClickEvent, window, shell_context| {
                    shell.open_menu(menu_address, event.position(), window, shell_context);
                },
            )),
        )
        .child(
            parts::icon_button(
                wording::CLOSE_DETAILS,
                Icon::WindowClose,
                tokens::icon_side(shown.scale),
                tokens,
            )
            .on_click(context.listener(|shell, _, window, shell_context| {
                shell.close_details(window, shell_context);
            })),
        );
    div()
        .flex()
        .flex_col()
        .flex_none()
        .map(|pane| match shown.placement {
            Details::Right => pane.w(px(tokens::DETAILS_WIDTH)).h_full(),
            Details::Below => pane.w_full().h(px(tokens::DETAILS_HEIGHT)),
        })
        .bg(tokens.background)
        .border_1()
        .border_color(tokens.rule)
        .child(header)
        .child(
            div()
                .id("details-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .when(!shown.is_in_capture, |away| {
                    away.child(
                        div()
                            .debug_selector(|| wording::NOT_IN_THE_CAPTURE.to_owned())
                            .p(px(tokens::HEADER_INSET))
                            .border_b_1()
                            .border_color(tokens.rule)
                            .text_color(tokens.muted)
                            .child(wording::NOT_IN_THE_CAPTURE),
                    )
                })
                .children(sections)
                .child(block(
                    Section::Notes,
                    notes(shown, tokens, context),
                    (shown, tokens),
                    context,
                ))
                .children(shown.history.map(|history| {
                    let facts = remembered(history)
                        .iter()
                        .map(|row| fact(row, (None, shown.sources), tokens, context))
                        .collect();
                    block(Section::History, facts, (shown, tokens), context)
                })),
        )
}

fn block(
    section: Section,
    rows: Vec<AnyElement>,
    (shown, tokens): (&Shown<'_>, Tokens),
    context: &Context<'_, Shell>,
) -> Div {
    let name = wording::section(section);
    let is_open = !shown.closed.contains(&section);
    let chevron = if is_open {
        Icon::ChevronDown
    } else {
        Icon::ChevronRight
    };
    div()
        .flex()
        .flex_col()
        .when(is_open, |open| open.pb(px(tokens::GAP)))
        .border_b_1()
        .border_color(tokens.rule)
        .child(
            div()
                .id(SharedString::from(format!(
                    "details-section-{}",
                    section.word()
                )))
                .debug_selector(|| format!("Section {name}"))
                .role(Role::Button)
                .aria_label(name)
                .aria_expanded(is_open)
                .tab_index(0)
                .flex()
                .items_center()
                .h(px(tokens::ITEM_HEIGHT))
                .px(px(tokens::HEADER_INSET))
                .cursor_pointer()
                .font_weight(FontWeight::MEDIUM)
                .hover(move |style| style.bg(tokens.hover))
                .focus_visible(move |style| style.bg(tokens.selected))
                .child(div().flex_1().child(name))
                .child(chevron.draw(tokens.faint, tokens::small_icon_side(shown.scale)))
                .on_click(context.listener(move |shell, _, _, shell_context| {
                    shell.toggle_section(section, shell_context);
                })),
        )
        .when(is_open, |open| open.children(rows))
}

fn fact(
    row: &FactRow,
    (flag, sources): (Option<AnyElement>, SourceLines),
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> AnyElement {
    let name = wording::fact(row.fact);
    let shown_fact = row.fact;
    let value = row.value.clone();
    let selector = format!("Details {name}: {value}");
    let source = row
        .source
        .filter(|_| sources == SourceLines::Shown)
        .map(wording::evidence);
    div()
        .flex()
        .gap(px(tokens::HEADER_INSET))
        .px(px(tokens::HEADER_INSET))
        .py(px(tokens::FACT_INSET))
        .on_mouse_down(
            MouseButton::Right,
            context.listener(
                move |shell, event: &MouseDownEvent, window, shell_context| {
                    shell.open_fact_menu(shown_fact, event.position, window, shell_context);
                },
            ),
        )
        .child(
            div()
                .flex_none()
                .w(px(FACT_NAME_WIDTH))
                .text_color(tokens.muted)
                .child(name),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(tokens::GAP))
                        .children(flag)
                        .child(
                            div()
                                .debug_selector(|| selector)
                                .when(row.fact.is_figures(), |figures| {
                                    figures
                                        .font_family(tokens.mono)
                                        .text_size(px(tokens::FIGURES_SIZE))
                                })
                                .child(value),
                        ),
                )
                .children(source.map(|text| {
                    let source_selector = format!("Source {name}: {text}");
                    div()
                        .debug_selector(|| source_selector)
                        .text_size(px(SOURCE_SIZE))
                        .text_color(tokens.faint)
                        .child(text)
                })),
        )
        .into_any_element()
}

fn notes(shown: &Shown<'_>, tokens: Tokens, context: &Context<'_, Shell>) -> Vec<AnyElement> {
    let notebook = match &shown.notebook {
        Ok(notebook) => *notebook,
        Err(problem) => {
            let text = wording::notebook_problem(problem);
            let selector = text.clone();
            return vec![
                div()
                    .debug_selector(|| selector)
                    .px(px(tokens::HEADER_INSET))
                    .text_color(tokens.muted)
                    .child(text)
                    .into_any_element(),
            ];
        }
    };
    let field = |input: AnyElement, name: &'static str| {
        div()
            .debug_selector(|| format!("Field {name}"))
            .mx(px(tokens::HEADER_INSET))
            .mt(px(tokens::FACT_INSET))
            .border_1()
            .border_color(tokens.rule)
            .child(input)
            .into_any_element()
    };
    let line = |input: &Entity<InputState>, name: &'static str| {
        field(
            Input::new(input)
                .aria_label(name)
                .appearance(false)
                .into_any_element(),
            name,
        )
    };
    let toggles = shown.lists.iter().zip(0..).map(|(list, place)| {
        let name = list.name.text();
        let is_on = shown.peers.iter().all(|peer| {
            notebook
                .lists
                .get(peer)
                .is_some_and(|lists| lists.contains(name))
        });
        list_toggle(
            (name, list.color, place),
            is_on,
            tokens::small_icon_side(shown.scale),
            tokens,
            context,
        )
    });
    vec![
        line(&shown.fields.label, wording::LABEL),
        field(
            div()
                .on_action(|_: &Enter, _, _| {})
                .child(
                    Textarea::new(&shown.fields.note)
                        .aria_label(wording::NOTE)
                        .appearance(false),
                )
                .into_any_element(),
            wording::NOTE,
        ),
        div()
            .flex()
            .flex_wrap()
            .gap(px(tokens::FACT_INSET))
            .px(px(tokens::HEADER_INSET))
            .pt(px(tokens::GAP))
            .children(toggles)
            .into_any_element(),
        line(&shown.fields.new_list, wording::NEW_LIST),
    ]
}

fn list_toggle(
    (name, color, place): (&str, ListColor, usize),
    is_on: bool,
    icon_side: f32,
    tokens: Tokens,
    context: &Context<'_, Shell>,
) -> Stateful<Div> {
    let shown = text::shown(name);
    let list = name.to_owned();
    let selector = format!("List {shown}");
    div()
        .id(("details-list", place))
        .debug_selector(|| selector)
        .role(Role::CheckBox)
        .aria_label(shown.clone())
        .aria_toggled(if is_on { Toggled::True } else { Toggled::False })
        .tab_index(0)
        .flex()
        .items_center()
        .gap(px(tokens::FACT_INSET))
        .h(px(tokens::ITEM_HEIGHT))
        .px(px(tokens::GAP))
        .cursor_pointer()
        .text_color(if is_on { tokens.text } else { tokens.muted })
        .when(is_on, |item| item.bg(tokens.selected))
        .when(!is_on, |item| {
            item.hover(move |style| style.bg(tokens.hover))
        })
        .focus_visible(move |style| style.bg(tokens.selected))
        .child(if is_on {
            let mark_selector = format!("Details {name} {}", color.word());
            Icon::List
                .draw(tokens.list(color), icon_side)
                .debug_selector(|| mark_selector)
        } else {
            Icon::List.draw(tokens.faint, icon_side)
        })
        .child(shown)
        .on_click(context.listener(move |shell, _, _, shell_context| {
            shell.toggle_list(&list, shell_context);
        }))
}
