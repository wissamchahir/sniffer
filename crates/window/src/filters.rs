use crate::assets::Icon;
use crate::flags::{self, Flag};
use crate::menu::Room;
use crate::parts;
use crate::peers::Status;
use crate::picker;
use crate::search::Query;
use crate::shell::Shell;
use crate::sidebar::Place;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{
    AnyElement, Context, Div, ElementId, Entity, FontWeight, Role, Stateful, Toggled, div,
    prelude::*, px,
};
use gpui_component::input::{Input, InputState};
use sniffer_engine::sightings::{Sighting, Sightings};
use sniffer_engine::storage::NotebookFile;
use std::collections::{BTreeMap, BTreeSet};
use strum::VariantArray;

#[cfg(test)]
mod tests;

const FIELDS_WIDTH: f32 = 240.0;
const VALUES_WIDTH: f32 = 320.0;
const CHIP_HEIGHT: f32 = 24.0;
const CHIP_INSET: f32 = 8.0;
const CHIPS_GAP: f32 = 6.0;
const COUNT_SIZE: f32 = 11.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, VariantArray)]
pub(crate) enum Field {
    Country,
    Network,
    Type,
    Version,
    Port,
    List,
    Seen,
}

impl Field {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Country => "country",
            Self::Network => "network",
            Self::Type => "type",
            Self::Version => "version",
            Self::Port => "port",
            Self::List => "list",
            Self::Seen => "seen",
        }
    }

    pub(crate) fn values(
        self,
        sighting: &Sighting,
        notebook: Option<&NotebookFile>,
    ) -> Vec<String> {
        match self {
            Self::Country => vec![sighting.country.as_ref().map_or_else(
                || wording::UNKNOWN.to_owned(),
                |country| country.name().unwrap_or(&country.code).to_owned(),
            )],
            Self::Network => vec![
                sighting
                    .network
                    .as_ref()
                    .map_or_else(|| wording::UNKNOWN.to_owned(), wording::network),
            ],
            Self::Type => vec![wording::ip_type(sighting.classification.ip_type()).to_owned()],
            Self::Version => vec![wording::version(sighting.address).to_owned()],
            Self::Port => sighting.traffic.as_ref().map_or_else(Vec::new, |traffic| {
                let ports: BTreeSet<u16> = traffic.remote_ports.all().collect();
                ports.into_iter().map(|port| port.to_string()).collect()
            }),
            Self::List => {
                let lists: Vec<String> = notebook
                    .and_then(|known| known.lists.get(&sighting.address))
                    .map_or_else(Vec::new, |names| names.iter().cloned().collect());
                if lists.is_empty() {
                    vec![wording::NO_LIST.to_owned()]
                } else {
                    lists
                }
            }
            Self::Seen => sighting
                .seen_before
                .map(|times| wording::seen(times > 0).to_owned())
                .into_iter()
                .collect(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Filters(BTreeMap<Field, BTreeSet<String>>);

impl Filters {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn passes(&self, sighting: &Sighting, notebook: Option<&NotebookFile>) -> bool {
        self.0.iter().all(|(field, wanted)| {
            field
                .values(sighting, notebook)
                .iter()
                .any(|value| wanted.contains(value))
        })
    }

    pub(crate) fn toggle(&mut self, field: Field, value: String) {
        let wanted = self.0.entry(field).or_default();
        if !wanted.remove(&value) {
            wanted.insert(value);
        }
        if wanted.is_empty() {
            self.0.remove(&field);
        }
    }

    pub(crate) fn show_only(&mut self, field: Field, value: String) {
        self.0.insert(field, BTreeSet::from([value]));
    }

    pub(crate) fn clear_field(&mut self, field: Field) {
        self.0.remove(&field);
    }

    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }

    pub(crate) fn chosen(&self, field: Field) -> impl Iterator<Item = &String> {
        self.0.get(&field).into_iter().flatten()
    }

    fn count(&self, field: Field) -> usize {
        self.0.get(&field).map_or(0, BTreeSet::len)
    }

    fn has(&self, field: Field, value: &str) -> bool {
        self.0
            .get(&field)
            .is_some_and(|wanted| wanted.contains(value))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FilterMenu {
    pub(crate) field: Option<Field>,
    pub(crate) highlighted: usize,
}

impl FilterMenu {
    pub(crate) fn at(field: Option<Field>) -> Self {
        Self {
            field,
            highlighted: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Listed {
    Fields(Vec<Field>),
    Values(Field, Vec<(String, usize)>),
}

impl Listed {
    pub(crate) fn of(
        menu: FilterMenu,
        query: &Query,
        counted: impl FnOnce(Field) -> Vec<(String, usize)>,
    ) -> Self {
        let is_match = |text: &str| text.to_lowercase().contains(query.text());
        match menu.field {
            None => Self::Fields(
                Field::VARIANTS
                    .iter()
                    .copied()
                    .filter(|&field| is_match(wording::field(field)))
                    .collect(),
            ),
            Some(field) => Self::Values(
                field,
                counted(field)
                    .into_iter()
                    .filter(|(value, _)| is_match(value))
                    .collect(),
            ),
        }
    }

    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Fields(fields) => fields.len(),
            Self::Values(_, values) => values.len(),
        }
    }
}

pub(crate) fn counts(
    field: Field,
    sightings: &Sightings,
    place: &Place,
    notebook: Option<&NotebookFile>,
    filters: &Filters,
) -> Vec<(String, usize)> {
    let mut counted: BTreeMap<String, usize> = BTreeMap::new();
    for sighting in sightings
        .rows
        .iter()
        .filter(|sighting| place.holds(sighting, Status::of(sighting, sightings)))
    {
        for value in field.values(sighting, notebook) {
            let count = counted.entry(value).or_default();
            *count = count.saturating_add(1);
        }
    }
    for value in filters.0.get(&field).into_iter().flatten() {
        counted.entry(value.clone()).or_default();
    }
    let mut values: Vec<(String, usize)> = counted.into_iter().collect();
    values.sort_by(|first, second| second.1.cmp(&first.1).then_with(|| first.0.cmp(&second.0)));
    values
}

fn row(id: ElementId, tokens: Tokens) -> Stateful<Div> {
    div()
        .id(id)
        .tab_index(0)
        .flex()
        .items_center()
        .gap(px(tokens::GAP))
        .min_h(px(tokens::ITEM_HEIGHT))
        .px(px(tokens::HEADER_INSET))
        .cursor_pointer()
        .hover(move |style| style.bg(tokens.hover))
        .focus_visible(move |style| style.bg(tokens.selected))
}

fn number(text: String, tokens: Tokens) -> Div {
    div()
        .flex_none()
        .font_family(tokens.mono)
        .text_size(px(COUNT_SIZE))
        .text_color(tokens.faint)
        .child(text)
}

pub(crate) fn panel(
    (menu, offered): (FilterMenu, Listed),
    (filters, typed): (&Filters, &Entity<InputState>),
    room: Room<'_>,
    tokens: Tokens,
    scale: f32,
    context: &Context<'_, Shell>,
) -> Div {
    let is_empty = offered.len() == 0;
    let highlighted = menu.highlighted.min(offered.len().saturating_sub(1));
    let search = div()
        .debug_selector(|| format!("Field {}", wording::SEARCH_FILTERS))
        .flex_none()
        .p(px(tokens::FACT_INSET))
        .border_b_1()
        .border_color(tokens.rule)
        .child(
            Input::new(typed)
                .aria_label(wording::SEARCH_FILTERS)
                .appearance(false)
                .prefix(Icon::Search.draw(tokens.faint, tokens::icon_side(scale))),
        );
    let body = match offered {
        Listed::Fields(fields) => self::fields(
            &fields,
            (filters, highlighted),
            room,
            (tokens, scale),
            context,
        ),
        Listed::Values(field, values) => self::values(
            (field, values),
            (filters, highlighted),
            room,
            (tokens, scale),
            context,
        ),
    };
    div()
        .key_context(picker::CONTEXT)
        .max_h(room.height)
        .flex()
        .flex_col()
        .child(search)
        .child(body)
        .when(is_empty, |panel| {
            panel.child(
                div()
                    .debug_selector(|| wording::NOTHING_MATCHES.to_owned())
                    .px(px(tokens::HEADER_INSET))
                    .py(px(tokens::FACT_INSET))
                    .text_color(tokens.muted)
                    .child(wording::NOTHING_MATCHES),
            )
        })
}

fn named(name: &str, is_highlighted: bool) -> Div {
    let selector = format!("Highlighted {name}");
    div()
        .flex_1()
        .min_w_0()
        .truncate()
        .when(is_highlighted, |chosen| chosen.debug_selector(|| selector))
        .child(name.to_owned())
}

fn fields(
    fields: &[Field],
    (filters, highlighted): (&Filters, usize),
    room: Room<'_>,
    (tokens, scale): (Tokens, f32),
    context: &Context<'_, Shell>,
) -> AnyElement {
    let icon_side = tokens::small_icon_side(scale);
    room.list()
        .w(px(FIELDS_WIDTH))
        .py(px(tokens::FACT_INSET))
        .children(
            fields
                .iter()
                .zip(0_u64..)
                .enumerate()
                .map(|(place, (&field, order))| {
                    let name = wording::field(field);
                    let count = filters.count(field);
                    row(
                        ElementId::NamedInteger("filter-field".into(), order),
                        tokens,
                    )
                    .when(place == highlighted, |chosen| chosen.bg(tokens.selected))
                    .debug_selector(|| format!("Filter {name}"))
                    .role(Role::MenuItem)
                    .aria_label(name)
                    .child(named(name, place == highlighted))
                    .when(count > 0, |chosen| {
                        chosen.child(number(count.to_string(), tokens))
                    })
                    .child(Icon::ChevronRight.draw(tokens.faint, icon_side))
                    .on_click(context.listener(
                        move |shell, _, window, shell_context| {
                            shell.open_filter(Some(field), window, shell_context);
                        },
                    ))
                }),
        )
        .into_any_element()
}

fn values(
    (field, counted): (Field, Vec<(String, usize)>),
    (filters, highlighted): (&Filters, usize),
    room: Room<'_>,
    (tokens, scale): (Tokens, f32),
    context: &Context<'_, Shell>,
) -> AnyElement {
    let icon_side = tokens::icon_side(scale);
    let chevron_side = tokens::small_icon_side(scale);
    let name = wording::field(field);
    let back = row(ElementId::Name("filter-back".into()), tokens)
        .debug_selector(|| format!("back {name}"))
        .role(Role::Button)
        .aria_label(wording::BACK_TO_FILTERS)
        .border_b_1()
        .border_color(tokens.rule)
        .child(Icon::ChevronLeft.draw(tokens.muted, chevron_side))
        .child(div().font_weight(FontWeight::MEDIUM).child(name))
        .on_click(context.listener(move |shell, _, window, shell_context| {
            shell.back_to_filters(field, window, shell_context);
        }));
    let rows =
        counted
            .into_iter()
            .zip(0_u64..)
            .enumerate()
            .map(|(place, ((value, count), order))| {
                let is_on = filters.has(field, &value);
                let selector = format!("{name} {value} {count} {}", wording::switch(is_on));
                let (only, added) = (value.clone(), value.clone());
                let check = div()
                    .id(ElementId::NamedInteger("filter-check".into(), order))
                    .debug_selector(|| format!("Check {name} {value}"))
                    .flex_none()
                    .cursor_pointer()
                    .child(
                        (if is_on {
                            Icon::Checked
                        } else {
                            Icon::Unchecked
                        })
                        .draw(if is_on { tokens.accent } else { tokens.faint }, icon_side),
                    )
                    .on_click(context.listener(move |shell, _, _, shell_context| {
                        shell_context.stop_propagation();
                        shell.toggle_filter(field, added.clone(), shell_context);
                    }));
                row(
                    ElementId::NamedInteger("filter-value".into(), order),
                    tokens,
                )
                .when(place == highlighted, |chosen| chosen.bg(tokens.selected))
                .debug_selector(|| selector)
                .role(Role::CheckBox)
                .aria_label(value.clone())
                .aria_toggled(if is_on { Toggled::True } else { Toggled::False })
                .child(check)
                .when(field == Field::Country, |country| {
                    country.child(flags::mark(Flag::named(&value), scale, tokens))
                })
                .child(named(&value, place == highlighted))
                .child(number(count.to_string(), tokens))
                .on_click(context.listener(move |shell, _, _, shell_context| {
                    shell.show_only_filter(field, only.clone(), shell_context);
                }))
            });
    div()
        .w(px(VALUES_WIDTH))
        .min_h_0()
        .flex()
        .flex_col()
        .child(back.flex_none())
        .child(room.list().py(px(tokens::FACT_INSET)).children(rows))
        .into_any_element()
}

pub(crate) fn chips(
    filters: &Filters,
    tokens: Tokens,
    icon_side: f32,
    context: &Context<'_, Shell>,
) -> Option<Div> {
    if filters.is_empty() {
        return None;
    }
    let chips = filters
        .0
        .iter()
        .zip(0_u64..)
        .map(|((&field, wanted), order)| {
            let name = wording::field(field);
            let text = wording::either(&wanted.iter().map(String::as_str).collect::<Vec<_>>());
            let selector = format!("Chip {name} {text}");
            div()
                .flex()
                .items_center()
                .min_w_0()
                .h(px(CHIP_HEIGHT))
                .bg(tokens.selected)
                .child(
                    div()
                        .id(ElementId::NamedInteger("chip".into(), order))
                        .debug_selector(|| selector)
                        .role(Role::Button)
                        .aria_label(wording::change_filter(name, &text))
                        .tab_index(0)
                        .flex()
                        .min_w_0()
                        .gap(px(CHIPS_GAP))
                        .px(px(CHIP_INSET))
                        .cursor_pointer()
                        .hover(move |style| style.text_color(tokens.accent_text))
                        .child(div().flex_none().text_color(tokens.muted).child(name))
                        .child(div().min_w_0().truncate().child(text))
                        .on_click(context.listener(move |shell, _, window, shell_context| {
                            shell.open_filter(Some(field), window, shell_context);
                        })),
                )
                .child(
                    div()
                        .id(ElementId::NamedInteger("chip-remove".into(), order))
                        .debug_selector(|| format!("Remove {name}"))
                        .role(Role::Button)
                        .aria_label(wording::remove_filter(name))
                        .tab_index(0)
                        .flex()
                        .flex_none()
                        .items_center()
                        .justify_center()
                        .size(px(CHIP_HEIGHT))
                        .cursor_pointer()
                        .hover(move |style| style.bg(tokens.hover))
                        .child(Icon::Close.draw(tokens.muted, icon_side))
                        .on_click(context.listener(move |shell, _, _, shell_context| {
                            shell.clear_filter(Some(field), shell_context);
                        })),
                )
        });
    Some(
        div()
            .flex()
            .flex_none()
            .flex_wrap()
            .items_center()
            .gap(px(CHIPS_GAP))
            .p(px(CHIPS_GAP))
            .border_b_1()
            .border_color(tokens.rule)
            .text_size(px(tokens::HEADING_SIZE))
            .children(chips)
            .child(
                parts::button(wording::CLEAR_FILTERS, tokens).on_click(context.listener(
                    |shell, _, _, shell_context| {
                        shell.clear_filter(None, shell_context);
                    },
                )),
            ),
    )
}
