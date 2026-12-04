mod scroll;

use crate::assets::Icon;
use crate::choices::{Scrollbars, Sidebar, SidebarSide, SidebarText, SidebarWidth};
use crate::hover::{self, Measure};
use crate::keymap::Keys;
use crate::lists::Dragged;
use crate::menu::{self, Entry, Listing, Part};
use crate::notices::Unseen;
use crate::palette::{Command, PageNumber};
use crate::parts;
use crate::peers::{self, Status};
use crate::saved;
use crate::shell::{Area, Shell};
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{
    Animation, AnimationExt as _, AnyElement, ClickEvent, Context, Div, ElementId, Entity,
    FontWeight, Hsla, MouseButton, MouseDownEvent, Pixels, Point, Role, SharedString, Stateful,
    Window, canvas, div, prelude::*, px,
};
use gpui_component::input::{Input, InputState};
pub(crate) use scroll::Scroll;
use sniffer_engine::alerts::AlertSettings;
use sniffer_engine::sightings::{Sighting, Sightings};
use sniffer_engine::storage::{Attention, ListColor, ListName, NotebookFile, SavedList};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use strum::VariantArray;

#[cfg(test)]
mod tests;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    Everyone,
    Joined,
    Left,
    NoDirectLink,
    Services,
    Hidden,
    AllSaved,
    List(SharedString),
    History,
    Devices,
    Settings,
}

impl Place {
    const SESSION: [Self; 6] = [
        Self::Everyone,
        Self::Joined,
        Self::Left,
        Self::NoDirectLink,
        Self::Services,
        Self::Hidden,
    ];
    const BROWSE: [Self; 2] = [Self::History, Self::Devices];

    pub(crate) fn holds(&self, sighting: &Sighting, status: Status) -> bool {
        match self {
            Self::Everyone => sighting.is_shown() && status != Status::Service,
            Self::Joined => sighting.is_shown() && status == Status::Joined,
            Self::Left => sighting.is_shown() && status == Status::Left,
            Self::NoDirectLink => sighting.is_shown() && status == Status::NoDirectLink,
            Self::Services => sighting.is_shown() && status == Status::Service,
            Self::Hidden => sighting.is_hidden(),
            Self::AllSaved | Self::List(_) | Self::History | Self::Devices | Self::Settings => {
                false
            }
        }
    }

    pub(crate) fn in_order(lists: impl IntoIterator<Item = Self>) -> impl Iterator<Item = Self> {
        Self::SESSION
            .into_iter()
            .chain([Self::AllSaved])
            .chain(lists)
            .chain(Self::BROWSE)
            .chain([Self::Settings])
    }

    pub(crate) fn in_session(sighting: &Sighting, status: Status) -> Option<Self> {
        Self::SESSION
            .into_iter()
            .find(|place| place.holds(sighting, status))
    }

    pub(crate) fn is_session(&self) -> bool {
        Self::SESSION.contains(self)
    }

    pub(crate) fn list_name(&self) -> Option<&str> {
        match self {
            Self::List(name) => Some(name.as_ref()),
            Self::Everyone
            | Self::Joined
            | Self::Left
            | Self::NoDirectLink
            | Self::Services
            | Self::Hidden
            | Self::AllSaved
            | Self::History
            | Self::Devices
            | Self::Settings => None,
        }
    }

    pub(crate) fn is_mixed(&self) -> bool {
        matches!(self, Self::Everyone | Self::Hidden)
    }

    pub(crate) fn name(&self) -> SharedString {
        match self {
            Self::Everyone => wording::EVERYONE.into(),
            Self::Joined => wording::JOINED.into(),
            Self::Left => wording::LEFT.into(),
            Self::NoDirectLink => wording::NO_DIRECT_LINK.into(),
            Self::Services => wording::SERVICES.into(),
            Self::Hidden => wording::HIDDEN.into(),
            Self::AllSaved => wording::ALL_SAVED.into(),
            Self::List(name) => name.clone(),
            Self::History => wording::HISTORY.into(),
            Self::Devices => wording::DEVICES.into(),
            Self::Settings => wording::SETTINGS.into(),
        }
    }

    pub(crate) fn commands(&self) -> Vec<Command> {
        let own = match self {
            Self::AllSaved => vec![Command::NewList, Command::Import, Command::Export],
            Self::Devices => vec![Command::Source, Command::CheckCaptureSetup],
            Self::Everyone
            | Self::Joined
            | Self::Left
            | Self::NoDirectLink
            | Self::Services
            | Self::Hidden
            | Self::List(_)
            | Self::History
            | Self::Settings => Vec::new(),
        };
        [Command::Show(self.clone())]
            .into_iter()
            .chain(own)
            .chain([Command::Sidebar(Sidebar::Hidden)])
            .collect()
    }

    fn mark(&self, tokens: Tokens, color: Option<ListColor>) -> (Icon, Hsla) {
        match self {
            Self::Everyone => (Icon::Users, tokens.muted),
            Self::Joined => (Icon::Joined, tokens.accent),
            Self::Left => (Icon::Left, tokens.faint),
            Self::NoDirectLink => (Icon::Unlinked, tokens.unlinked),
            Self::Services => (Icon::Service, tokens.faint),
            Self::Hidden => (Icon::EyeOff, tokens.faint),
            Self::AllSaved => (Icon::Notebook, tokens.muted),
            Self::List(_) => (
                Icon::List,
                color.map_or(tokens.muted, |shown| tokens.list(shown)),
            ),
            Self::History => (Icon::History, tokens.muted),
            Self::Devices => (Icon::Devices, tokens.muted),
            Self::Settings => (Icon::Gear, tokens.muted),
        }
    }
}

pub(crate) struct Renaming {
    pub(crate) list: ListName,
    pub(crate) field: Entity<InputState>,
    pub(crate) refusal: Option<SharedString>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MovedList(ListName);

impl MovedList {
    pub(crate) const fn list(&self) -> &ListName {
        &self.0
    }
}

pub(crate) struct Moving {
    name: SharedString,
    tokens: Tokens,
}

impl Render for Moving {
    fn render(&mut self, _: &mut Window, _: &mut Context<'_, Self>) -> impl IntoElement {
        let tokens = self.tokens;
        let selector = format!("Moving {}", self.name);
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
            .child(self.name.clone())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, VariantArray)]
pub(crate) enum Group {
    Session,
    Saved,
    Browse,
}

impl Group {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Saved => "saved",
            Self::Browse => "browse",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Session => wording::SESSION,
            Self::Saved => wording::SAVED,
            Self::Browse => wording::BROWSE,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Folding {
    pub(crate) group: Group,
    pub(crate) count: u64,
}

pub(crate) struct Slide {
    pub(crate) folding: Folding,
    pub(crate) animation: Animation,
}

pub(crate) struct Shown<'shell> {
    pub(crate) chosen: &'shell Place,
    pub(crate) lists_area: &'shell Area,
    pub(crate) hovered: Option<Group>,
    pub(crate) folded: &'shell BTreeSet<Group>,
    pub(crate) width: SidebarWidth,
    pub(crate) can_resize: bool,
    pub(crate) renaming: Option<&'shell Renaming>,
    pub(crate) side: SidebarSide,
    pub(crate) text: SidebarText,
    pub(crate) scroll: &'shell Scroll,
    pub(crate) scrollbars: Scrollbars,
    pub(crate) slide: Option<Slide>,
}

pub(crate) fn sidebar(
    shown: &Shown<'_>,
    (notebook, lists, attention): (
        Option<&NotebookFile>,
        &[SavedList],
        &BTreeMap<String, Attention>,
    ),
    (sightings, unseen, alerts): (Option<&Sightings>, &Unseen, AlertSettings),
    (tokens, icon_side): (Tokens, f32),
    window: &Window,
    context: &Context<'_, Shell>,
) -> Div {
    let session_places = Place::SESSION.into_iter().map(|place| (place, None));
    let saved_places = [(Place::AllSaved, None)]
        .into_iter()
        .chain(lists.iter().map(|list| {
            (
                Place::List(SharedString::from(list.name.text().to_owned())),
                Some(list.color),
            )
        }));
    let browse_places = Place::BROWSE.into_iter().map(|place| (place, None));
    let mut entries = session_places
        .chain(saved_places)
        .chain(browse_places)
        .zip(0_u64..)
        .map(|((place, color), order)| {
            let (icon, hue) = place.mark(tokens, color);
            let mark = (icon, hue, color.map(ListColor::word));
            let count = match &place {
                Place::AllSaved => notebook.map(|known| saved::count(known, None)),
                Place::List(name) => notebook.map(|known| saved::count(known, Some(name))),
                Place::Everyone
                | Place::Joined
                | Place::Left
                | Place::NoDirectLink
                | Place::Services
                | Place::Hidden => sightings.map(|known| peers::count(known, &place)),
                Place::History | Place::Devices | Place::Settings => None,
            };
            let mut held = place
                .list_name()
                .and_then(|name| attention.get(name).copied())
                .unwrap_or_default();
            held.is_unseen |= unseen.is_marked(&place, alerts);
            item(
                (place, order),
                mark,
                (count, held),
                shown,
                (tokens, icon_side),
                window,
                context,
            )
        });
    let session: Vec<_> = entries.by_ref().take(Place::SESSION.len()).collect();
    let saved: Vec<_> = entries
        .by_ref()
        .take(lists.len().saturating_add(1))
        .collect();
    let browse: Vec<_> = entries.collect();
    let (settings_icon, settings_hue) = Place::Settings.mark(tokens, None);
    let settings = (settings_icon, settings_hue, None);
    let is_icons = shown.width == SidebarWidth::Icons;
    let groups = [
        (Group::Session, session),
        (Group::Saved, saved),
        (Group::Browse, browse),
    ]
    .into_iter()
    .map(|(group, rows)| {
        if is_icons {
            return div()
                .flex()
                .flex_col()
                .flex_none()
                .when(group != Group::Session, |later| {
                    later
                        .mt(px(tokens::GAP))
                        .border_t_1()
                        .border_color(tokens.rule)
                })
                .pt(px(tokens::GAP))
                .children(rows);
        }
        let is_folded = shown.folded.contains(&group);
        let is_hovered = shown.hovered == Some(group);
        let mut drawn = heading(
            group,
            (is_folded, is_hovered),
            (tokens, icon_side, shown.text),
            context,
        );
        if group == Group::Saved {
            drawn = drawn
                .child(lists_anchor(shown.lists_area))
                .when(is_hovered, |hovered| {
                    hovered.child(new_list((tokens, icon_side, shown.text), context))
                });
        }
        div()
            .flex()
            .flex_col()
            .flex_none()
            .when(group != Group::Session, |later| later.mt(px(tokens::GAP)))
            .child(drawn)
            .map(|column| {
                match shown
                    .slide
                    .as_ref()
                    .filter(|slide| slide.folding.group == group)
                {
                    Some(slide) => column.child(sliding(rows, slide, is_folded, shown.text)),
                    None if is_folded => column,
                    None => column.children(rows),
                }
            })
    });
    div()
        .flex()
        .flex_col()
        .flex_none()
        .relative()
        .w(px(shown.width.pixels(shown.text)))
        .text_size(px(shown.text.sized(tokens::TEXT_SIZE)))
        .h_full()
        .pb(px(tokens::GAP))
        .child(shown.scroll.area(
            groups,
            (shown.side, shown.scrollbars, tokens),
            shown.text.sized(tokens::ITEM_HEIGHT),
            context,
        ))
        .child(item(
            (Place::Settings, u64::MAX),
            settings,
            (None, Attention::default()),
            shown,
            (tokens, icon_side),
            window,
            context,
        ))
        .when(shown.can_resize, |resizable| {
            resizable.child(edge(shown.side, context))
        })
}

fn sliding(rows: Vec<AnyElement>, slide: &Slide, is_folded: bool, text: SidebarText) -> AnyElement {
    let full: f32 = rows.iter().map(|_| text.sized(tokens::ITEM_HEIGHT)).sum();
    let group = slide.folding.group;
    div()
        .debug_selector(|| format!("sliding {}", group.word()))
        .flex()
        .flex_col()
        .flex_none()
        .overflow_hidden()
        .children(rows)
        .with_animation(
            ElementId::NamedInteger(group.word().into(), slide.folding.count),
            slide.animation.clone(),
            move |column, progress| {
                let open = if is_folded { 1.0 - progress } else { progress };
                column.h(px(full * open))
            },
        )
        .into_any_element()
}

fn edge(side: SidebarSide, context: &Context<'_, Shell>) -> Stateful<Div> {
    div()
        .id("sidebar-edge")
        .debug_selector(|| wording::RESIZE_SIDEBAR.to_owned())
        .role(Role::Splitter)
        .aria_label(wording::RESIZE_SIDEBAR)
        .absolute()
        .top_0()
        .bottom_0()
        .map(|placed| match side {
            SidebarSide::Left => placed.right_0(),
            SidebarSide::Right => placed.left_0(),
        })
        .w(px(tokens::SIDEBAR_EDGE))
        .cursor_col_resize()
        .on_mouse_down(
            MouseButton::Left,
            context.listener(|shell, event: &MouseDownEvent, _, shell_context| {
                shell.grab_sidebar_edge(f32::from(event.position.x), shell_context);
            }),
        )
}

fn heading(
    group: Group,
    (is_folded, is_hovered): (bool, bool),
    (tokens, icon_side, text): (Tokens, f32, SidebarText),
    context: &Context<'_, Shell>,
) -> Stateful<Div> {
    let title = group.name();
    let fold = wording::fold_group(title, is_folded);
    div()
        .id(ElementId::Name(group.word().into()))
        .role(Role::Button)
        .aria_label(SharedString::from(title))
        .aria_expanded(!is_folded)
        .flex()
        .flex_none()
        .items_center()
        .h(px(text.sized(tokens::HEADING_HEIGHT)))
        .pl(px(tokens::HEADING_INSET))
        .pr(px(tokens::GAP))
        .relative()
        .cursor_pointer()
        .text_size(px(text.sized(tokens::HEADING_SIZE)))
        .text_color(tokens.faint)
        .child(
            div()
                .debug_selector(|| title.to_owned())
                .flex_1()
                .child(title),
        )
        .when(is_hovered, |hovered| {
            let icon = if is_folded {
                Icon::ChevronRight
            } else {
                Icon::ChevronDown
            };
            hovered.child(
                parts::named_icon_button(
                    ElementId::Name(SharedString::from(fold.clone())),
                    SharedString::from(fold),
                    icon,
                    (icon_side, tokens),
                )
                .h(px(text.sized(tokens::HEADING_HEIGHT)))
                .w(px(text.sized(tokens::HEADING_HEIGHT)))
                .on_click(context.listener(
                    move |shell, _: &ClickEvent, _, shell_context| {
                        shell_context.stop_propagation();
                        shell.fold_group(group, shell_context);
                    },
                )),
            )
        })
        .on_hover(
            context.listener(move |shell, is_pointed: &bool, _, shell_context| {
                shell.hover_heading(group, *is_pointed, shell_context);
            }),
        )
        .on_click(
            context.listener(move |shell, _: &ClickEvent, _, shell_context| {
                shell.fold_group(group, shell_context);
            }),
        )
}

fn lists_anchor(lists_area: &Area) -> impl IntoElement {
    let tracked = Rc::clone(lists_area);
    canvas(
        move |bounds, _, _| tracked.set(Some(bounds)),
        |_, (), _, _| {},
    )
    .absolute()
    .size_full()
}

fn new_list(
    (tokens, icon_side, text): (Tokens, f32, SidebarText),
    context: &Context<'_, Shell>,
) -> Stateful<Div> {
    parts::icon_button(wording::NEW_LIST, Icon::Plus, icon_side, tokens)
        .h(px(text.sized(tokens::HEADING_HEIGHT)))
        .w(px(text.sized(tokens::HEADING_HEIGHT)))
        .on_click(
            context.listener(|shell, _: &ClickEvent, window, shell_context| {
                shell_context.stop_propagation();
                shell.ask_list_name(window, shell_context);
            }),
        )
}

fn item(
    (place, order): (Place, u64),
    (icon, color, mark_word): (Icon, Hsla, Option<&'static str>),
    (count, held): (Option<usize>, Attention),
    shown: &Shown<'_>,
    (tokens, icon_side): (Tokens, f32),
    window: &Window,
    context: &Context<'_, Shell>,
) -> AnyElement {
    let chosen = shown.chosen;
    let size = shown.text;
    let is_icons = shown.width == SidebarWidth::Icons;
    let renamed = shown.renaming.filter(
        |renaming| matches!(&place, Place::List(text) if text.as_ref() == renaming.list.text()),
    );
    let name = place.name();
    let list = match &place {
        Place::List(text) => ListName::parse(text).ok(),
        Place::Everyone
        | Place::Joined
        | Place::Left
        | Place::NoDirectLink
        | Place::Services
        | Place::Hidden
        | Place::AllSaved
        | Place::History
        | Place::Devices
        | Place::Settings => None,
    };
    let mark_selector = format!("Sidebar {name} {}", mark_word.unwrap_or_default());
    let is_chosen = place == *chosen;
    let selector = name.to_string();
    let counted = count
        .filter(|&people| people > 0 && !is_chosen)
        .map(|people| (people.to_string(), format!("{name} {people}")))
        .filter(|_| !is_icons);
    let is_cut = is_icons || {
        let count_room = counted.as_ref().map_or(0.0, |(text, _)| {
            Measure::of(
                tokens.mono,
                FontWeight::NORMAL,
                size.sized(tokens::COUNT_SIZE),
                0.0,
            )
            .width(text, window)
                + tokens::GAP
        });
        let muted_room = if held.is_muted {
            icon_side + tokens::GAP
        } else {
            0.0
        };
        let unseen_room = if held.is_unseen {
            tokens::UNSEEN_MARK + tokens::GAP
        } else {
            0.0
        };
        let room = shown.width.pixels(size)
            - 4.0 * tokens::GAP
            - icon_side
            - tokens::GAP
            - count_room
            - muted_room
            - unseen_room;
        Measure::of(
            tokens.sans,
            FontWeight::NORMAL,
            size.sized(tokens::TEXT_SIZE),
            room,
        )
        .is_cut(&name, window)
    };
    let refusal = renamed.and_then(|renaming| renaming.refusal.clone());
    let is_renamed = renamed.is_some();
    let row = div()
        .id(ElementId::NamedInteger("place".into(), order))
        .debug_selector(|| selector)
        .role(Role::Button)
        .aria_label(name.clone())
        .aria_selected(is_chosen)
        .tab_index(0)
        .flex()
        .flex_none()
        .items_center()
        .gap(px(size.sized(tokens::GAP)))
        .h(px(size.sized(tokens::ITEM_HEIGHT)))
        .mx(px(size.sized(tokens::GAP)))
        .px(px(size.sized(tokens::GAP)))
        .cursor_pointer()
        .when(is_chosen, |chosen_item| chosen_item.bg(tokens.selected))
        .when(!is_chosen, |other| {
            other.hover(move |style| style.bg(tokens.hover))
        })
        .focus_visible(move |style| style.bg(tokens.selected))
        .when(is_icons, |icon_only| icon_only.px_0().justify_center())
        .when(is_chosen && place != Place::Settings, |anchored| {
            anchored.child(shown.scroll.anchor(size.sized(tokens::ITEM_HEIGHT)))
        })
        .child(icon.draw(color, icon_side).debug_selector(|| mark_selector))
        .when(!is_icons, |named| match renamed {
            Some(renaming) => named.child(
                div()
                    .debug_selector(|| format!("Field {}", wording::LIST_NAME))
                    .flex_1()
                    .min_w_0()
                    .child(
                        Input::new(&renaming.field)
                            .aria_label(wording::LIST_NAME)
                            .appearance(false),
                    ),
            ),
            None => named.child(div().flex_1().min_w_0().truncate().child(name.clone())),
        })
        .when(held.is_muted && !is_icons, |item| {
            let muted_selector = format!("Muted {name}");
            item.child(
                Icon::BellOff
                    .draw(tokens.faint, icon_side)
                    .debug_selector(|| muted_selector),
            )
        })
        .when(held.is_unseen, |item| {
            let unseen_selector = format!("Unseen {name}");
            item.child(
                div()
                    .debug_selector(|| unseen_selector)
                    .flex_none()
                    .when(is_icons, |corner| corner.absolute().top_0().right_0())
                    .size(px(tokens::UNSEEN_MARK))
                    .bg(tokens.accent),
            )
        })
        .when(is_cut, |cut| {
            cut.tooltip(hover::full_text(name.to_string()))
        })
        .children(counted.map(|(text, count_selector)| {
            div()
                .debug_selector(|| count_selector)
                .flex_none()
                .text_color(tokens.faint)
                .font_family(tokens.mono)
                .text_size(px(size.sized(tokens::COUNT_SIZE)))
                .child(text)
        }))
        .on_mouse_down(MouseButton::Right, {
            let pointed = place.clone();
            let arranged = list.clone();
            context.listener(
                move |shell, event: &MouseDownEvent, menu_window, shell_context| match &arranged {
                    Some(pointed_list) => {
                        shell.open_arrange(
                            pointed_list.clone(),
                            event.position,
                            menu_window,
                            shell_context,
                        );
                    }
                    None => {
                        shell.open_place_menu(
                            pointed.clone(),
                            event.position,
                            menu_window,
                            shell_context,
                        );
                    }
                },
            )
        })
        .when_some(list.filter(|_| !is_renamed), |item, target| {
            let onto = target.clone();
            let lifted = MovedList(target.clone());
            item.drag_over::<Dragged>(move |style, _, _, _| style.bg(tokens.selected))
                .drag_over::<MovedList>(move |style, _, _, _| style.bg(tokens.selected))
                .on_drop(
                    context.listener(move |shell, dragged: &Dragged, _, shell_context| {
                        shell.drop_on_list(target.clone(), dragged, shell_context);
                    }),
                )
                .on_drop(
                    context.listener(move |shell, moved: &MovedList, _, shell_context| {
                        shell.move_list_onto(moved.list(), &onto, shell_context);
                    }),
                )
                .on_drag(lifted, move |moved: &MovedList, _, _, application| {
                    application.new(|_| Moving {
                        name: SharedString::from(moved.list().text().to_owned()),
                        tokens,
                    })
                })
        })
        .when(!is_renamed, |item| {
            item.on_click(context.listener(
                move |shell, event: &ClickEvent, click_window, shell_context| match (
                    &place,
                    event.click_count(),
                ) {
                    (Place::List(text), 2) => {
                        if let Ok(renamed_list) = ListName::parse(text) {
                            shell.rename_in_place(renamed_list, click_window, shell_context);
                        }
                    }
                    _ => shell.choose(place.clone(), shell_context),
                },
            ))
        });
    match refusal {
        Some(text) => {
            let refused = format!("Refused {text}");
            div()
                .flex()
                .flex_col()
                .flex_none()
                .child(row)
                .child(
                    div()
                        .debug_selector(|| refused)
                        .mx(px(tokens::GAP))
                        .px(px(tokens::GAP))
                        .text_size(px(size.sized(tokens::COUNT_SIZE)))
                        .text_color(tokens.muted)
                        .child(text),
                )
                .into_any_element()
        }
        None => row.into_any_element(),
    }
}

pub(crate) fn place_menu((place, position): (&Place, Point<Pixels>), lists: &[Place]) -> Listing {
    let own_page = PageNumber::VARIANTS
        .iter()
        .copied()
        .find(|page| page.place(lists.iter().cloned()).as_ref() == Some(place));
    let parts = place
        .commands()
        .into_iter()
        .map(|command| {
            let is_own = command == Command::Show(place.clone());
            let mut entry = Entry::command(command);
            if is_own {
                entry.keys = entry.keys.or_else(|| own_page.map(Keys::Page));
            }
            Part::Entry(entry)
        })
        .collect();
    Listing {
        position,
        width: menu::MENU_WIDTH,
        parts,
    }
}
