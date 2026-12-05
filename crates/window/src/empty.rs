use crate::assets::Icon;
use crate::engine::{Control, Engine};
use crate::pages::History;
use crate::palette::{Command, System};
use crate::parts;
use crate::peers::Status;
use crate::saved;
use crate::search::Query;
use crate::shell::Shell;
use crate::sidebar::Place;
use crate::tokens::{self, Tokens};
use crate::wording;
use gpui::{AnyElement, App, Context, Div, ElementId, SharedString, div, prelude::*, px};
use sniffer_engine::capturing::{CaptureState, PauseReason, Snapshot, StartRefusal};
use sniffer_engine::devices::Neighbourhood;
use sniffer_engine::sightings::Sighting;
use sniffer_engine::storage::{ListName, Problem};
use sniffer_engine::watch::View;

#[cfg(test)]
mod tests;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Next {
    Run(Command),
    AddFromSession(ListName),
    ClearSearch,
    LookAgain,
    Quit,
}

impl Next {
    fn name(&self) -> SharedString {
        match self {
            Self::Run(command) => wording::command(command).into(),
            Self::AddFromSession(_) => wording::ADD_FROM_SESSION.into(),
            Self::ClearSearch => wording::CLEAR_SEARCH.into(),
            Self::LookAgain => wording::LOOK_AGAIN.into(),
            Self::Quit => wording::MENU_QUIT.into(),
        }
    }

    fn shortcut(&self, app: &App) -> Option<String> {
        match self {
            Self::Run(command) => command.keys()?.shown(app),
            Self::AddFromSession(_) | Self::ClearSearch | Self::LookAgain | Self::Quit => None,
        }
    }

    fn is_main(&self) -> bool {
        *self == Self::Run(Command::Capture(Control::Start))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Empty {
    pub(crate) why: SharedString,
    pub(crate) next: Next,
}

impl Empty {
    pub(crate) fn new(why: impl Into<SharedString>, next: Next) -> Self {
        Self {
            why: why.into(),
            next,
        }
    }

    fn command(why: impl Into<SharedString>, command: Command) -> Self {
        Self::new(why, Next::Run(command))
    }
}

pub(crate) struct Facts<'shell> {
    pub(crate) place: &'shell Place,
    pub(crate) engine: &'shell Engine,
    pub(crate) query: &'shell Query,
    pub(crate) history: Option<&'shell History>,
    pub(crate) devices: &'shell Neighbourhood,
}

impl Facts<'_> {
    pub(crate) fn empty(&self) -> Option<Empty> {
        if *self.place == Place::Settings {
            return None;
        }
        if let Some(reason) = self.engine.unstarted() {
            return Some(Empty::new(wording::unstarted(reason), Next::Quit));
        }
        let hidden = Command::Show(Place::Hidden);
        let services = Command::Show(Place::Services);
        let everyone = Command::Show(Place::Everyone);
        match self.place {
            Place::Everyone => self.session(|view| {
                let has_hidden = view.sightings.rows.iter().any(Sighting::is_hidden);
                let shown = if has_hidden { hidden } else { services };
                Empty::command(wording::ALL_ELSEWHERE, shown)
            }),
            Place::Joined => self.sorted(wording::NONE_JOINED),
            Place::Left => self.sorted(wording::NONE_LEFT),
            Place::NoDirectLink => self.sorted(wording::NONE_WITHOUT_DIRECT_LINK),
            Place::Services => self.sorted(wording::NO_SERVICES),
            Place::Hidden => self.session(|_| Empty::command(wording::NONE_HIDDEN, everyone)),
            Place::AllSaved => Some(self.saved(None)),
            Place::List(name) => Some(self.saved(Some(name))),
            Place::History => self.history(),
            Place::Devices => self.devices(),
            Place::Settings => None,
        }
    }

    fn session(&self, elsewhere: impl FnOnce(&View) -> Empty) -> Option<Empty> {
        let view = self.engine.view()?;
        let sightings = &view.sightings;
        let mut held = sightings
            .rows
            .iter()
            .filter(|row| self.place.holds(row, Status::of(row, sightings)))
            .peekable();
        if held.peek().is_none() {
            return Some(if sightings.rows.is_empty() {
                capture(&view.capture)
            } else {
                elsewhere(view)
            });
        }
        let notebook = self.engine.notebook().ok();
        let is_found = held.any(|row| self.query.matches(row.address, Some(row), notebook));
        Some(if is_found {
            Empty::command(wording::NO_FILTER_MATCH, Command::ClearFilters)
        } else {
            missed(self.query)
        })
    }

    fn sorted(&self, none: &'static str) -> Option<Empty> {
        self.session(|view| {
            let why = if view.sightings.is_measured() {
                none
            } else {
                wording::UNSORTED
            };
            Empty::command(why, Command::Show(Place::Everyone))
        })
    }

    fn saved(&self, list: Option<&str>) -> Empty {
        let notebook = match self.engine.notebook() {
            Ok(notebook) => notebook,
            Err(problem) => return unopened(&problem),
        };
        if saved::count(notebook, list) > 0 {
            return missed(self.query);
        }
        let Some(name) = list else {
            return Empty::command(wording::NO_ONE_SAVED, Command::Show(Place::Everyone));
        };
        let has_people = self.engine.view().is_some_and(|view| {
            let sightings = &view.sightings;
            sightings
                .rows
                .iter()
                .any(|row| Place::Everyone.holds(row, Status::of(row, sightings)))
        });
        let next = ListName::parse(name)
            .ok()
            .filter(|_| has_people)
            .map_or_else(|| self.onward(), Next::AddFromSession);
        Empty::new(wording::empty_list(name), next)
    }

    fn onward(&self) -> Next {
        let can_start = self
            .engine
            .view()
            .is_some_and(|view| can_start(&view.capture));
        Next::Run(if can_start {
            Command::Capture(Control::Start)
        } else {
            Command::Show(Place::Everyone)
        })
    }

    fn history(&self) -> Option<Empty> {
        if let Err(problem) = self.engine.notebook() {
            return Some(unopened(&problem));
        }
        let history = self.history?;
        Some(if history.met_again().is_empty() {
            Empty::new(wording::NONE_MET_TWICE, self.onward())
        } else {
            missed(self.query)
        })
    }

    pub(crate) fn devices(&self) -> Option<Empty> {
        if !self.devices.neighbours.is_empty() {
            return None;
        }
        let capture = &self.engine.view()?.capture;
        if capture.source.found().is_none() {
            return Some(Empty::command(
                wording::NO_DEVICES_WITHOUT_ADAPTER,
                Command::Source,
            ));
        }
        let why = wording::no_devices(System::CURRENT, &self.devices.problems);
        let next = if can_start(capture) {
            Next::Run(Command::Capture(Control::Start))
        } else {
            Next::LookAgain
        };
        Some(Empty::new(why, next))
    }
}

fn unopened(problem: &Problem) -> Empty {
    Empty::command(
        wording::notebook_problem(problem),
        Command::Show(Place::Everyone),
    )
}

fn can_start(capture: &Snapshot) -> bool {
    Control::Start.is_offered(capture) && Control::Start.can_act(capture)
}

fn missed(query: &Query) -> Empty {
    Empty::new(wording::no_match(query), Next::ClearSearch)
}

pub(crate) fn capture(capture: &Snapshot) -> Empty {
    match &capture.state {
        CaptureState::Stopped => startable(capture, wording::NO_CAPTURE_RUNNING.into()),
        CaptureState::Failed { reason, .. } => {
            startable(capture, sniffer_wording::capture_stopped(reason).into())
        }
        CaptureState::Capturing { .. } => {
            Empty::command(wording::NO_PEER_YET, Command::CheckCaptureSetup)
        }
        CaptureState::Paused { reason, .. } => paused(*reason),
    }
}

fn paused(reason: PauseReason) -> Empty {
    let resume = Command::Capture(Control::Resume);
    match reason {
        PauseReason::You => Empty::command(wording::CAPTURE_PAUSED, resume),
        PauseReason::Process => Empty::command(wording::PAUSED_WITHOUT_PROGRAM, resume),
        PauseReason::Adapter => Empty::command(wording::PAUSED_WITHOUT_ADAPTER, Command::Source),
    }
}

fn startable(capture: &Snapshot, why: SharedString) -> Empty {
    capture.start_refusal.as_ref().map_or_else(
        || Empty::command(why, Command::Capture(Control::Start)),
        refused,
    )
}

fn refused(refusal: &StartRefusal) -> Empty {
    let next = match refusal {
        StartRefusal::NoAutomaticAdapter
        | StartRefusal::UnknownAdapter(_)
        | StartRefusal::AdapterWithoutAddress(_) => Command::Source,
        StartRefusal::Stopped
        | StartRefusal::Unchecked
        | StartRefusal::Npcap(_)
        | StartRefusal::Unlisted(_) => Command::CheckCaptureSetup,
    };
    Empty::command(wording::no_capture_can_start(refusal), next)
}

pub(crate) fn view(
    empty: Empty,
    (tokens, icon_side): (Tokens, f32),
    context: &Context<'_, Shell>,
) -> AnyElement {
    let why = empty.why.to_string();
    div()
        .flex()
        .flex_col()
        .flex_1()
        .items_center()
        .justify_center()
        .gap(px(tokens::EMPTY_GAP))
        .p(px(tokens::EMPTY_INSET))
        .text_center()
        .child(div().debug_selector(|| why).child(empty.why))
        .child(button(empty.next, (tokens, icon_side), context))
        .into_any_element()
}

fn button(next: Next, (tokens, icon_side): (Tokens, f32), context: &Context<'_, Shell>) -> Div {
    let name = next.name();
    let shortcut = next.shortcut(context);
    let selector = format!("Action {name}");
    let is_main = next.is_main();
    let id = ElementId::Name("empty-next".into());
    let frame = if is_main {
        parts::solid_frame(id, name.clone(), tokens)
    } else {
        parts::outlined_frame(id, name.clone(), tokens)
    };
    let mark = is_main.then(|| {
        let marked = format!("Mark {name}");
        div()
            .debug_selector(|| marked)
            .child(Icon::Play.draw(tokens.on_solid, icon_side))
    });
    let key = shortcut.map(|written| {
        let keyed = format!("Key {name} {written}");
        div()
            .debug_selector(|| keyed)
            .font_family(tokens.mono)
            .text_size(px(tokens::FIGURES_SIZE))
            .when(!is_main, |quiet| quiet.text_color(tokens.muted))
            .child(written)
    });
    div().debug_selector(|| selector).child(
        frame
            .gap(px(tokens::GAP))
            .children(mark)
            .child(name)
            .children(key)
            .on_click(context.listener(move |shell, _, window, shell_context| {
                shell.take_next_step(next.clone(), window, shell_context);
            })),
    )
}
