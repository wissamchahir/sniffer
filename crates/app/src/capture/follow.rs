use std::io::{BufRead, Write};
use std::ops::ControlFlow;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use sniffer_engine::adapter::Choice;
use sniffer_engine::alerts::Alert;
use sniffer_engine::capture::STATISTICS_INTERVAL;
use sniffer_engine::devices::DeviceChoice;
use sniffer_engine::export;
use sniffer_engine::recorder::Recording;
use sniffer_engine::sniffer::{Need, Sniffer};
use sniffer_engine::watch::{NEW_PEER_WAIT, Revision, View, Watcher};

use super::screen::Screen;
use super::stopped;
use crate::command::{CommandFailure, Format, Host, Shortfall, deadline_at, rendered};
use crate::export::Save;
use crate::json::Json;
use crate::sightings::{self, ColumnSet, Layout, Places, WatchTable};
use crate::{display, toast, waiting, wording};

pub(super) enum Typed {
    Pause,
    Resume,
    Note(String),
}

pub(crate) struct Recorded<'recording> {
    pub(crate) path: &'recording str,
    pub(crate) recording: &'recording Recording,
}

#[derive(Default)]
pub(crate) struct Frames<'save> {
    pub(crate) format: Format,
    pub(crate) columns: ColumnSet,
    pub(crate) save: Option<&'save Save>,
}

#[derive(Clone, Copy)]
pub(crate) struct Following<'run> {
    pub(crate) sniffer: &'run Sniffer,
    pub(crate) host: &'run Host<'run>,
    pub(crate) frames: &'run Frames<'run>,
    pub(crate) recorded: Option<&'run Recorded<'run>>,
}

pub(super) struct Shown {
    pub(super) revision: Revision,
    pub(super) at: Instant,
    pub(super) peer_count: usize,
}

impl Shown {
    const fn has_new_peers(&self, peer_count: usize) -> bool {
        peer_count > self.peer_count
    }

    const fn interval(&self, peer_count: usize) -> Duration {
        if self.has_new_peers(peer_count) {
            NEW_PEER_WAIT
        } else {
            STATISTICS_INTERVAL
        }
    }
}

#[derive(Clone, Copy)]
struct Limit {
    deadline: Instant,
    duration: Duration,
}

struct Run<'run> {
    following: Following<'run>,
    typed: Receiver<Typed>,
    limit: Option<Limit>,
    watcher: Watcher,
    screen: Screen,
    shown: Option<Shown>,
    has_ended: bool,
    has_heard_change: bool,
}

impl Run<'_> {
    fn until_done(&mut self, output: &mut dyn Write) -> Result<(), CommandFailure> {
        loop {
            if self.step(output)?.is_break() {
                return Ok(());
            }
        }
    }

    fn step(&mut self, output: &mut dyn Write) -> Result<ControlFlow<()>, CommandFailure> {
        let Following {
            sniffer, recorded, ..
        } = self.following;
        self.show_when_due(output)?;
        stopped(sniffer)?;
        if self.has_ended {
            return Err(self.ended());
        }
        obey(sniffer, &self.typed, recorded);
        let until_deadline = self.limit.map(|present_limit| {
            present_limit
                .deadline
                .saturating_duration_since(sniffer.now().instant)
        });
        if until_deadline.is_some_and(|left| left.is_zero()) {
            self.reach_deadline(output)?;
            return Ok(ControlFlow::Break(()));
        }
        Ok(self.wait(until_deadline))
    }

    fn write_frame(&mut self, output: &mut dyn Write) -> Result<Revision, CommandFailure> {
        show(
            self.following,
            &mut self.watcher,
            &mut self.screen,
            output,
            self.shown
                .as_ref()
                .map(|present_shown| present_shown.revision),
        )
    }

    fn show_when_due(&mut self, output: &mut dyn Write) -> Result<(), CommandFailure> {
        let sniffer = self.following.sniffer;
        let now = sniffer.now().instant;
        let peer_count = sniffer.peer_count();
        let is_due = self.until_next_frame(now, peer_count).is_zero();
        if !(is_due || self.has_ended || sniffer.died().is_some()) {
            return Ok(());
        }
        let at = if is_due {
            due_at(self.shown.as_ref(), now, peer_count)
        } else {
            now
        };
        let revision = self.write_frame(output)?;
        self.shown = Some(Shown {
            revision,
            at,
            peer_count,
        });
        self.has_heard_change = false;
        Ok(())
    }

    fn until_next_frame(&self, now: Instant, peer_count: usize) -> Duration {
        let is_still = !self.has_heard_change
            && peer_count == 0
            && self.following.recorded.is_none()
            && self
                .shown
                .as_ref()
                .is_some_and(|present_shown| present_shown.peer_count == 0);
        if is_still {
            Duration::MAX
        } else {
            until_frame(self.shown.as_ref(), now, peer_count)
        }
    }

    fn ended(&self) -> CommandFailure {
        CommandFailure::Reported(Shortfall::ended(&self.following.sniffer.capture()))
    }

    fn reach_deadline(&mut self, output: &mut dyn Write) -> Result<(), CommandFailure> {
        self.has_ended = self.following.sniffer.capture().has_ended();
        if self
            .limit
            .is_some_and(|present_limit| present_limit.duration.is_zero())
            && !self.has_ended
        {
            return Ok(());
        }
        self.write_frame(output)?;
        if self.has_ended {
            return Err(self.ended());
        }
        Ok(())
    }

    fn wait(&mut self, until_deadline: Option<Duration>) -> ControlFlow<()> {
        let Following { sniffer, host, .. } = self.following;
        let until_next_frame = self.until_next_frame(sniffer.now().instant, sniffer.peer_count());
        let wait = until_deadline.map_or(until_next_frame, |left| until_next_frame.min(left));
        if sniffer.has_changed_within(wait) {
            self.has_heard_change = true;
        }
        if (host.is_interrupted)() {
            return ControlFlow::Break(());
        }
        self.has_ended = sniffer.capture().has_ended();
        ControlFlow::Continue(())
    }
}

pub(super) fn typed_lines(
    typed: Box<dyn BufRead + Send>,
    wake: impl Fn() + Send + 'static,
) -> Receiver<Typed> {
    let (sender, lines) = mpsc::channel();
    thread::spawn(move || {
        for bytes in typed.split(b'\n').map_while(Result::ok) {
            let line =
                String::from_utf8_lossy(bytes.strip_suffix(b"\r").unwrap_or(&bytes)).into_owned();
            let command = match line.trim() {
                "pause" => Typed::Pause,
                "resume" => Typed::Resume,
                _ => Typed::Note(line),
            };
            if sender.send(command).is_err() {
                break;
            }
            wake();
        }
    });
    lines
}

pub(super) fn show(
    following: Following<'_>,
    watcher: &mut Watcher,
    screen: &mut Screen,
    output: &mut dyn Write,
    shown: Option<Revision>,
) -> Result<Revision, CommandFailure> {
    let Following {
        sniffer,
        host,
        frames,
        recorded,
    } = following;
    waiting::ready(sniffer, host, &[Need::Settled(None)])?;
    let view = watcher.look(
        sniffer,
        recorded.map(|present_recorded| present_recorded.recording),
    );
    if let Some(failure) = view
        .recording
        .as_ref()
        .and_then(|recording| recording.progress.failure.as_ref())
    {
        return Err(CommandFailure::Unable(wording::recording_failure(failure)));
    }
    if shown == Some(view.revision) {
        return Ok(view.revision);
    }
    let refusals = notified(host, &view.alerts);
    let width = match frames.format {
        Format::Text => (host.terminal)(),
        Format::Json => None,
    };
    let table = WatchTable {
        columns: frames.columns,
        width,
        shown: &screen.shown,
        places: Places::of(sniffer),
    };
    let frame = rendered(
        frames.format,
        || text_frame(&view, &refusals, recorded, table),
        || json_frame(&view),
    );
    if let Some(save) = frames.save {
        save.save(&view.sightings, view.now)?;
    }
    screen.shown.remember(&view.sightings);
    if width.is_some() {
        screen.draw(output, &frame)?;
    } else {
        screen.append(output, &frame, frames.format)?;
    }
    Ok(view.revision)
}

fn text_frame(
    view: &View,
    refusals: &str,
    recorded: Option<&Recorded<'_>>,
    table: WatchTable<'_>,
) -> String {
    let recording = recorded
        .zip(view.recording.as_ref())
        .map_or_else(String::new, |(present_recorded, recording)| {
            wording::recording_to(present_recorded.path, recording)
        });
    let rendered = sightings::render(
        &view.capture,
        &view.sightings,
        view.now,
        Layout::Watch {
            line: view.line.as_ref(),
            watching: watching(view).as_deref(),
            table,
        },
    );
    let arp_warnings = terminated(view.arp_warnings.iter().map(wording::arp_warning));
    let alerts = terminated(view.alerts.iter().map(wording::alert));
    format!("{rendered}{recording}{arp_warnings}{alerts}{refusals}")
}

fn json_frame(view: &View) -> Json {
    Json::Object(vec![
        ("revision", Json::Number(view.revision.number())),
        ("time", Json::Time(view.now)),
        (
            "capture",
            display::capture_json(&view.capture, view.sightings.rows.len()),
        ),
        (
            "line",
            Json::optional(view.line.as_ref(), display::line_json),
        ),
        (
            "lobby",
            Json::optional(view.sightings.lobby().as_ref(), |lobby| {
                Json::Object(vec![
                    ("since", Json::Time(lobby.since)),
                    ("players", Json::count(lobby.players)),
                    ("no_direct_link", Json::count(lobby.no_direct_link)),
                ])
            }),
        ),
        (
            "peers",
            Json::Written(export::json(&view.sightings, view.now)),
        ),
    ])
}

fn notified(host: &Host<'_>, alerts: &[Alert]) -> String {
    let mut refusals: Vec<String> = Vec::new();
    for notice in toast::notices(alerts) {
        if let Err(refusal) = (host.notify)(&notice) {
            let sentence = wording::notice_refused(&refusal);
            if !refusals.contains(&sentence) {
                refusals.push(sentence);
            }
        }
    }
    terminated(refusals)
}

fn terminated(lines: impl IntoIterator<Item = String>) -> String {
    lines
        .into_iter()
        .flat_map(|line| [line, "\n".to_owned()])
        .collect()
}

fn watching(view: &View) -> Option<String> {
    let chosen = view.capture.device_choice;
    let DeviceChoice::Device(_) = chosen else {
        return None;
    };
    let mut text = wording::watching(chosen, view.maker.as_deref());
    if !view.capture.can_tell_devices_apart {
        text.push('\n');
        text.push_str(wording::NO_HARDWARE_ADDRESS);
    }
    Some(text)
}

pub(crate) fn follow(
    following: Following<'_>,
    choice: Option<&Choice>,
    duration: Option<Duration>,
    output: &mut dyn Write,
) -> Result<(), CommandFailure> {
    let Following { sniffer, host, .. } = following;
    waiting::ready(
        sniffer,
        host,
        &[Need::Started(choice.cloned()), Need::Notebook, Need::Lists],
    )?;
    let has_ended = sniffer.capture().has_ended();
    let doorbell = sniffer.doorbell();
    let typed = typed_lines((host.typed)(), move || doorbell.ring());
    let limit = duration
        .map(|present_duration| {
            deadline_at(sniffer.now().instant, present_duration).map(|deadline| Limit {
                deadline,
                duration: present_duration,
            })
        })
        .transpose()?;
    let mut run = Run {
        following,
        typed,
        limit,
        watcher: Watcher::default(),
        screen: Screen::default(),
        shown: None,
        has_ended,
        has_heard_change: false,
    };
    let outcome = run.until_done(output);
    let closed = run.screen.close(output);
    outcome.and(closed)
}

fn obey(sniffer: &Sniffer, typed: &Receiver<Typed>, recorded: Option<&Recorded<'_>>) {
    for command in typed.try_iter() {
        match command {
            Typed::Pause => {
                drop(sniffer.pause());
            }
            Typed::Resume => {
                drop(sniffer.resume());
            }
            Typed::Note(text) => {
                if let Some(present_recorded) = recorded {
                    let _ignored = present_recorded.recording.note(&text);
                }
            }
        }
    }
}

pub(super) fn due_at(shown: Option<&Shown>, now: Instant, peer_count: usize) -> Instant {
    shown
        .filter(|present_shown| !present_shown.has_new_peers(peer_count))
        .and_then(|present_shown| present_shown.at.checked_add(STATISTICS_INTERVAL))
        .filter(|due| now.saturating_duration_since(*due) < STATISTICS_INTERVAL)
        .unwrap_or(now)
}

pub(super) fn until_frame(shown: Option<&Shown>, now: Instant, peer_count: usize) -> Duration {
    shown.map_or(Duration::ZERO, |present_shown| {
        present_shown
            .interval(peer_count)
            .saturating_sub(now.saturating_duration_since(present_shown.at))
    })
}
