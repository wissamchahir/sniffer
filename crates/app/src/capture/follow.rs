use std::io::{BufRead, Write};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use sniffer_engine::adapter::Choice;
use sniffer_engine::alerts::Alert;
use sniffer_engine::capture::STATISTICS_INTERVAL;
use sniffer_engine::export;
use sniffer_engine::lock::Recovered as _;
use sniffer_engine::recorder::Recording;
use sniffer_engine::sniffer::{Need, Sniffer};
use sniffer_engine::watch::{Revision, View, Watcher};
use sniffer_engine::watching::DeviceChoice;

use super::screen::Screen;
use super::stopped;
use crate::command::{CommandFailure, Format, Host, deadline_at, rendered};
use crate::export::Save;
use crate::json::Json;
use crate::sightings::{self, ColumnSet, SightingsLayout, WatchTable};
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
    pub(crate) save: Option<&'save mut Save>,
}

struct Shown {
    revision: Revision,
    at: Instant,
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
            drop(sender.send(command));
            wake();
        }
    });
    lines
}

#[expect(
    clippy::too_many_arguments,
    reason = "a frame needs the engine, the watcher, the screen, the output, the host, the recording and the frame options"
)]
pub(super) fn show(
    sniffer: &Sniffer,
    watcher: &mut Watcher,
    screen: &mut Screen,
    output: &mut dyn Write,
    host: &Host<'_>,
    recorded: Option<&Recorded<'_>>,
    shown: Option<Revision>,
    frames: &Frames<'_>,
) -> Result<Revision, CommandFailure> {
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
    };
    let frame = rendered(
        frames.format,
        || text_frame(&view, &refusals, recorded, table),
        || json_frame(&view),
    );
    if let Some(save) = frames.save.as_deref() {
        save.save(&view.sightings, view.now)?;
    }
    screen.shown.remember(&view.sightings);
    screen.write(output, &frame, frames.format, width.is_some())?;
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
        SightingsLayout::Watch {
            line: view.line.as_ref(),
            watching: watching(view).as_deref(),
            table,
        },
    );
    let arp_warnings: String = view
        .arp_warnings
        .iter()
        .flat_map(|warning| [wording::arp_warning(warning), "\n".to_owned()])
        .collect();
    let alerts: String = view
        .alerts
        .iter()
        .flat_map(|alert| [wording::alert(alert), "\n".to_owned()])
        .collect();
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
            Json::optional(view.sightings.lobby.as_ref(), |lobby| {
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
    let mut text = String::new();
    for sentence in &refusals {
        text.push_str(sentence);
        text.push('\n');
    }
    text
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
    sniffer: &Sniffer,
    choice: Option<&Choice>,
    duration: Option<Duration>,
    output: &mut dyn Write,
    host: &Host<'_>,
    frames: &Frames<'_>,
    recorded: Option<&Recorded<'_>>,
) -> Result<(), CommandFailure> {
    waiting::ready(
        sniffer,
        host,
        &[Need::Started(choice.cloned()), Need::Notebook, Need::Lists],
    )?;
    let mut has_ended = sniffer.capture().has_ended();
    let doorbell = sniffer.doorbell();
    let typed = host
        .typed
        .lock()
        .recovered()
        .take()
        .map(|lines| typed_lines(lines, move || doorbell.ring()));
    let deadline = duration
        .map(|present_duration| deadline_at(sniffer.now().instant, present_duration))
        .transpose()?;
    let mut watcher = Watcher::default();
    let mut screen = Screen::default();
    let mut frame = |written: &mut dyn Write, shown: Option<&Shown>| {
        show(
            sniffer,
            &mut watcher,
            &mut screen,
            written,
            host,
            recorded,
            shown.map(|present_shown| present_shown.revision),
            frames,
        )
    };
    let mut shown: Option<Shown> = None;
    let outcome = loop {
        let now = sniffer.now().instant;
        let is_due = until_frame(shown.as_ref(), now).is_zero();
        if is_due || has_ended || sniffer.died().is_some() {
            let at = if is_due {
                due_at(shown.as_ref(), now)
            } else {
                now
            };
            shown = Some(Shown {
                revision: match frame(output, shown.as_ref()) {
                    Ok(revision) => revision,
                    Err(failure) => break Err(failure),
                },
                at,
            });
        }
        if let Err(failure) = stopped(sniffer) {
            break Err(failure);
        }
        if has_ended {
            break Err(CommandFailure::Reported);
        }
        if let Some(present_typed) = &typed {
            obey(sniffer, present_typed, recorded);
        }
        let until_deadline = deadline.map_or(Duration::MAX, |present_deadline| {
            present_deadline.saturating_duration_since(sniffer.now().instant)
        });
        if until_deadline.is_zero() {
            has_ended = sniffer.capture().has_ended();
            if duration == Some(Duration::ZERO) && !has_ended {
                break Ok(());
            }
            if let Err(failure) = frame(output, shown.as_ref()) {
                break Err(failure);
            }
            if has_ended {
                break Err(CommandFailure::Reported);
            }
            break Ok(());
        }
        let wait = until_frame(shown.as_ref(), sniffer.now().instant).min(until_deadline);
        sniffer.wait(wait);
        if (host.is_interrupted)() {
            break Ok(());
        }
        has_ended = sniffer.capture().has_ended();
    };
    drop(frame);
    let closed = screen.close(output);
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

fn due_at(shown: Option<&Shown>, now: Instant) -> Instant {
    shown
        .and_then(|present_shown| present_shown.at.checked_add(STATISTICS_INTERVAL))
        .filter(|due| now.saturating_duration_since(*due) < STATISTICS_INTERVAL)
        .unwrap_or(now)
}

fn until_frame(shown: Option<&Shown>, now: Instant) -> Duration {
    shown.map_or(Duration::ZERO, |present_shown| {
        STATISTICS_INTERVAL.saturating_sub(now.saturating_duration_since(present_shown.at))
    })
}
