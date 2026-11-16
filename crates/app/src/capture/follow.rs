use std::io::{BufRead, Write};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use sniffer_engine::adapter::Choice;
use sniffer_engine::alerts::Alert;
use sniffer_engine::capture::STATISTICS_INTERVAL;
use sniffer_engine::export;
use sniffer_engine::lock::Recovered;
use sniffer_engine::recorder::Recording;
use sniffer_engine::sniffer::{Need, Sniffer};
use sniffer_engine::watch::{Revision, WatchView, Watcher};
use sniffer_engine::watching::DeviceChoice;

use super::stopped;
use crate::command::{CommandFailure, Format, Host, deadline_at, unwritable};
use crate::display;
use crate::export::Save;
use crate::json::Json;
use crate::sightings::{self, SightingsLayout};
use crate::toast;
use crate::waiting;
use crate::wording;

pub(super) enum Typed {
    Pause,
    Resume,
    Note(String),
}

pub(super) fn typed_lines(typed: Box<dyn BufRead + Send>) -> Receiver<Typed> {
    let (sender, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in typed.lines().map_while(Result::ok) {
            let command = match line.trim() {
                "pause" => Typed::Pause,
                "resume" => Typed::Resume,
                _ => Typed::Note(line),
            };
            let _ = sender.send(command);
        }
    });
    lines
}

pub(crate) struct Recorded<'recording> {
    pub(crate) path: &'recording str,
    pub(crate) recording: &'recording Recording,
}

#[derive(Default)]
pub(crate) struct Frames<'save> {
    pub(crate) format: Format,
    pub(crate) save: Option<&'save mut Save>,
}

pub(super) fn show(
    sniffer: &Sniffer,
    watcher: &mut Watcher,
    output: &mut dyn Write,
    host: &Host<'_>,
    recorded: Option<&Recorded<'_>>,
    shown: Option<Revision>,
    frames: &mut Frames<'_>,
) -> Result<Revision, CommandFailure> {
    waiting::ready(sniffer, host, &[Need::Settled(None)])?;
    let view = watcher.look(sniffer, recorded.map(|recorded| recorded.recording));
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
    let frame = match frames.format {
        Format::Text => text_frame(host, &view, recorded, shown.is_some()),
        Format::Json => json_frame(host, &view),
    };
    if let Some(save) = frames.save.as_deref() {
        save.save(&view.sightings, view.now)?;
    }
    write!(output, "{frame}").map_err(|error| unwritable(&error))?;
    Ok(view.revision)
}

fn text_frame(
    host: &Host<'_>,
    view: &WatchView,
    recorded: Option<&Recorded<'_>>,
    is_next: bool,
) -> String {
    let recording =
        recorded
            .zip(view.recording.as_ref())
            .map_or_else(String::new, |(recorded, recording)| {
                wording::recording_to(
                    recorded.path,
                    recording.progress.datagrams,
                    recording.progress.notes,
                    recording.left_behind,
                )
            });
    let text = sightings::render(
        &view.capture,
        &view.sightings,
        view.now,
        &view.locations,
        SightingsLayout::Watch,
        view.line.as_ref(),
        watching(view).as_deref(),
    ) + &recording
        + &view
            .arp_warnings
            .iter()
            .map(|warning| wording::arp_warning(warning) + "\n")
            .collect::<String>()
        + &view
            .alerts
            .iter()
            .map(|alert| wording::alert(alert) + "\n")
            .collect::<String>()
        + &notified(host, &view.alerts);
    let separator = if is_next { "\n" } else { "" };
    format!("{separator}{text}")
}

fn json_frame(host: &Host<'_>, view: &WatchView) -> String {
    let _ = notified(host, &view.alerts);
    let frame = Json::Object(vec![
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
            "peers",
            Json::Written(export::json(&view.sightings, view.now)),
        ),
    ]);
    format!("{frame}\n")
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

fn watching(view: &WatchView) -> Option<String> {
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
    mut frames: Frames<'_>,
    recorded: Option<&Recorded<'_>>,
) -> Result<(), CommandFailure> {
    waiting::ready(
        sniffer,
        host,
        &[Need::Started(choice.cloned()), Need::Notebook, Need::Lists],
    )?;
    let mut has_ended = sniffer.capture().has_ended();
    let typed = host.typed.lock().recovered().take().map(typed_lines);
    let deadline = duration
        .map(|duration| deadline_at(sniffer.now().instant, duration))
        .transpose()?;
    let mut watcher = Watcher::default();
    let mut shown: Option<(Revision, Instant)> = None;
    loop {
        let is_due = until_frame(shown, sniffer.now().instant).is_zero();
        if is_due || has_ended || sniffer.died().is_some() {
            let revision = show(
                sniffer,
                &mut watcher,
                output,
                host,
                recorded,
                shown.map(|(revision, _)| revision),
                &mut frames,
            )?;
            shown = Some((revision, sniffer.now().instant));
        }
        stopped(sniffer)?;
        if has_ended {
            break Err(CommandFailure::Reported);
        }
        if let Some(typed) = &typed {
            for command in typed.try_iter() {
                match command {
                    Typed::Pause => {
                        let _ = sniffer.pause();
                    }
                    Typed::Resume => {
                        let _ = sniffer.resume();
                    }
                    Typed::Note(text) => {
                        if let Some(recorded) = recorded {
                            let _ = recorded.recording.note(&text);
                        }
                    }
                }
            }
        }
        let until_deadline = deadline.map_or(Duration::MAX, |deadline| {
            deadline.saturating_duration_since(sniffer.now().instant)
        });
        if until_deadline.is_zero() {
            has_ended = sniffer.capture().has_ended();
            if duration == Some(Duration::ZERO) && !has_ended {
                break Ok(());
            }
            show(
                sniffer,
                &mut watcher,
                output,
                host,
                recorded,
                shown.map(|(revision, _)| revision),
                &mut frames,
            )?;
            if has_ended {
                break Err(CommandFailure::Reported);
            }
            break Ok(());
        }
        let wait = until_frame(shown, sniffer.now().instant).min(until_deadline);
        sniffer.wait(wait);
        if (host.is_interrupted)() {
            break Ok(());
        }
        has_ended = sniffer.capture().has_ended();
    }
}

fn until_frame(shown: Option<(Revision, Instant)>, now: Instant) -> Duration {
    shown.map_or(Duration::ZERO, |(_, looked_at)| {
        STATISTICS_INTERVAL.saturating_sub(now.saturating_duration_since(looked_at))
    })
}
