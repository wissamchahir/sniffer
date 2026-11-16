use std::io::{BufRead, Write};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use sniffer_engine::adapter::Choice;
use sniffer_engine::alerts::Alert;
use sniffer_engine::capture::STATISTICS_INTERVAL;
use sniffer_engine::lock::Recovered;
use sniffer_engine::recorder::Recording;
use sniffer_engine::sniffer::{Need, Sniffer};
use sniffer_engine::watch::{Revision, WatchView, Watcher};
use sniffer_engine::watching::DeviceChoice;

use crate::command::{
    CommandFailure, Host, NUMBERS_FLAG, SAVE_FLAG, Subcommand, adapter_choice, deadline_at, flags,
    options, process_choice, seconds, unwritable, with_engine, with_session,
};
use crate::display;
use crate::export::Save;
use crate::session;
use crate::sightings::{self, SightingsLayout};
use crate::toast;
use crate::waiting;
use crate::wording;

pub(crate) enum Typed {
    Pause,
    Resume,
    Note(String),
}

fn typed_lines(typed: Box<dyn BufRead + Send>) -> Receiver<Typed> {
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

pub(crate) const COMMANDS: &[Subcommand] = &[
    Subcommand {
        name: "adapters",
        usage: wording::ADAPTERS_USAGE,
        summary: wording::ADAPTERS_SUMMARY,
        options: wording::NO_OPTIONS,
        examples: wording::ADAPTERS_EXAMPLES,
        run: adapters,
    },
    Subcommand {
        name: "status",
        usage: wording::STATUS_USAGE,
        summary: wording::STATUS_SUMMARY,
        options: wording::STATUS_OPTIONS,
        examples: wording::STATUS_EXAMPLES,
        run: status,
    },
    Subcommand {
        name: "watch",
        usage: wording::WATCH_USAGE,
        summary: wording::WATCH_SUMMARY,
        options: wording::WATCH_OPTIONS,
        examples: wording::WATCH_EXAMPLES,
        run: watch,
    },
];

pub(crate) fn stopped(sniffer: &Sniffer) -> Result<(), CommandFailure> {
    match sniffer.died() {
        Some(stopped) => Err(CommandFailure::Unable(crate::wording::stopped_text(
            &stopped,
        ))),
        None => Ok(()),
    }
}

fn adapters(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    options(arguments, &[])?;
    with_engine(host, |sniffer| {
        waiting::ready(sniffer, host, &[Need::Settled(None)])?;
        let snapshot = sniffer.capture();
        let is_listed = snapshot.source.is_listed();
        let text = if is_listed {
            let adapters = sniffer.adapters();
            display::adapters(&adapters.listed, adapters.automatic.as_ref())
        } else {
            display::capture(&snapshot, snapshot.peer_count)
        };
        write!(output, "{text}").map_err(|error| unwritable(&error))?;
        if is_listed {
            Ok(())
        } else {
            Err(CommandFailure::Reported)
        }
    })
}

fn status(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &flags(wording::STATUS_OPTIONS))?;
    with_engine(host, |sniffer| {
        let asked = adapter_choice(&options);
        if let Some(choice) = &asked {
            let _ = sniffer.choose(choice.clone());
        }
        let choice = asked.unwrap_or_else(|| sniffer.choice());
        waiting::ready(sniffer, host, &[Need::Settled(Some(choice))])?;
        let snapshot = sniffer.capture();
        write!(
            output,
            "{}",
            display::capture(&snapshot, snapshot.peer_count)
        )
        .map_err(|error| unwritable(&error))?;
        if snapshot.can_start() {
            Ok(())
        } else {
            Err(CommandFailure::Reported)
        }
    })
}

fn watch(
    arguments: &[String],
    output: &mut dyn Write,
    host: &Host<'_>,
) -> Result<(), CommandFailure> {
    let options = options(arguments, &flags(wording::WATCH_OPTIONS))?;
    let duration = seconds(&options)?;
    let process = process_choice(&options)?;
    let choice = adapter_choice(&options);
    let session = options
        .get(NUMBERS_FLAG)
        .map(session::measured)
        .transpose()?;
    let mut save = options.get(SAVE_FLAG).map(Save::new).transpose()?;
    with_session(host, session, |sniffer| {
        if process.is_some() {
            let _ = sniffer.choose_process(process);
        }
        follow(
            sniffer,
            choice.as_ref(),
            duration,
            output,
            host,
            save.as_mut(),
            None,
        )
    })
}

pub(crate) struct Recorded<'recording> {
    pub(crate) path: &'recording str,
    pub(crate) recording: &'recording Recording,
}

fn show(
    sniffer: &Sniffer,
    watcher: &mut Watcher,
    output: &mut dyn Write,
    host: &Host<'_>,
    recorded: Option<&Recorded<'_>>,
    shown: Option<Revision>,
    save: Option<&mut Save>,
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
        watching(&view).as_deref(),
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
    if let Some(save) = save {
        save.save(&view.sightings, view.now)?;
    }
    let separator = if shown.is_some() { "\n" } else { "" };
    write!(output, "{separator}{text}").map_err(|error| unwritable(&error))?;
    Ok(view.revision)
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
    mut save: Option<&mut Save>,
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
                save.as_deref_mut(),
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
                save.as_deref_mut(),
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

#[cfg(test)]
pub(crate) mod tests;
