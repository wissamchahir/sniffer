#[cfg(any(windows, test))]
mod alerts;
#[cfg(any(windows, test))]
mod capture;
#[cfg(any(windows, test))]
mod check;
#[cfg(any(windows, test))]
mod command;

#[cfg(any(windows, test))]
mod completion;
#[cfg(any(windows, test))]
mod devices;
#[cfg(any(windows, test))]
mod display;
#[cfg(any(windows, test))]
mod export;

#[cfg(any(windows, test))]
mod interrupt;
#[cfg(any(windows, test))]
mod json;
#[cfg(any(windows, test))]
mod lists;
#[cfg(any(windows, test))]
mod logs;
#[cfg(any(windows, test))]
mod lookups;
#[cfg(any(windows, test))]
mod ping;
#[cfg(any(windows, test))]
mod recording;
#[cfg(any(windows, test))]
mod session;
#[cfg(any(windows, test))]
mod settings;
#[cfg(any(windows, test))]
mod sightings;
#[cfg(any(windows, test))]
mod storage;
#[cfg(any(windows, test))]
mod table;
#[cfg(test)]
mod test_support;
#[cfg(any(windows, test))]
mod toast;
#[cfg(any(windows, test))]
mod traceroute;
#[cfg(any(windows, test))]
mod waiting;
#[cfg(windows)]
mod windows;
#[cfg(any(windows, test))]
mod wording;
#[cfg(not(any(windows, test)))]
#[path = "wording/platform.rs"]
mod wording;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    windows::main()
}

#[cfg(not(windows))]
#[expect(
    clippy::print_stderr,
    reason = "a build that can't run says so before it exits"
)]
fn main() -> std::process::ExitCode {
    eprintln!("{}", wording::WINDOWS_ONLY);
    std::process::ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    const SOURCES: [(&str, &str); 61] = [
        ("alerts.rs", include_str!("alerts.rs")),
        ("capture.rs", include_str!("capture.rs")),
        ("capture/tests.rs", include_str!("capture/tests.rs")),
        ("check.rs", include_str!("check.rs")),
        ("check/tests.rs", include_str!("check/tests.rs")),
        ("command.rs", include_str!("command.rs")),
        ("completion.rs", include_str!("completion.rs")),
        ("completion/tests.rs", include_str!("completion/tests.rs")),
        ("command/tests.rs", include_str!("command/tests.rs")),
        ("devices.rs", include_str!("devices.rs")),
        ("display.rs", include_str!("display.rs")),
        ("export.rs", include_str!("export.rs")),
        ("interrupt.rs", include_str!("interrupt.rs")),
        ("json.rs", include_str!("json.rs")),
        ("lists.rs", include_str!("lists.rs")),
        ("lists/render.rs", include_str!("lists/render.rs")),
        ("lists/tests.rs", include_str!("lists/tests.rs")),
        ("logs.rs", include_str!("logs.rs")),
        ("lookups.rs", include_str!("lookups.rs")),
        ("lookups/tests.rs", include_str!("lookups/tests.rs")),
        ("main.rs", include_str!("main.rs")),
        ("ping.rs", include_str!("ping.rs")),
        ("ping/tests.rs", include_str!("ping/tests.rs")),
        ("recording.rs", include_str!("recording.rs")),
        ("recording/analyse.rs", include_str!("recording/analyse.rs")),
        ("recording/record.rs", include_str!("recording/record.rs")),
        (
            "recording/record/tests.rs",
            include_str!("recording/record/tests.rs"),
        ),
        ("session.rs", include_str!("session.rs")),
        ("settings.rs", include_str!("settings.rs")),
        ("settings/tests.rs", include_str!("settings/tests.rs")),
        ("sightings.rs", include_str!("sightings.rs")),
        ("sightings/tests.rs", include_str!("sightings/tests.rs")),
        ("storage.rs", include_str!("storage.rs")),
        ("storage/render.rs", include_str!("storage/render.rs")),
        ("storage/tests.rs", include_str!("storage/tests.rs")),
        ("table.rs", include_str!("table.rs")),
        ("toast.rs", include_str!("toast.rs")),
        ("toast/windows.rs", include_str!("toast/windows.rs")),
        ("test_support.rs", include_str!("test_support.rs")),
        ("traceroute.rs", include_str!("traceroute.rs")),
        ("waiting.rs", include_str!("waiting.rs")),
        ("windows.rs", include_str!("windows.rs")),
        ("wording.rs", include_str!("wording.rs")),
        ("wording/alerts.rs", include_str!("wording/alerts.rs")),
        ("wording/analysis.rs", include_str!("wording/analysis.rs")),
        (
            "wording/analysis/tests.rs",
            include_str!("wording/analysis/tests.rs"),
        ),
        ("wording/capture.rs", include_str!("wording/capture.rs")),
        ("wording/check.rs", include_str!("wording/check.rs")),
        (
            "wording/completion.rs",
            include_str!("wording/completion.rs"),
        ),
        ("wording/general.rs", include_str!("wording/general.rs")),
        ("wording/lists.rs", include_str!("wording/lists.rs")),
        (
            "wording/lists/tests.rs",
            include_str!("wording/lists/tests.rs"),
        ),
        ("wording/lookups.rs", include_str!("wording/lookups.rs")),
        ("wording/ping.rs", include_str!("wording/ping.rs")),
        ("wording/recording.rs", include_str!("wording/recording.rs")),
        ("wording/session.rs", include_str!("wording/session.rs")),
        ("wording/settings.rs", include_str!("wording/settings.rs")),
        ("wording/storage.rs", include_str!("wording/storage.rs")),
        (
            "wording/storage/tests.rs",
            include_str!("wording/storage/tests.rs"),
        ),
        ("wording/tests.rs", include_str!("wording/tests.rs")),
        (
            "wording/traceroute.rs",
            include_str!("wording/traceroute.rs"),
        ),
    ];

    #[test]
    fn every_app_test_engine_runs_on_a_clock_its_waits_step() {
        let unstepped = [
            concat!("TestEngine", "::default()"),
            concat!("ManualClock", "::default()"),
        ];
        for (name, source) in SOURCES {
            for needle in unstepped {
                assert!(
                    name == "test_support.rs" || !source.contains(needle),
                    "{name} builds an engine on {needle}, whose clock no wait steps, so a timed wait never ends"
                );
            }
        }
    }
}
