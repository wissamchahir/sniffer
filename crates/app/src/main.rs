#[cfg(any(windows, test))]
mod capture;
#[cfg(any(windows, test))]
mod command;

#[cfg(any(windows, test))]
mod devices;
#[cfg(any(windows, test))]
mod display;
#[cfg(any(windows, test))]
mod export;

#[cfg(any(windows, test))]
mod frame;
#[cfg(any(windows, test))]
mod interrupt;
#[cfg(any(windows, test))]
mod lists;
#[cfg(any(windows, test))]
mod lookups;
#[cfg(any(windows, test))]
mod recording;
#[cfg(any(windows, test))]
mod session;
#[cfg(any(windows, test))]
mod sightings;
#[cfg(any(windows, test))]
mod storage;
#[cfg(any(windows, test))]
mod table;
#[cfg(test)]
mod test_support;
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
fn main() -> std::process::ExitCode {
    eprintln!("{}", wording::WINDOWS_ONLY);
    std::process::ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    const SOURCES: [(&str, &str); 31] = [
        ("capture.rs", include_str!("capture.rs")),
        ("command.rs", include_str!("command.rs")),
        ("devices.rs", include_str!("devices.rs")),
        ("display.rs", include_str!("display.rs")),
        ("export.rs", include_str!("export.rs")),
        ("frame.rs", include_str!("frame.rs")),
        ("interrupt.rs", include_str!("interrupt.rs")),
        ("lists.rs", include_str!("lists.rs")),
        ("lists/render.rs", include_str!("lists/render.rs")),
        ("lookups.rs", include_str!("lookups.rs")),
        ("main.rs", include_str!("main.rs")),
        ("recording.rs", include_str!("recording.rs")),
        ("recording/analyse.rs", include_str!("recording/analyse.rs")),
        ("recording/record.rs", include_str!("recording/record.rs")),
        ("session.rs", include_str!("session.rs")),
        ("sightings.rs", include_str!("sightings.rs")),
        ("storage.rs", include_str!("storage.rs")),
        ("storage/render.rs", include_str!("storage/render.rs")),
        ("table.rs", include_str!("table.rs")),
        ("test_support.rs", include_str!("test_support.rs")),
        ("waiting.rs", include_str!("waiting.rs")),
        ("windows.rs", include_str!("windows.rs")),
        ("wording.rs", include_str!("wording.rs")),
        ("wording/capture.rs", include_str!("wording/capture.rs")),
        ("wording/general.rs", include_str!("wording/general.rs")),
        ("wording/lists.rs", include_str!("wording/lists.rs")),
        ("wording/lookups.rs", include_str!("wording/lookups.rs")),
        ("wording/recording.rs", include_str!("wording/recording.rs")),
        ("wording/session.rs", include_str!("wording/session.rs")),
        ("wording/storage.rs", include_str!("wording/storage.rs")),
        ("wording/tests.rs", include_str!("wording/tests.rs")),
    ];

    const FIELDS: [&str; 6] = [
        "changes", "capture", "storage", "lookups", "lists", "session",
    ];

    #[test]
    fn every_app_command_goes_through_a_sniffer_method() {
        for (name, source) in SOURCES {
            for field in FIELDS {
                let needle = format!("sniffer.{field}");
                for (position, _) in source.match_indices(&needle) {
                    let rest = source.get(position + needle.len()..).unwrap_or_default();
                    assert!(
                        rest.starts_with('(') || rest.starts_with('_'),
                        "{name} reads Sniffer's {field} field, not one of its methods"
                    );
                }
            }
        }
    }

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
