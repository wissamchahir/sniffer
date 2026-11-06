#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
fn main() -> iced::Result {
    iced::application::<(), iced::Never, iced::Theme, iced::Renderer>(
        || (),
        (),
        |(): &()| iced::widget::space(),
    )
    .title("Sniffer")
    .run()
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("Sniffer runs on Windows 11.");
    std::process::ExitCode::FAILURE
}
