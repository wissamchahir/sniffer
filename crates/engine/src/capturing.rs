#[cfg(windows)]
mod windows;

mod discovery;
mod service;
mod state;

#[cfg(test)]
pub(crate) mod fixture;

#[cfg(windows)]
pub use windows::WindowsCapture;

pub use discovery::{Source, StartRefusal};
pub use service::{CaptureService, CaptureSystem, Command, Event, Subscription};
pub use state::{
    Adapters, CaptureState, Capturing, Closing, Feed, Handled, PauseAnswer, PauseReason,
    ResumeAnswer, Run, RunNumber, Snapshot, StartAnswer,
};
