#[cfg(windows)]
mod windows;

mod discovery;
mod service;
mod state;

#[cfg(test)]
mod fixture;

#[cfg(windows)]
pub use windows::WindowsCapture;

pub use discovery::{Source, StartRefusal};
pub use service::{CaptureService, CaptureSystem, Command, Event, Subscription};
pub use state::{
    CaptureState, Capturing, Closing, Feed, PauseAnswer, PauseReason, ResumeAnswer, Run, RunNumber,
    Snapshot, StartAnswer,
};
