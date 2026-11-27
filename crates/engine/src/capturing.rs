#[cfg(windows)]
mod windows;

mod discovery;
mod run;
mod service;
mod snapshot;
mod state;
mod subscribers;

#[cfg(test)]
pub(crate) mod fixture;

#[cfg(windows)]
pub use windows::WindowsCapture;

pub use discovery::{Source, StartRefusal};
pub use run::{
    CaptureState, Closing, Feed, PauseAnswer, PauseReason, ResumeAnswer, Run, RunNumber,
    StartAnswer,
};
pub use service::{CaptureService, CaptureSystem, Command, Event, LoadedCapture, Subscription};
pub use snapshot::{Adapters, Handled, Snapshot};
pub use state::Capturing;
