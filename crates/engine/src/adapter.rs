mod choice;
mod model;
mod origin;
#[cfg(windows)]
mod windows;

pub use choice::{Absence, Choice, choose, chosen, console, find};
#[cfg(windows)]
pub use model::list;
pub use model::{
    Adapter, AdapterId, CaptureAdapter, InterfaceAddress, Link, ListFailure, Medium, NetmaskProblem,
};
pub use origin::{Origin, Sharing};
#[cfg(windows)]
pub use windows::{internet_address, packet_counts};

#[cfg(test)]
mod tests;
