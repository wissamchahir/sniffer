mod choice;
mod model;
mod origin;
#[cfg(windows)]
mod windows;

pub use choice::{Absence, Choice, choose, chosen, console, find};
#[cfg(windows)]
pub use model::list;
pub use model::{
    Adapter, AdapterId, CaptureAdapter, InterfaceAddress, ListFailure, NetmaskProblem,
};
pub use origin::{Origin, Sharing};
#[cfg(windows)]
pub use windows::{AddressWatch, internet_address};

#[cfg(test)]
mod tests;
