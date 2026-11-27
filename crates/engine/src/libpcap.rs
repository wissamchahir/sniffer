#[cfg(any(windows, test))]
mod bindings;

#[cfg(test)]
pub(crate) use bindings::Offline;
#[cfg(any(windows, test))]
pub(crate) use bindings::{Activated, Capture, Device, PacketHeader};
#[cfg(windows)]
pub(crate) use bindings::{Active, Functions};
#[cfg(any(windows, test))]
pub use bindings::{Error, Stat};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Linktype(pub i32);

impl Linktype {
    pub const ETHERNET: Self = Self(1);
    pub const NULL: Self = Self(0);
    pub const LINUX_SLL: Self = Self(113);
}
