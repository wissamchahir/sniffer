#![cfg(windows)]

#[allow(
    clippy::all,
    clippy::pedantic,
    clippy::restriction,
    dead_code,
    elided_lifetimes_in_paths,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    trivial_casts,
    trivial_numeric_casts
)]
#[expect(
    missing_copy_implementations,
    missing_debug_implementations,
    reason = "the generated file declares unit structs for Windows runtime classes without Copy, writes unions and vtables that cannot derive Debug, and is never edited by hand"
)]
#[rustfmt::skip]
mod bindings;
mod missing;

pub use bindings::*;
pub use missing::*;
pub use windows_core::{
    BOOL, Error, EventRevoker, GUID, HSTRING, IInspectable, Interface, NTSTATUS, PCWSTR, PSTR,
    PWSTR, Result, init_mta, s, w,
};
