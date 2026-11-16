#![cfg(windows)]

#[allow(
    clippy::all,
    clippy::pedantic,
    clippy::restriction,
    dead_code,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    trivial_casts,
    trivial_numeric_casts
)]
#[rustfmt::skip]
mod bindings;
mod missing;

pub use bindings::*;
pub use missing::*;
pub use windows_core::{
    BOOL, Error, GUID, HRESULT, HSTRING, NTSTATUS, PCSTR, PCWSTR, PSTR, PWSTR, Result, WIN32_ERROR,
    s, w,
};
