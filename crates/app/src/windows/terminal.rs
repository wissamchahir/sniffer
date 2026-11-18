use std::io::{self, IsTerminal as _};
use std::sync::Mutex;

use sniffer_bindings::{
    CONSOLE_SCREEN_BUFFER_INFO, ENABLE_PROCESSED_OUTPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
    GetConsoleMode, GetConsoleScreenBufferInfo, GetStdHandle, STD_OUTPUT_HANDLE, SetConsoleMode,
};
use sniffer_engine::lock::Recovered as _;

#[derive(Debug, Default)]
pub(crate) struct Terminal {
    original_mode: Mutex<Option<u32>>,
}

impl Terminal {
    pub(crate) fn width(&self) -> Option<usize> {
        if !io::stdout().is_terminal() {
            return None;
        }
        let handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        let mut mode = 0;
        if !unsafe { GetConsoleMode(handle, &raw mut mode) }.as_bool() {
            return None;
        }
        let wanted = mode
            | ENABLE_PROCESSED_OUTPUT.cast_unsigned()
            | ENABLE_VIRTUAL_TERMINAL_PROCESSING.cast_unsigned();
        if wanted != mode {
            if !unsafe { SetConsoleMode(handle, wanted) }.as_bool() {
                return None;
            }
            self.original_mode.lock().recovered().get_or_insert(mode);
        }
        let mut information = CONSOLE_SCREEN_BUFFER_INFO::default();
        if !unsafe { GetConsoleScreenBufferInfo(handle, &raw mut information) }.as_bool() {
            return None;
        }
        let window = information.srWindow;
        let span = i32::from(window.Right).checked_sub(i32::from(window.Left))?;
        usize::try_from(span.checked_add(1)?).ok()
    }

    pub(crate) fn restore(&self) {
        if let Some(mode) = self.original_mode.lock().recovered().take() {
            let handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
            let _ignored = unsafe { SetConsoleMode(handle, mode) };
        }
    }
}
