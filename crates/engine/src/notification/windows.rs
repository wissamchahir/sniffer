use std::cell::Cell;
use std::ffi::c_void;
use std::panic::{self, AssertUnwindSafe};
use std::ptr;
use std::thread;

use windows::Win32::Foundation::{HANDLE, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::CancelMibChangeNotify2;

thread_local! {
    static RUNNING: Cell<*const c_void> = const { Cell::new(ptr::null()) };
}

pub(crate) struct Registration<Callback: Send + Sync + 'static> {
    handle: HANDLE,
    callback: *mut Callback,
}

unsafe impl<Callback: Send + Sync + 'static> Send for Registration<Callback> {}

impl<Callback: Send + Sync + 'static> Registration<Callback> {
    pub(crate) fn start(
        callback: Callback,
        register: impl FnOnce(*const Callback, &mut HANDLE) -> WIN32_ERROR,
    ) -> Option<Self> {
        let callback = Box::into_raw(Box::new(callback));
        let mut handle = HANDLE::default();
        if register(callback.cast_const(), &mut handle).is_err() {
            drop(unsafe { Box::from_raw(callback) });
            return None;
        }
        Some(Self { handle, callback })
    }

    pub(crate) unsafe fn deliver(context: *const c_void, notify: impl FnOnce(&Callback)) {
        let callback = unsafe { &*context.cast::<Callback>() };
        let outer = RUNNING.replace(context);
        let _ = panic::catch_unwind(AssertUnwindSafe(|| notify(callback)));
        RUNNING.set(outer);
    }
}

impl<Callback: Send + Sync + 'static> Drop for Registration<Callback> {
    fn drop(&mut self) {
        let cancellation = Cancellation {
            handle: self.handle,
            callback: self.callback,
        };
        if RUNNING.get() == self.callback.cast_const().cast() {
            let _ = thread::Builder::new().spawn(move || cancellation.run());
        } else {
            cancellation.run();
        }
    }
}

struct Cancellation<Callback> {
    handle: HANDLE,
    callback: *mut Callback,
}

unsafe impl<Callback: Send + Sync> Send for Cancellation<Callback> {}

impl<Callback> Cancellation<Callback> {
    fn run(self) {
        if unsafe { CancelMibChangeNotify2(self.handle) }.is_ok() {
            drop(unsafe { Box::from_raw(self.callback) });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::c_void;
    use std::sync::mpsc::{self, TryRecvError};

    use windows::Win32::NetworkManagement::IpHelper::{
        MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, NotifyUnicastIpAddressChange,
    };
    use windows::Win32::Networking::WinSock::{ADDRESS_FAMILY, AF_APPLETALK};

    use super::Registration;

    unsafe extern "system" fn never_called(
        _callback: *const c_void,
        _row: *const MIB_UNICASTIPADDRESS_ROW,
        _change: MIB_NOTIFICATION_TYPE,
    ) {
    }

    #[test]
    fn releases_the_callback_of_a_registration_windows_refuses() {
        let (sender, receiver) = mpsc::channel::<()>();
        let registration = Registration::start(sender, |callback, handle| unsafe {
            NotifyUnicastIpAddressChange(
                ADDRESS_FAMILY(AF_APPLETALK),
                Some(never_called),
                Some(callback.cast()),
                true,
                handle,
            )
        });
        assert!(registration.is_none());
        assert_eq!(receiver.try_recv(), Err(TryRecvError::Disconnected));
    }
}
