use std::any::Any;
use std::cell::Cell;
use std::ffi::c_void;
use std::panic::{self, AssertUnwindSafe};
use std::ptr;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use windows::Win32::Foundation::{DNS_REQUEST_PENDING, HANDLE, WIN32_ERROR};
use windows::Win32::NetworkManagement::Dns::{
    DNS_PROTOCOL_TCP, DNS_QUERY_RAW_CANCEL, DNS_QUERY_RAW_REQUEST, DNS_QUERY_RAW_REQUEST_VERSION1,
    DNS_QUERY_RAW_RESULT, DNS_QUERY_RAW_RESULTS_VERSION1, DnsCancelQueryRaw, DnsQueryRaw,
    DnsQueryRawResultFree,
};
use windows::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
    NotifyNetworkConnectivityHintChange, NotifyUnicastIpAddressChange,
};
use windows::Win32::Networking::WinSock::{AF_INET, NL_NETWORK_CONNECTIVITY_HINT};
use windows::core::PWSTR;

use crate::message::Message;
use crate::service::{Cause, cause_of};

pub(crate) const QUERY_TIMEOUT: Duration = Duration::from_secs(10);

thread_local! {
    static RUNNING: Cell<*const c_void> = const { Cell::new(ptr::null()) };
}

pub(crate) struct ToastRegistration<Callback: Send + Sync + 'static> {
    handle: HANDLE,
    callback: *mut Callback,
}

unsafe impl<Callback: Send + Sync + 'static> Send for ToastRegistration<Callback> {}

impl<Callback: Send + Sync + 'static> ToastRegistration<Callback> {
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

    unsafe fn deliver(context: *const c_void, notify: impl FnOnce(&Callback)) {
        let callback = unsafe { &*context.cast::<Callback>() };
        let outer = RUNNING.replace(context);
        let _ = panic::catch_unwind(AssertUnwindSafe(|| notify(callback)));
        RUNNING.set(outer);
    }
}

impl<Callback: Send + Sync + 'static> Drop for ToastRegistration<Callback> {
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

fn failure_of(payload: &(dyn Any + Send)) -> Message {
    match cause_of(payload) {
        Cause::Said(message) => message,
        Cause::Unsaid => Message::new("it didn't say why"),
    }
}

type AddressCallback = Box<dyn Fn() + Send + Sync>;

pub(crate) struct AddressChanges {
    _registration: ToastRegistration<AddressCallback>,
}

impl AddressChanges {
    pub(crate) fn start(
        on_change: impl Fn() + Send + Sync + 'static,
        on_failure: impl Fn(Message) + Send + Sync + 'static,
    ) -> Option<Self> {
        let callback: AddressCallback = Box::new(move || {
            if let Err(payload) = panic::catch_unwind(AssertUnwindSafe(&on_change)) {
                on_failure(failure_of(payload.as_ref()));
            }
        });
        let registration = ToastRegistration::start(callback, |callback, handle| unsafe {
            NotifyUnicastIpAddressChange(
                AF_INET,
                Some(address_changed),
                Some(callback.cast()),
                true,
                handle,
            )
        })?;
        Some(Self {
            _registration: registration,
        })
    }
}

unsafe extern "system" fn address_changed(
    context: *const c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    _change: MIB_NOTIFICATION_TYPE,
) {
    unsafe { ToastRegistration::<AddressCallback>::deliver(context, |callback| callback()) };
}

type ConnectivityCallback = Box<dyn Fn(NL_NETWORK_CONNECTIVITY_HINT) + Send + Sync>;

pub(crate) struct ConnectivityChanges {
    _registration: ToastRegistration<ConnectivityCallback>,
}

impl ConnectivityChanges {
    pub(crate) fn start(
        on_change: impl Fn(NL_NETWORK_CONNECTIVITY_HINT) + Send + Sync + 'static,
    ) -> Option<Self> {
        let callback: ConnectivityCallback = Box::new(on_change);
        let registration = ToastRegistration::start(callback, |callback, handle| unsafe {
            NotifyNetworkConnectivityHintChange(
                Some(connectivity_changed),
                Some(callback.cast()),
                true,
                handle,
            )
        })?;
        Some(Self {
            _registration: registration,
        })
    }
}

unsafe extern "system" fn connectivity_changed(
    context: *const c_void,
    hint: NL_NETWORK_CONNECTIVITY_HINT,
) {
    unsafe {
        ToastRegistration::<ConnectivityCallback>::deliver(context, |callback| callback(hint));
    }
}

pub(crate) enum ToastOutcome<'result> {
    Answered(&'result DNS_QUERY_RAW_RESULT),
    Missing,
    Refused(i32),
    TimedOut,
}

type ToastAnswer = Box<dyn for<'result> FnOnce(ToastOutcome<'result>) + Send>;

struct ToastQuery {
    name: Vec<u16>,
    answer: Mutex<Option<ToastAnswer>>,
    cancel: Mutex<Option<Box<DNS_QUERY_RAW_CANCEL>>>,
}

impl ToastQuery {
    fn stop(&self, outcome: ToastOutcome<'_>) {
        let answer = self
            .answer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(answer) = answer else {
            return;
        };
        let cancel = self.cancel.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(cancel) = cancel.as_ref() {
            let _ = unsafe { DnsCancelQueryRaw(&raw const **cancel) };
        }
        let _ = panic::catch_unwind(AssertUnwindSafe(|| answer(outcome)));
    }

    fn expire(self: Arc<Self>, after: Duration) {
        thread::sleep(after);
        self.stop(ToastOutcome::TimedOut);
    }
}

pub(crate) fn query(
    name: &str,
    question_type: u16,
    options: u64,
    answer: impl for<'result> FnOnce(ToastOutcome<'result>) + Send + 'static,
) {
    let query = Arc::new(ToastQuery {
        name: name.encode_utf16().chain([0]).collect(),
        answer: Mutex::new(Some(Box::new(answer))),
        cancel: Mutex::new(None),
    });
    let context = Arc::into_raw(Arc::clone(&query));
    let mut cancel = Box::new(DNS_QUERY_RAW_CANCEL::default());
    let request = DNS_QUERY_RAW_REQUEST {
        version: DNS_QUERY_RAW_REQUEST_VERSION1.0,
        resultsVersion: DNS_QUERY_RAW_RESULTS_VERSION1.0,
        dnsQueryName: PWSTR(query.name.as_ptr().cast_mut()),
        dnsQueryType: question_type,
        queryOptions: options,
        queryCompletionCallback: Some(answered),
        queryContext: context.cast_mut().cast(),
        protocol: DNS_PROTOCOL_TCP,
        ..DNS_QUERY_RAW_REQUEST::default()
    };
    let status = unsafe { DnsQueryRaw(&raw const request, &raw mut *cancel) };
    if status != DNS_REQUEST_PENDING {
        drop(unsafe { Arc::from_raw(context) });
        query.stop(ToastOutcome::Refused(status));
        return;
    }
    *query.cancel.lock().unwrap_or_else(PoisonError::into_inner) = Some(cancel);
    let timer = Arc::clone(&query);
    let spawned = thread::Builder::new()
        .name("dns-timeout".to_owned())
        .spawn(move || timer.expire(QUERY_TIMEOUT));
    if spawned.is_err() {
        query.stop(ToastOutcome::TimedOut);
    }
}

unsafe extern "system" fn answered(context: *const c_void, results: *const DNS_QUERY_RAW_RESULT) {
    let query = unsafe { Arc::from_raw(context.cast::<ToastQuery>()) };
    let answer = query
        .answer
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if let Some(answer) = answer {
        let outcome = match unsafe { results.as_ref() } {
            Some(result) => ToastOutcome::Answered(result),
            None => ToastOutcome::Missing,
        };
        let _ = panic::catch_unwind(AssertUnwindSafe(|| answer(outcome)));
    }
    if !results.is_null() {
        unsafe { DnsQueryRawResultFree(Some(results)) };
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::mpsc::{self, TryRecvError};
    use std::sync::{Arc, Mutex, PoisonError};
    use std::time::Duration;

    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::IpHelper::{
        MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, NotifyUnicastIpAddressChange,
    };
    use windows::Win32::Networking::WinSock::{ADDRESS_FAMILY, AF_APPLETALK};

    use super::{
        AddressCallback, AddressChanges, ToastOutcome, ToastQuery, ToastRegistration,
        address_changed, answered,
    };

    unsafe extern "system" fn never_called(
        _callback: *const c_void,
        _row: *const MIB_UNICASTIPADDRESS_ROW,
        _change: MIB_NOTIFICATION_TYPE,
    ) {
    }

    #[test]
    fn releases_the_callback_of_a_registration_windows_refuses() {
        let (sender, receiver) = mpsc::channel::<()>();
        let registration = ToastRegistration::start(sender, |callback, handle| unsafe {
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

    #[test]
    fn keeps_running_when_an_address_change_panics() {
        let (sender, receiver) = mpsc::channel::<()>();
        let callback: AddressCallback = Box::new(move || {
            let _ = sender.send(());
            panic!("an address change that panics");
        });
        let registration: ToastRegistration<AddressCallback> = ToastRegistration {
            handle: HANDLE::default(),
            callback: Box::into_raw(Box::new(callback)),
        };
        unsafe {
            address_changed(
                registration.callback.cast(),
                ptr::null(),
                MIB_NOTIFICATION_TYPE(0),
            );
        }
        assert_eq!(receiver.try_recv(), Ok(()));
        std::mem::forget(registration);
    }

    #[test]
    fn reports_the_cause_of_an_address_change_that_panics_and_keeps_delivering() {
        let (failures, failed) = mpsc::channel();
        let failures = Mutex::new(failures);
        let (changes, changed) = mpsc::channel();
        let changes = Mutex::new(changes);
        let watch = AddressChanges::start(
            move || {
                let _ = changes.lock().map(|changes| changes.send(()));
                panic!("an address change that panics");
            },
            move |cause| {
                let _ = failures.lock().map(|failures| failures.send(cause));
            },
        )
        .expect("Windows accepts the address watch");
        let cause = failed
            .recv_timeout(Duration::from_secs(5))
            .expect("the failure is reported");
        assert_eq!(cause.text(), "an address change that panics");
        assert_eq!(changed.recv_timeout(Duration::from_secs(5)), Ok(()));
        unsafe {
            address_changed(
                watch._registration.callback.cast(),
                ptr::null(),
                MIB_NOTIFICATION_TYPE(0),
            );
        }
        let second = failed
            .recv_timeout(Duration::from_secs(5))
            .expect("a later failure is reported too");
        assert_eq!(second.text(), "an address change that panics");
        drop(watch);
    }

    #[test]
    fn keeps_running_when_a_dns_answer_panics() {
        let query = Arc::new(ToastQuery {
            name: Vec::new(),
            answer: Mutex::new(Some(Box::new(|_: ToastOutcome<'_>| {
                panic!("a DNS answer that panics");
            }))),
            cancel: Mutex::new(None),
        });
        let context = Arc::into_raw(Arc::clone(&query)).cast();
        unsafe { answered(context, ptr::null()) };
        assert!(
            query
                .answer
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_none()
        );
    }

    #[test]
    fn delivers_a_timeout_once_when_no_answer_comes() {
        let (sender, receiver) = mpsc::channel();
        let query = Arc::new(ToastQuery {
            name: Vec::new(),
            answer: Mutex::new(Some(Box::new(move |outcome: ToastOutcome<'_>| {
                let _ = sender.send(matches!(outcome, ToastOutcome::TimedOut));
            }))),
            cancel: Mutex::new(None),
        });
        Arc::clone(&query).expire(Duration::from_millis(20));
        assert_eq!(receiver.recv_timeout(Duration::from_secs(1)), Ok(true));
        query.stop(ToastOutcome::TimedOut);
        assert_eq!(receiver.try_recv(), Err(TryRecvError::Disconnected));
    }
}
