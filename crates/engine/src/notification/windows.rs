use std::any::Any;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::panic::{self, AssertUnwindSafe};
use std::ptr;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::thread;
use std::time::{Duration, Instant};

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
    deadline: Mutex<Option<Deadline>>,
}

type Deadline = (Instant, u64);

struct Waiting {
    queries: BTreeMap<Deadline, Weak<ToastQuery>>,
    next: u64,
    is_running: bool,
}

struct Deadlines {
    waiting: Mutex<Waiting>,
    changed: Condvar,
}

static DEADLINES: Deadlines = Deadlines::new();

impl Deadlines {
    const fn new() -> Self {
        Self {
            waiting: Mutex::new(Waiting {
                queries: BTreeMap::new(),
                next: 0,
                is_running: false,
            }),
            changed: Condvar::new(),
        }
    }

    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn has_scheduled(&'static self, query: &Arc<ToastQuery>, after: Duration) -> bool {
        let now = Instant::now();
        let at = now.checked_add(after).unwrap_or(now);
        let mut waiting = self.waiting();
        let deadline = (at, waiting.next);
        waiting.next = waiting.next.wrapping_add(1);
        if !waiting.is_running {
            let spawned = thread::Builder::new()
                .name("dns-timeout".to_owned())
                .spawn(move || self.run());
            if spawned.is_err() {
                return false;
            }
            waiting.is_running = true;
        }
        let is_first = waiting
            .queries
            .first_key_value()
            .is_none_or(|(first, _)| deadline < *first);
        waiting.queries.insert(deadline, Arc::downgrade(query));
        *query
            .deadline
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(deadline);
        drop(waiting);
        if is_first {
            self.changed.notify_one();
        }
        true
    }

    fn forget(&self, query: &ToastQuery) {
        let deadline = query
            .deadline
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(deadline) = deadline {
            self.waiting().queries.remove(&deadline);
        }
    }

    fn run(&self) {
        let mut waiting = self.waiting();
        loop {
            let now = Instant::now();
            let later = waiting.queries.split_off(&(now, u64::MAX));
            let due = std::mem::replace(&mut waiting.queries, later);
            if !due.is_empty() {
                drop(waiting);
                for query in due.into_values().filter_map(|query| query.upgrade()) {
                    query.stop(ToastOutcome::TimedOut);
                }
                waiting = self.waiting();
                continue;
            }
            let Some(((first, _), _)) = waiting.queries.first_key_value() else {
                waiting.is_running = false;
                return;
            };
            let wait = first.saturating_duration_since(now);
            waiting = self
                .changed
                .wait_timeout(waiting, wait)
                .map_or_else(|poisoned| poisoned.into_inner().0, |(waiting, _)| waiting);
        }
    }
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
        deadline: Mutex::new(None),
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
    if !DEADLINES.has_scheduled(&query, QUERY_TIMEOUT) {
        query.stop(ToastOutcome::TimedOut);
    }
}

unsafe extern "system" fn answered(context: *const c_void, results: *const DNS_QUERY_RAW_RESULT) {
    let query = unsafe { Arc::from_raw(context.cast::<ToastQuery>()) };
    DEADLINES.forget(&query);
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

    use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
    use windows::Win32::NetworkManagement::Dns::{
        DNS_QUERY_NO_MULTICAST, DNS_QUERY_NO_NETBT, DNS_QUERY_TREAT_AS_FQDN, DNS_QUERY_WIRE_ONLY,
        DNS_TYPE_A,
    };
    use windows::Win32::NetworkManagement::IpHelper::{
        MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, NotifyUnicastIpAddressChange,
    };
    use windows::Win32::Networking::WinSock::{ADDRESS_FAMILY, AF_APPLETALK};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use windows::Win32::System::Threading::{
        GetCurrentProcessId, GetThreadDescription, OpenThread, THREAD_QUERY_LIMITED_INFORMATION,
    };

    use super::{
        AddressCallback, AddressChanges, Deadlines, ToastOutcome, ToastQuery, ToastRegistration,
        address_changed, answered, query,
    };

    fn description_of(thread_id: u32) -> Option<String> {
        let thread =
            unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION, false, thread_id) }.ok()?;
        let description = unsafe { GetThreadDescription(thread) }.ok();
        let text = description.and_then(|description| {
            let text = unsafe { description.to_string() }.ok();
            unsafe { LocalFree(Some(HLOCAL(description.0.cast()))) };
            text
        });
        let _ = unsafe { CloseHandle(thread) };
        text
    }

    fn threads_named(name: &str) -> usize {
        let process = unsafe { GetCurrentProcessId() };
        let snapshot =
            unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }.expect("a thread snapshot");
        let mut entry = THREADENTRY32 {
            dwSize: u32::try_from(size_of::<THREADENTRY32>()).expect("a small entry"),
            ..THREADENTRY32::default()
        };
        let mut count = 0;
        let mut found = unsafe { Thread32First(snapshot, &raw mut entry) };
        while found.is_ok() {
            if entry.th32OwnerProcessID == process
                && description_of(entry.th32ThreadID).is_some_and(|description| description == name)
            {
                count += 1;
            }
            found = unsafe { Thread32Next(snapshot, &raw mut entry) };
        }
        let _ = unsafe { CloseHandle(snapshot) };
        count
    }

    #[test]
    fn holds_one_timer_thread_for_a_hundred_answered_questions() {
        let options = u64::from(
            (DNS_QUERY_WIRE_ONLY
                | DNS_QUERY_NO_NETBT
                | DNS_QUERY_NO_MULTICAST
                | DNS_QUERY_TREAT_AS_FQDN)
                .0,
        );
        for _ in 0..100 {
            let (sender, receiver) = mpsc::channel();
            query("localhost", DNS_TYPE_A.0, options, move |outcome| {
                let _ = sender.send(matches!(outcome, ToastOutcome::Answered(_)));
            });
            assert_eq!(receiver.recv_timeout(Duration::from_secs(5)), Ok(true));
        }
        let timers = threads_named("dns-timeout");
        assert!(timers <= 1, "{timers} timer threads");
    }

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
            deadline: Mutex::new(None),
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

    fn waiting_query(outcomes: mpsc::Sender<bool>) -> Arc<ToastQuery> {
        Arc::new(ToastQuery {
            name: Vec::new(),
            answer: Mutex::new(Some(Box::new(move |outcome: ToastOutcome<'_>| {
                let _ = outcomes.send(matches!(outcome, ToastOutcome::TimedOut));
            }))),
            cancel: Mutex::new(None),
            deadline: Mutex::new(None),
        })
    }

    #[test]
    fn delivers_a_timeout_once_when_no_answer_comes() {
        let deadlines: &'static Deadlines = Box::leak(Box::new(Deadlines::new()));
        let (later_sender, later_receiver) = mpsc::channel();
        let later = waiting_query(later_sender);
        assert!(deadlines.has_scheduled(&later, Duration::from_secs(10)));
        let (sooner_sender, sooner_receiver) = mpsc::channel();
        let sooner = waiting_query(sooner_sender);
        assert!(deadlines.has_scheduled(&sooner, Duration::from_millis(20)));
        assert_eq!(
            sooner_receiver.recv_timeout(Duration::from_secs(1)),
            Ok(true)
        );
        sooner.stop(ToastOutcome::TimedOut);
        assert_eq!(sooner_receiver.try_recv(), Err(TryRecvError::Disconnected));
        deadlines.forget(&later);
        assert!(deadlines.waiting().queries.is_empty());
        assert_eq!(later_receiver.try_recv(), Err(TryRecvError::Empty));
        let (answered_sender, answered_receiver) = mpsc::channel();
        let answered = waiting_query(answered_sender);
        assert!(deadlines.has_scheduled(&answered, Duration::from_millis(20)));
        deadlines.forget(&answered);
        assert_eq!(
            answered_receiver.recv_timeout(Duration::from_millis(200)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        let started = std::time::Instant::now();
        while deadlines.waiting().is_running {
            assert!(
                started.elapsed() < Duration::from_secs(15),
                "the timer thread ends"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
