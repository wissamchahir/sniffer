use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fmt;
use std::mem;
use std::ops::Deref;
use std::panic::{self, AssertUnwindSafe};
use std::ptr;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use sniffer_bindings::PWSTR;
use sniffer_bindings::as_u16;
use sniffer_bindings::{
    CancelMibChangeNotify2, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
    NotifyNetworkConnectivityHintChange, NotifyUnicastIpAddressChange,
};
use sniffer_bindings::{
    DNS_PROTOCOL_TCP, DNS_QUERY_RAW_CANCEL, DNS_QUERY_RAW_REQUEST, DNS_QUERY_RAW_REQUEST_VERSION1,
    DNS_QUERY_RAW_RESULT, DNS_QUERY_RAW_RESULTS_VERSION1, DnsCancelQueryRaw, DnsQueryRaw,
    DnsQueryRawResultFree,
};
use sniffer_bindings::{DNS_REQUEST_PENDING, HANDLE};
use sniffer_bindings::{NL_NETWORK_CONNECTIVITY_HINT, NO_ERROR, NTSTATUS};

use crate::lock::Recovered as _;
use crate::service::{Cause, cause_of};

pub(crate) const QUERY_TIMEOUT: Duration = Duration::from_secs(10);

thread_local! {
    static RUNNING: Cell<*const c_void> = const { Cell::new(ptr::null()) };
}

pub(crate) struct CallbackRegistration<Callback: Send + Sync + 'static> {
    handle: HANDLE,
    callback: *mut Callback,
}

unsafe impl<Callback: Send + Sync + 'static> Send for CallbackRegistration<Callback> {}

impl<Callback: Send + Sync + 'static> CallbackRegistration<Callback> {
    pub(crate) fn start(
        callback: Callback,
        register: impl FnOnce(*const Callback, &mut HANDLE) -> NTSTATUS,
    ) -> Option<Self> {
        let callback_pointer = Box::into_raw(Box::new(callback));
        let mut handle = ptr::null_mut();
        if register(callback_pointer.cast_const(), &mut handle).0 != NO_ERROR {
            drop(unsafe { Box::from_raw(callback_pointer) });
            return None;
        }
        Some(Self {
            handle,
            callback: callback_pointer,
        })
    }

    unsafe fn deliver(context: *const c_void, notify: impl FnOnce(&Callback)) {
        let callback = unsafe { &*context.cast::<Callback>() };
        let outer = RUNNING.replace(context);
        drop(panic::catch_unwind(AssertUnwindSafe(|| notify(callback))));
        RUNNING.set(outer);
    }
}

impl<Callback: Send + Sync + 'static> Drop for CallbackRegistration<Callback> {
    fn drop(&mut self) {
        let cancellation = Cancellation {
            handle: self.handle,
            callback: self.callback,
        };
        if RUNNING.get() == self.callback.cast_const().cast() {
            drop(thread::Builder::new().spawn(move || cancellation.run()));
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
        if unsafe { CancelMibChangeNotify2(self.handle) }.0 == NO_ERROR {
            drop(unsafe { Box::from_raw(self.callback) });
        }
    }
}

type AddressCallback = Box<dyn Fn() + Send + Sync>;

pub(crate) struct AddressChanges {
    _registration: CallbackRegistration<AddressCallback>,
}

impl fmt::Debug for AddressChanges {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AddressChanges")
            .finish_non_exhaustive()
    }
}

impl AddressChanges {
    pub(crate) fn start(
        on_change: impl Fn() + Send + Sync + 'static,
        on_failure: impl Fn(Cause) + Send + Sync + 'static,
    ) -> Option<Self> {
        let callback: AddressCallback = Box::new(move || {
            if let Err(payload) = panic::catch_unwind(AssertUnwindSafe(&on_change)) {
                on_failure(cause_of(payload.as_ref()));
            }
        });
        let registration =
            CallbackRegistration::start(callback, |registered_callback, handle| unsafe {
                NotifyUnicastIpAddressChange(
                    as_u16::AF_INET,
                    Some(address_changed),
                    Some(registered_callback.cast_mut().cast()),
                    u8::from(true),
                    handle,
                )
            })?;
        Some(Self {
            _registration: registration,
        })
    }
}

type ConnectivityCallback = Box<dyn Fn(NL_NETWORK_CONNECTIVITY_HINT) + Send + Sync>;

pub(crate) struct ConnectivityChanges {
    _registration: CallbackRegistration<ConnectivityCallback>,
}

impl fmt::Debug for ConnectivityChanges {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectivityChanges")
            .finish_non_exhaustive()
    }
}

impl ConnectivityChanges {
    pub(crate) fn start(
        on_change: impl Fn(NL_NETWORK_CONNECTIVITY_HINT) + Send + Sync + 'static,
    ) -> Option<Self> {
        let callback: ConnectivityCallback = Box::new(on_change);
        let registration =
            CallbackRegistration::start(callback, |registered_callback, handle| unsafe {
                NotifyNetworkConnectivityHintChange(
                    Some(connectivity_changed),
                    Some(registered_callback.cast_mut().cast()),
                    u8::from(true),
                    handle,
                )
            })?;
        Some(Self {
            _registration: registration,
        })
    }
}

pub(crate) struct DnsResult<'result>(&'result DNS_QUERY_RAW_RESULT);

impl Deref for DnsResult<'_> {
    type Target = DNS_QUERY_RAW_RESULT;

    fn deref(&self) -> &Self::Target {
        self.0
    }
}

pub(crate) enum DnsOutcome<'result> {
    Answered(DnsResult<'result>),
    Missing,
    Refused(i32),
    TimedOut,
}

type DnsAnswer = Box<dyn for<'result> FnOnce(DnsOutcome<'result>) + Send>;

struct DnsQuery {
    name: Vec<u16>,
    deadlines: Arc<Deadlines>,
    answer: Mutex<Option<DnsAnswer>>,
    cancel: Mutex<Option<Box<DNS_QUERY_RAW_CANCEL>>>,
    deadline: Mutex<Option<Deadline>>,
}

type Deadline = (Instant, u64);

struct Waiting {
    queries: BTreeMap<Deadline, Weak<DnsQuery>>,
    next: u64,
    timer: Option<JoinHandle<()>>,
}

pub(crate) struct Deadlines {
    name: &'static str,
    waiting: Mutex<Waiting>,
    changed: Condvar,
}

impl Deadlines {
    pub(crate) const fn new(name: &'static str) -> Self {
        Self {
            name,
            waiting: Mutex::new(Waiting {
                queries: BTreeMap::new(),
                next: 0,
                timer: None,
            }),
            changed: Condvar::new(),
        }
    }

    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().recovered()
    }

    fn has_scheduled(self: &Arc<Self>, query: &Arc<DnsQuery>, after: Duration) -> bool {
        let now = Instant::now();
        let at = now.checked_add(after).unwrap_or(now);
        let mut waiting = self.waiting();
        let deadline = (at, waiting.next);
        waiting.next = waiting.next.wrapping_add(1);
        if waiting.timer.is_none() {
            let deadlines = Arc::clone(self);
            let Ok(timer) = thread::Builder::new()
                .name(self.name.to_owned())
                .spawn(move || deadlines.run())
            else {
                return false;
            };
            waiting.timer = Some(timer);
        }
        let is_first = waiting
            .queries
            .first_key_value()
            .is_none_or(|(first, _)| deadline < *first);
        waiting.queries.insert(deadline, Arc::downgrade(query));
        *query.deadline.lock().recovered() = Some(deadline);
        drop(waiting);
        if is_first {
            self.changed.notify_one();
        }
        true
    }

    fn forget(&self, query: &DnsQuery) {
        let deadline = query.deadline.lock().recovered().take();
        if let Some(pending_deadline) = deadline {
            self.waiting().queries.remove(&pending_deadline);
        }
    }

    fn run(&self) {
        let mut waiting = self.waiting();
        loop {
            let now = Instant::now();
            let later = waiting.queries.split_off(&(now, u64::MAX));
            let due = mem::replace(&mut waiting.queries, later);
            if !due.is_empty() {
                drop(waiting);
                for query in due.into_values().filter_map(|query| query.upgrade()) {
                    query.stop(DnsOutcome::TimedOut);
                }
                waiting = self.waiting();
                continue;
            }
            let Some(((first, _), _)) = waiting.queries.first_key_value() else {
                waiting.timer = None;
                return;
            };
            let wait = first.saturating_duration_since(now);
            (waiting, _) = self.changed.wait_timeout(waiting, wait).recovered();
        }
    }
}

impl DnsQuery {
    fn stop(&self, outcome: DnsOutcome<'_>) {
        let answer = self.answer.lock().recovered().take();
        let Some(pending_answer) = answer else {
            return;
        };
        let cancel = self.cancel.lock().recovered();
        if let Some(cancel_pointer) = cancel.as_ref() {
            let _ignored = unsafe { DnsCancelQueryRaw(&raw const **cancel_pointer) };
        }
        drop(panic::catch_unwind(AssertUnwindSafe(|| {
            pending_answer(outcome);
        })));
    }
}

unsafe extern "system" fn address_changed(
    context: *mut c_void,
    _row: *mut MIB_UNICASTIPADDRESS_ROW,
    _change: MIB_NOTIFICATION_TYPE,
) {
    unsafe { CallbackRegistration::<AddressCallback>::deliver(context, |callback| callback()) };
}

unsafe extern "system" fn connectivity_changed(
    context: *mut c_void,
    hint: NL_NETWORK_CONNECTIVITY_HINT,
) {
    unsafe {
        CallbackRegistration::<ConnectivityCallback>::deliver(context, |callback| callback(hint));
    }
}

pub(crate) fn query(
    deadlines: &Arc<Deadlines>,
    name: &str,
    question_type: u16,
    options: u64,
    answer: impl for<'result> FnOnce(DnsOutcome<'result>) + Send + 'static,
) {
    let query = Arc::new(DnsQuery {
        name: name.encode_utf16().chain([0]).collect(),
        deadlines: Arc::clone(deadlines),
        answer: Mutex::new(Some(Box::new(answer))),
        cancel: Mutex::new(None),
        deadline: Mutex::new(None),
    });
    let context = Arc::into_raw(Arc::clone(&query));
    let mut cancel = Box::new(DNS_QUERY_RAW_CANCEL::default());
    let request = DNS_QUERY_RAW_REQUEST {
        version: DNS_QUERY_RAW_REQUEST_VERSION1.cast_unsigned(),
        resultsVersion: DNS_QUERY_RAW_RESULTS_VERSION1.cast_unsigned(),
        dnsQueryName: PWSTR(query.name.as_ptr().cast_mut()),
        dnsQueryType: question_type,
        queryOptions: options,
        queryCompletionCallback: Some(answered),
        queryContext: context.cast_mut().cast(),
        protocol: DNS_PROTOCOL_TCP.cast_unsigned(),
        ..DNS_QUERY_RAW_REQUEST::default()
    };
    let status = unsafe { DnsQueryRaw(&raw const request, &raw mut *cancel) };
    if status != DNS_REQUEST_PENDING {
        drop(unsafe { Arc::from_raw(context) });
        query.stop(DnsOutcome::Refused(status));
        return;
    }
    *query.cancel.lock().recovered() = Some(cancel);
    if !deadlines.has_scheduled(&query, QUERY_TIMEOUT) {
        query.stop(DnsOutcome::TimedOut);
    }
}

unsafe extern "system" fn answered(context: *const c_void, results: *const DNS_QUERY_RAW_RESULT) {
    let query = unsafe { Arc::from_raw(context.cast::<DnsQuery>()) };
    query.deadlines.forget(&query);
    let answer = query.answer.lock().recovered().take();
    if let Some(pending_answer) = answer {
        let outcome = match unsafe { results.as_ref() } {
            Some(result) => DnsOutcome::Answered(DnsResult(result)),
            None => DnsOutcome::Missing,
        };
        drop(panic::catch_unwind(AssertUnwindSafe(|| {
            pending_answer(outcome);
        })));
    }
    if !results.is_null() {
        unsafe { DnsQueryRawResultFree(results.cast_mut()) };
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::c_void;
    use std::mem::ManuallyDrop;
    use std::ptr;
    use std::sync::mpsc::{self, RecvTimeoutError, TryRecvError};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use sniffer_bindings::PWSTR;
    use sniffer_bindings::as_u16;
    use sniffer_bindings::{CloseHandle, INVALID_HANDLE_VALUE, LocalFree};
    use sniffer_bindings::{
        CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
    };
    use sniffer_bindings::{
        DNS_QUERY_NO_MULTICAST, DNS_QUERY_NO_NETBT, DNS_QUERY_TREAT_AS_FQDN, DNS_QUERY_WIRE_ONLY,
    };
    use sniffer_bindings::{
        GetCurrentProcessId, GetThreadDescription, OpenThread, THREAD_QUERY_LIMITED_INFORMATION,
    };
    use sniffer_bindings::{
        MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, NotifyUnicastIpAddressChange,
    };

    use crate::lock::Recovered as _;
    use crate::message::Message;
    use crate::service::Cause;
    use crate::testing::PATIENCE;

    use super::{
        AddressCallback, AddressChanges, CallbackRegistration, ConnectivityChanges, Deadlines,
        DnsOutcome, DnsQuery, address_changed, answered, query,
    };

    fn description_of(thread_id: u32) -> Option<String> {
        let thread = unsafe {
            OpenThread(
                THREAD_QUERY_LIMITED_INFORMATION.cast_unsigned(),
                false,
                thread_id,
            )
        };
        if thread.is_null() {
            return None;
        }
        let mut thread_description = PWSTR::null();
        let description = unsafe { GetThreadDescription(thread, &raw mut thread_description) }
            .ok()
            .ok();
        let text = description.and_then(|()| {
            let text = unsafe { thread_description.to_string() }.ok();
            unsafe { LocalFree(thread_description.0.cast()) };
            text
        });
        let _ignored = unsafe { CloseHandle(thread) };
        text
    }

    fn threads_named(name: &str) -> usize {
        let process = unsafe { GetCurrentProcessId() };
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD.cast_unsigned(), 0) };
        assert_ne!(snapshot, INVALID_HANDLE_VALUE, "a thread snapshot");
        let mut entry = THREADENTRY32 {
            dwSize: u32::try_from(size_of::<THREADENTRY32>()).expect("a small entry"),
            ..THREADENTRY32::default()
        };
        let mut count = 0;
        let mut found = unsafe { Thread32First(snapshot, &raw mut entry) };
        while found.as_bool() {
            if entry.th32OwnerProcessID == process
                && description_of(entry.th32ThreadID).is_some_and(|description| description == name)
            {
                count = usize::saturating_add(count, 1);
            }
            found = unsafe { Thread32Next(snapshot, &raw mut entry) };
        }
        let _ignored = unsafe { CloseHandle(snapshot) };
        count
    }

    #[test]
    fn holds_one_timer_thread_for_a_hundred_answered_questions() {
        let options = u64::from(
            (DNS_QUERY_WIRE_ONLY
                | DNS_QUERY_NO_NETBT
                | DNS_QUERY_NO_MULTICAST
                | DNS_QUERY_TREAT_AS_FQDN)
                .cast_unsigned(),
        );
        let deadlines = Arc::new(Deadlines::new("test-hundred-answers"));
        for _ in 0_i32..100_i32 {
            let (sender, receiver) = mpsc::channel();
            query(
                &deadlines,
                "localhost",
                as_u16::DNS_TYPE_A,
                options,
                move |outcome| {
                    sender
                        .send(matches!(outcome, DnsOutcome::Answered(_)))
                        .unwrap_or_default();
                },
            );
            assert_eq!(receiver.recv_timeout(PATIENCE), Ok(true));
        }
        let timers = threads_named("test-hundred-answers");
        assert!(timers <= 1, "{timers} timer threads");
    }

    unsafe extern "system" fn never_called(
        _callback: *mut c_void,
        _row: *mut MIB_UNICASTIPADDRESS_ROW,
        _change: MIB_NOTIFICATION_TYPE,
    ) {
    }

    #[test]
    fn releases_the_callback_of_a_registration_windows_refuses() {
        let (sender, receiver) = mpsc::channel::<()>();
        let registration = CallbackRegistration::start(sender, |callback, handle| unsafe {
            NotifyUnicastIpAddressChange(
                as_u16::AF_APPLETALK,
                Some(never_called),
                Some(callback.cast_mut().cast()),
                u8::from(true),
                handle,
            )
        });
        assert_eq!(registration.map(drop), None);
        assert_eq!(receiver.try_recv(), Err(TryRecvError::Disconnected));
    }

    #[test]
    fn keeps_running_when_an_address_change_panics() {
        let (sender, receiver) = mpsc::channel::<()>();
        let callback: AddressCallback = Box::new(move || {
            sender.send(()).unwrap_or_default();
            panic!("an address change that panics");
        });
        let registration: CallbackRegistration<AddressCallback> = CallbackRegistration {
            handle: ptr::null_mut(),
            callback: Box::into_raw(Box::new(callback)),
        };
        unsafe {
            address_changed(registration.callback.cast(), ptr::null_mut(), 0);
        }
        assert_eq!(receiver.try_recv(), Ok(()));
        let _ignored = ManuallyDrop::new(registration);
    }

    #[test]
    #[expect(
        clippy::used_underscore_binding,
        reason = "the registration field is named for being unread outside this test"
    )]
    fn reports_the_cause_of_an_address_change_that_panics_and_keeps_delivering() {
        let (failures, failed) = mpsc::channel();
        let shared_failures = Mutex::new(failures);
        let (changes, change_heard) = mpsc::channel();
        let shared_changes = Mutex::new(changes);
        let watch = AddressChanges::start(
            move || {
                drop(
                    shared_changes
                        .lock()
                        .map(|locked_changes| locked_changes.send(())),
                );
                panic!("an address change that panics");
            },
            move |cause| {
                drop(
                    shared_failures
                        .lock()
                        .map(|locked_failures| locked_failures.send(cause)),
                );
            },
        )
        .expect("Windows accepts the address watch");
        let cause = failed
            .recv_timeout(PATIENCE)
            .expect("the failure is reported");
        assert_eq!(
            cause,
            Cause::Said(Message::new("an address change that panics"))
        );
        assert_eq!(change_heard.recv_timeout(PATIENCE), Ok(()));
        unsafe {
            address_changed(watch._registration.callback.cast(), ptr::null_mut(), 0);
        }
        let second = failed
            .recv_timeout(PATIENCE)
            .expect("a later failure is reported too");
        assert_eq!(
            second,
            Cause::Said(Message::new("an address change that panics"))
        );
        drop(watch);
    }

    #[test]
    fn keeps_running_when_a_dns_answer_panics() {
        let query = Arc::new(DnsQuery {
            name: Vec::new(),
            deadlines: Arc::new(Deadlines::new("test-panicking-answer")),
            answer: Mutex::new(Some(Box::new(|_: DnsOutcome<'_>| {
                panic!("a DNS answer that panics");
            }))),
            cancel: Mutex::new(None),
            deadline: Mutex::new(None),
        });
        let context = Arc::into_raw(Arc::clone(&query)).cast();
        unsafe { answered(context, ptr::null()) };
        assert_eq!(query.answer.lock().recovered().as_ref().map(drop), None);
    }

    fn waiting_query(deadlines: &Arc<Deadlines>, outcomes: mpsc::Sender<bool>) -> Arc<DnsQuery> {
        Arc::new(DnsQuery {
            name: Vec::new(),
            deadlines: Arc::clone(deadlines),
            answer: Mutex::new(Some(Box::new(move |outcome: DnsOutcome<'_>| {
                outcomes
                    .send(matches!(outcome, DnsOutcome::TimedOut))
                    .unwrap_or_default();
            }))),
            cancel: Mutex::new(None),
            deadline: Mutex::new(None),
        })
    }

    fn has_ended(deadlines: &Deadlines) -> bool {
        let Some(timer) = deadlines.waiting().timer.take() else {
            return true;
        };
        let (ended, has_ended) = mpsc::channel();
        thread::spawn(move || {
            ended.send(timer.join().is_ok()).unwrap_or_default();
        });
        has_ended.recv_timeout(PATIENCE) == Ok(true)
    }

    #[test]
    fn delivers_a_timeout_once_when_no_answer_comes() {
        let deadlines = Arc::new(Deadlines::new("test-timeout-once"));
        let (later_sender, later_receiver) = mpsc::channel();
        let later = waiting_query(&deadlines, later_sender);
        assert!(deadlines.has_scheduled(&later, Duration::from_secs(10)));
        let (sooner_sender, sooner_receiver) = mpsc::channel();
        let sooner = waiting_query(&deadlines, sooner_sender);
        assert!(deadlines.has_scheduled(&sooner, Duration::from_millis(20)));
        assert_eq!(sooner_receiver.recv_timeout(PATIENCE), Ok(true));
        sooner.stop(DnsOutcome::TimedOut);
        assert_eq!(
            sooner_receiver.recv_timeout(PATIENCE),
            Err(RecvTimeoutError::Disconnected)
        );
        deadlines.forget(&later);
        assert!(deadlines.waiting().queries.is_empty());
        assert_eq!(later_receiver.try_recv(), Err(TryRecvError::Empty));
        let (answered_sender, answered_receiver) = mpsc::channel();
        let answered = waiting_query(&deadlines, answered_sender);
        assert!(deadlines.has_scheduled(&answered, Duration::from_millis(20)));
        deadlines.forget(&answered);
        assert!(has_ended(&deadlines), "the timer thread ends");
        assert_eq!(answered_receiver.try_recv(), Err(TryRecvError::Empty));
    }

    #[test]
    fn prints_each_registration_without_what_it_holds() {
        let addresses =
            AddressChanges::start(|| {}, |_| {}).expect("Windows accepts the address watch");
        assert_eq!(format!("{addresses:?}"), "AddressChanges { .. }");
        let connectivity =
            ConnectivityChanges::start(|_| {}).expect("Windows accepts the connectivity watch");
        assert_eq!(format!("{connectivity:?}"), "ConnectivityChanges { .. }");
    }
}
