use std::sync::mpsc::{self, TryRecvError};
use std::thread;

use sniffer_engine::testing::PATIENCE;

use sniffer_bindings::{
    CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
    SetConsoleCtrlHandler,
};

use super::{FINISH, handler, install, should_stop_on};
use crate::interrupt;

#[test]
fn stops_on_ctrl_c_ctrl_break_and_ctrl_close() {
    assert!(should_stop_on(CTRL_C_EVENT));
    assert!(should_stop_on(CTRL_BREAK_EVENT));
    assert!(should_stop_on(CTRL_CLOSE_EVENT));
    assert!(!should_stop_on(CTRL_LOGOFF_EVENT));
    assert!(!should_stop_on(CTRL_SHUTDOWN_EVENT));
}

#[test]
fn the_close_handler_waits_until_the_command_finishes() {
    let _keep_apart = interrupt::serialize_interrupt_tests();
    interrupt::reset();
    FINISH.state.lock().expect("the finish state").is_finished = false;
    let (sender, receiver) = mpsc::channel();
    let (started_sender, started) = mpsc::channel();
    let handler_thread = thread::spawn(move || {
        started_sender.send(()).unwrap_or_default();
        let answer = unsafe { handler(CTRL_CLOSE_EVENT.cast_unsigned()) };
        sender.send(answer.as_bool()).unwrap_or_default();
    });
    started
        .recv_timeout(PATIENCE)
        .expect("the handler thread starts");
    let state = FINISH.state.lock().expect("the finish state");
    let (waited_state, waited) = FINISH
        .changed
        .wait_timeout_while(state, PATIENCE, |guarded_state| guarded_state.waiting == 0)
        .expect("the finish state");
    assert!(!waited.timed_out(), "the close handler never waited");
    drop(waited_state);
    assert_eq!(
        receiver.try_recv(),
        Err(TryRecvError::Empty),
        "the close handler returned before the command finished"
    );
    FINISH.signal();
    assert_eq!(
        receiver.recv_timeout(PATIENCE),
        Ok(true),
        "the close handler did not return true after the command finished"
    );
    handler_thread.join().expect("the handler thread finishes");
    assert!(
        interrupt::is_requested(),
        "the close handler never asked the command to stop"
    );
    interrupt::reset();
}

#[test]
fn the_handler_stops_the_command_on_ctrl_c_and_passes_a_logoff_on() {
    let _keep_apart = interrupt::serialize_interrupt_tests();
    interrupt::reset();
    let logoff = unsafe { handler(CTRL_LOGOFF_EVENT.cast_unsigned()) };
    assert!(!logoff.as_bool(), "the handler claimed a logoff");
    assert!(!interrupt::is_requested(), "a logoff stopped the command");
    let ctrl_c = unsafe { handler(CTRL_C_EVENT.cast_unsigned()) };
    assert!(ctrl_c.as_bool(), "the handler passed Ctrl+C on");
    assert!(
        interrupt::is_requested(),
        "Ctrl+C never stopped the command"
    );
    interrupt::reset();
}

#[test]
fn install_registers_the_handler_with_windows() {
    let _keep_apart = interrupt::serialize_interrupt_tests();
    assert!(
        !unsafe { SetConsoleCtrlHandler(Some(handler), false) }.as_bool(),
        "Windows removed a handler that nothing registered"
    );
    install();
    assert!(
        unsafe { SetConsoleCtrlHandler(Some(handler), false) }.as_bool(),
        "Windows had no handler to remove after install"
    );
}
