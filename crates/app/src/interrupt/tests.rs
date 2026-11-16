use sniffer_engine::service::Changes;
use sniffer_engine::test_support::has_rung_already;

use super::{ConsoleListener, is_requested, request, reset, serialize_interrupt_tests};
use crate::command::Listener as _;

#[test]
fn keeps_an_interrupt_that_arrived_before_a_command_listens() {
    let _keep_apart = serialize_interrupt_tests();
    reset();
    assert!(!is_requested());
    request();
    let changes = Changes::default();
    ConsoleListener.listen(&changes.doorbell());
    assert!(is_requested());
    request();
    assert!(has_rung_already(&changes));
    reset();
    assert!(!is_requested());
    ConsoleListener.stop_listening();
    request();
    assert!(!has_rung_already(&changes));
    assert!(is_requested());
    reset();
}
