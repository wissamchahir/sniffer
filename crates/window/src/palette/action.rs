#![expect(
    clippy::derive_partial_eq_without_eq,
    reason = "gpui's actions macro derives only partial equality for each action"
)]

use crate::keymap::Keys;

gpui::actions!(
    sniffer,
    [
        Quit,
        ListNext,
        ListPrevious,
        ListPageDown,
        ListPageUp,
        ListFirst,
        ListLast,
        FocusNext,
        FocusPrevious
    ]
);

#[derive(Clone, Debug, PartialEq, gpui::Action)]
#[action(namespace = sniffer, no_json)]
pub(crate) struct Press(pub(crate) Keys);
