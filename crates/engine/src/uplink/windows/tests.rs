use sniffer_bindings::{ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, TetheringCapability};

use super::{WindowsSurvey, capability_of, percent_of, signal_of_failure};
use crate::message::Message;
use crate::uplink::{Capability, Signal, Survey as _, Tethering};

#[test]
fn names_each_capability_windows_defines_and_keeps_any_newer_one() {
    let named = [
        (TetheringCapability::Enabled, Capability::Enabled),
        (
            TetheringCapability::DisabledByGroupPolicy,
            Capability::GroupPolicy,
        ),
        (
            TetheringCapability::DisabledByHardwareLimitation,
            Capability::Hardware,
        ),
        (
            TetheringCapability::DisabledByOperator,
            Capability::Operator,
        ),
        (TetheringCapability::DisabledBySku, Capability::Sku),
        (
            TetheringCapability::DisabledByRequiredAppNotInstalled,
            Capability::RequiredAppMissing,
        ),
        (
            TetheringCapability::DisabledDueToUnknownCause,
            Capability::UnknownCause,
        ),
        (
            TetheringCapability::DisabledBySystemCapability,
            Capability::SystemCapability,
        ),
        (TetheringCapability(8), Capability::Unlisted(8)),
    ];
    for (windows, expected) in named {
        assert_eq!(capability_of(windows), expected, "{windows:?}");
    }
}

#[test]
fn reads_the_signal_as_the_percentage_windows_gives_and_never_above_it() {
    assert_eq!(
        [0, 1, 99, 100, 101, u32::MAX].map(percent_of),
        [0, 1, 99, 100, 100, 100]
    );
}

#[test]
fn says_a_refused_signal_needs_location_access_and_any_other_failure_is_unreadable() {
    assert_eq!(
        signal_of_failure(ERROR_ACCESS_DENIED.cast_unsigned()),
        Signal::NeedsLocation
    );
    assert_eq!(
        signal_of_failure(ERROR_INVALID_PARAMETER.cast_unsigned()),
        Signal::Unreadable(Message::of_system_error(
            ERROR_INVALID_PARAMETER.cast_unsigned()
        ))
    );
}

#[test]
fn reads_the_real_hotspot_capability_and_signal_on_every_read_with_windows() {
    for read in 1_u32..=3 {
        let setup = WindowsSurvey.read();
        assert!(
            matches!(setup.hotspot, Tethering::Read { .. }),
            "read {read}: {:?}",
            setup.hotspot
        );
        assert!(
            !matches!(setup.signal, Signal::Unreadable(_)),
            "read {read}: {:?}",
            setup.signal
        );
    }
}
