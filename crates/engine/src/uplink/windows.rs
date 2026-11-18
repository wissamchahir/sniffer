#[cfg(test)]
mod tests;

use std::ptr;

use sniffer_bindings::{
    ConnectionProfile, ERROR_ACCESS_DENIED, ERROR_SUCCESS, Error, GUID, HANDLE, NetworkInformation,
    NetworkOperatorTetheringManager, TetheringCapability, WLAN_CONNECTION_ATTRIBUTES,
    WlanCloseHandle, WlanFreeMemory, WlanOpenHandle, WlanQueryInterface,
    wlan_intf_opcode_current_connection,
};

use super::{Capability, Signal, Survey, Tethering, Uplink};
use crate::apartment;
use crate::message::Message;

const WLAN_CLIENT_VERSION: u32 = 2;
const FULL_SIGNAL: u32 = 100;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WindowsSurvey;

impl Survey for WindowsSurvey {
    fn read(&self) -> Uplink {
        if let Err(problem) = apartment::keep() {
            return unreadable(&problem);
        }
        match NetworkInformation::GetInternetConnectionProfile() {
            Ok(profile) => Uplink {
                hotspot: hotspot_of(&profile),
                signal: signal_of(&profile),
            },
            Err(error) if error == Error::empty() => Uplink::default(),
            Err(error) => unreadable(&Message::new(error.to_string())),
        }
    }
}

struct Client(HANDLE);

impl Drop for Client {
    fn drop(&mut self) {
        unsafe { WlanCloseHandle(self.0, None) };
    }
}

struct Attributes(*mut WLAN_CONNECTION_ATTRIBUTES);

impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe { WlanFreeMemory(self.0.cast_const().cast()) };
    }
}

fn unreadable(problem: &Message) -> Uplink {
    Uplink {
        hotspot: Tethering::Unreadable(problem.clone()),
        signal: Signal::Unreadable(problem.clone()),
    }
}

fn capability_of(capability: TetheringCapability) -> Capability {
    match capability {
        TetheringCapability::Enabled => Capability::Enabled,
        TetheringCapability::DisabledByGroupPolicy => Capability::GroupPolicy,
        TetheringCapability::DisabledByHardwareLimitation => Capability::Hardware,
        TetheringCapability::DisabledByOperator => Capability::Operator,
        TetheringCapability::DisabledBySku => Capability::Sku,
        TetheringCapability::DisabledByRequiredAppNotInstalled => Capability::RequiredAppMissing,
        TetheringCapability::DisabledDueToUnknownCause => Capability::UnknownCause,
        TetheringCapability::DisabledBySystemCapability => Capability::SystemCapability,
        TetheringCapability(other) => Capability::Unlisted(other),
    }
}

fn hotspot_of(profile: &ConnectionProfile) -> Tethering {
    let capability =
        match NetworkOperatorTetheringManager::GetTetheringCapabilityFromConnectionProfile(profile)
        {
            Ok(capability) => capability_of(capability),
            Err(error) => return Tethering::Unreadable(Message::new(error.to_string())),
        };
    match NetworkOperatorTetheringManager::IsNoConnectionsTimeoutEnabled() {
        Ok(is_timeout_on) => Tethering::Read {
            capability,
            is_timeout_on,
        },
        Err(error) => Tethering::Unreadable(Message::new(error.to_string())),
    }
}

fn signal_of(profile: &ConnectionProfile) -> Signal {
    match profile.IsWlanConnectionProfile() {
        Ok(true) => {}
        Ok(false) => return Signal::Absent,
        Err(error) => return Signal::Unreadable(Message::new(error.to_string())),
    }
    let interface = match profile
        .NetworkAdapter()
        .and_then(|adapter| adapter.NetworkAdapterId())
    {
        Ok(interface) => interface,
        Err(error) => return Signal::Unreadable(Message::new(error.to_string())),
    };
    quality_of(&interface)
}

fn signal_of_failure(status: u32) -> Signal {
    if status == ERROR_ACCESS_DENIED.cast_unsigned() {
        Signal::NeedsLocation
    } else {
        Signal::Unreadable(Message::of_system_error(status))
    }
}

fn quality_of(interface: &GUID) -> Signal {
    let mut negotiated = 0;
    let mut handle = HANDLE::default();
    let opened = unsafe {
        WlanOpenHandle(
            WLAN_CLIENT_VERSION,
            None,
            &raw mut negotiated,
            &raw mut handle,
        )
    };
    if opened != ERROR_SUCCESS.cast_unsigned() {
        return Signal::Unreadable(Message::of_system_error(opened));
    }
    let client = Client(handle);
    let mut size = 0;
    let mut data = ptr::null_mut();
    let queried = unsafe {
        WlanQueryInterface(
            client.0,
            interface,
            wlan_intf_opcode_current_connection,
            None,
            &raw mut size,
            &raw mut data,
            None,
        )
    };
    if queried != ERROR_SUCCESS.cast_unsigned() {
        return signal_of_failure(queried);
    }
    let attributes = Attributes(data.cast());
    match unsafe { attributes.0.as_ref() } {
        Some(connection) => Signal::Percent(percent_of(
            connection.wlanAssociationAttributes.wlanSignalQuality.0,
        )),
        None => Signal::Absent,
    }
}

fn percent_of(quality: u32) -> u8 {
    u8::try_from(quality.min(FULL_SIGNAL)).unwrap_or(u8::MAX)
}
