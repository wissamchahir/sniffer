use sniffer_bindings::{BOOL, SPI_GETCLIENTAREAANIMATION, SystemParametersInfoW};

use super::Motion;
use crate::message::Message;

pub(super) fn motion() -> Result<Motion, Message> {
    let mut is_animated = BOOL(0);
    unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION.cast_unsigned(),
            0,
            (&raw mut is_animated).cast(),
            0,
        )
    }
    .ok()
    .map_err(|error| Message::new(error.message()))?;
    Ok(Motion::of(is_animated.as_bool()))
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::{Motion, motion};

    #[test]
    fn reads_the_animation_setting_dot_net_reports() {
        let output = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Add-Type -AssemblyName PresentationFramework; [System.Windows.SystemParameters]::ClientAreaAnimation",
            ])
            .output()
            .expect("PowerShell runs");
        assert!(output.status.success(), "PowerShell reads the setting");
        let is_animated = String::from_utf8_lossy(&output.stdout).trim() == "True";
        assert_eq!(motion(), Ok(Motion::of(is_animated)));
    }
}
