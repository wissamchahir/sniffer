use std::fmt::{self, Debug, Formatter};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

use sniffer_bindings::{
    BOOL, EventRevoker, SPI_GETCLIENTAREAANIMATION, SystemParametersInfoW, UISettings,
};

use super::{Motion, TextScale};
use crate::apartment;
use crate::message::Message;

pub struct TextScaleWatch {
    settings: UISettings,
    #[expect(
        dead_code,
        reason = "dropping the revoker stops Windows calling the handler, so the watch only holds it"
    )]
    revoker: EventRevoker,
    latest: Arc<AtomicU16>,
    reported: TextScale,
}

impl TextScaleWatch {
    pub fn start() -> Result<Self, Message> {
        let settings = system_settings()?;
        let reported = scale_of(&settings)?;
        let latest = Arc::new(AtomicU16::new(reported.percent()));
        let written = Arc::clone(&latest);
        let revoker = settings
            .TextScaleFactorChanged(move |sender, _| {
                if let Some(Ok(scale)) = sender.as_ref().map(scale_of) {
                    written.store(scale.percent(), Ordering::Relaxed);
                }
            })
            .map_err(|error| Message::new(error.message()))?;
        Ok(Self {
            settings,
            revoker,
            latest,
            reported,
        })
    }

    pub fn changed(&mut self) -> Option<TextScale> {
        let latest = TextScale::of_percent(self.latest.load(Ordering::Relaxed));
        if latest == self.reported {
            return None;
        }
        self.reported = latest;
        Some(latest)
    }
}

impl Debug for TextScaleWatch {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TextScaleWatch")
            .field("settings", &self.settings)
            .field("reported", &self.reported)
            .finish_non_exhaustive()
    }
}

pub(super) fn text_scale() -> Result<TextScale, Message> {
    scale_of(&system_settings()?)
}

fn system_settings() -> Result<UISettings, Message> {
    apartment::keep()?;
    UISettings::new().map_err(|error| Message::new(error.message()))
}

fn scale_of(settings: &UISettings) -> Result<TextScale, Message> {
    settings
        .TextScaleFactor()
        .map(TextScale::of_factor)
        .map_err(|error| Message::new(error.message()))
}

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

    use super::{Motion, TextScale, TextScaleWatch, motion, text_scale};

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

    #[test]
    fn reads_the_text_size_windows_powershell_reports() {
        let output = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Windows.UI.ViewManagement.UISettings, Windows.UI.ViewManagement, ContentType = WindowsRuntime] | Out-Null; [Globalization.CultureInfo]::InvariantCulture | ForEach-Object { (New-Object Windows.UI.ViewManagement.UISettings).TextScaleFactor.ToString($_) }",
            ])
            .output()
            .expect("PowerShell runs");
        assert!(output.status.success(), "PowerShell reads the setting");
        let factor = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse::<f64>()
            .expect("PowerShell prints the factor");
        assert_eq!(text_scale(), Ok(TextScale::of_factor(factor)));
    }

    #[test]
    fn a_text_scale_watch_reports_nothing_until_the_size_changes() {
        let mut watch = TextScaleWatch::start().expect("the watch starts");
        assert_eq!(watch.changed(), None);
        assert!(format!("{watch:?}").starts_with("TextScaleWatch"));
    }
}
