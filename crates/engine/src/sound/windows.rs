use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use sniffer_bindings::{
    HKEY_CURRENT_USER, PCWSTR, PlaySoundW, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegGetValueW,
    SND_ASYNC, SND_MEMORY, SND_NODEFAULT, w,
};

use super::{Unplayed, scaled};
use crate::alerts::Volume;
use crate::message::Message;

const NOTIFICATION: PCWSTR =
    w!("AppEvents\\Schemes\\Apps\\.Default\\Notification.Default\\.Current");
const LONGEST_PATH: usize = 0x7FFF;

static PLAYING: Mutex<Vec<u8>> = Mutex::new(Vec::new());

pub fn play(volume: Volume) -> Result<(), Unplayed> {
    if volume.percent() == 0 {
        return Ok(());
    }
    let Some(path) = notification_sound().map_err(Unplayed::Unnamed)? else {
        return Ok(());
    };
    let wave = fs::read(&path).map_err(|error| Unplayed::Unread(Message::of_io(&error)))?;
    let quieter = scaled(&wave, volume).unwrap_or(wave);
    let mut playing = PLAYING.lock().map_err(|_poisoned| Unplayed::Poisoned)?;
    let _stopped = unsafe { PlaySoundW(PCWSTR::null(), None, 0) };
    *playing = quieter;
    let flags = SND_MEMORY | SND_ASYNC | SND_NODEFAULT;
    let is_playing =
        unsafe { PlaySoundW(PCWSTR(playing.as_ptr().cast()), None, flags.cast_unsigned()) };
    if is_playing.as_bool() {
        Ok(())
    } else {
        Err(Unplayed::Refused)
    }
}

fn notification_sound() -> Result<Option<PathBuf>, Message> {
    let mut buffer = vec![0_u16; LONGEST_PATH];
    let mut size = u32::try_from(buffer.len().saturating_mul(size_of::<u16>())).unwrap_or(u32::MAX);
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            NOTIFICATION,
            PCWSTR::null(),
            (RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ).cast_unsigned(),
            None,
            Some(buffer.as_mut_ptr().cast()),
            Some(&raw mut size),
        )
    };
    if status.0 != 0_i32 {
        return Err(Message::Code(status.0));
    }
    let units = usize::try_from(size)
        .unwrap_or_default()
        .checked_div(size_of::<u16>())
        .unwrap_or_default();
    let path = String::from_utf16_lossy(buffer.get(..units.saturating_sub(1)).unwrap_or_default());
    Ok((!path.is_empty()).then(|| PathBuf::from(path)))
}

#[cfg(test)]
mod tests {
    use super::{notification_sound, play};
    use crate::alerts::Volume;

    #[test]
    fn finds_the_sound_windows_plays_for_a_notification_with_windows() {
        let found = notification_sound().expect("Windows names a notification sound");
        if let Some(path) = found {
            assert!(path.is_file(), "{}", path.display());
            assert!(
                path.extension()
                    .is_some_and(|extension| extension.eq_ignore_ascii_case("wav")),
                "{}",
                path.display()
            );
        }
    }

    #[test]
    fn plays_nothing_at_no_volume_with_windows() {
        assert_eq!(play(Volume::new(0).expect("0 is a volume")), Ok(()));
    }
}
