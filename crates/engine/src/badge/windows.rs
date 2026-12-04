use std::cell::RefCell;
use std::ffi::c_void;
use std::ptr;

use sniffer_bindings::{
    BOOL, CLSCTX_INPROC_SERVER, CoCreateInstance, CreateBitmap, CreateIconIndirect, DeleteObject,
    DestroyIcon, Error, HBITMAP, HICON, HSTRING, HWND, ICONINFO, ITaskbarList3, PCWSTR,
    TaskbarList,
};

use super::{Badge, SIDE, Unshown, pixels};
use crate::apartment;
use crate::message::Message;

const OPAQUE: u8 = u8::MAX;
const MASK_BYTES: usize = SIDE * SIDE / 8;

thread_local! {
    static TASKBAR: RefCell<Option<ITaskbarList3>> = const { RefCell::new(None) };
}

struct Icon(HICON);

impl Drop for Icon {
    fn drop(&mut self) {
        let _destroyed = unsafe { DestroyIcon(self.0) };
    }
}

struct Bitmap(HBITMAP);

impl Drop for Bitmap {
    fn drop(&mut self) {
        let _deleted = unsafe { DeleteObject(self.0.cast()) };
    }
}

pub fn show(window: *mut c_void, badge: Option<&Badge<'_>>) -> Result<(), Unshown> {
    let _kept = apartment::keep();
    let taskbar = taskbar().map_err(|error| Unshown::Taskbar(windows_message(&error)))?;
    let hwnd: HWND = window.cast();
    let shown = match badge {
        None => unsafe { taskbar.SetOverlayIcon(hwnd, ptr::null_mut(), PCWSTR::null()) },
        Some(drawn) => {
            let icon = icon(drawn)?;
            let description = HSTRING::from(drawn.description);
            unsafe { taskbar.SetOverlayIcon(hwnd, icon.0, &description) }
        }
    };
    shown
        .ok()
        .map_err(|error| Unshown::Taskbar(windows_message(&error)))
}

fn taskbar() -> Result<ITaskbarList3, Error> {
    TASKBAR.with_borrow_mut(|kept| {
        if let Some(taskbar) = kept {
            return Ok(taskbar.clone());
        }
        let taskbar: ITaskbarList3 =
            unsafe { CoCreateInstance(&TaskbarList, None, CLSCTX_INPROC_SERVER.cast_unsigned()) }?;
        unsafe { taskbar.HrInit() }.ok()?;
        *kept = Some(taskbar.clone());
        Ok(taskbar)
    })
}

fn windows_message(error: &Error) -> Message {
    Message::new(error.to_string())
}

fn icon(badge: &Badge<'_>) -> Result<Icon, Unshown> {
    let image = pixels(badge.label, badge.colors).ok_or(Unshown::Unlabelled)?;
    let bgra: Vec<u8> = image
        .iter()
        .flat_map(|&[red, green, blue]| [blue, green, red, OPAQUE])
        .collect();
    let mask = [0_u8; MASK_BYTES];
    let side = i32::try_from(SIDE).unwrap_or(i32::MAX);
    let color = Bitmap(unsafe { CreateBitmap(side, side, 1, 32, Some(bgra.as_ptr().cast())) });
    let opaque = Bitmap(unsafe { CreateBitmap(side, side, 1, 1, Some(mask.as_ptr().cast())) });
    if color.0.is_null() || opaque.0.is_null() {
        return Err(Unshown::Drawn(windows_message(&Error::from_thread())));
    }
    let info = ICONINFO {
        fIcon: BOOL::from(true),
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: opaque.0,
        hbmColor: color.0,
    };
    let icon = unsafe { CreateIconIndirect((&raw const info).cast_mut()) };
    if icon.is_null() {
        Err(Unshown::Drawn(windows_message(&Error::from_thread())))
    } else {
        Ok(Icon(icon))
    }
}

#[cfg(test)]
mod tests {
    use super::{icon, taskbar};
    use crate::apartment;
    use crate::badge::{Badge, Colors};
    use sniffer_bindings::E_NOTIMPL;

    #[test]
    fn makes_the_taskbar_and_an_icon_for_a_count_with_windows() {
        let _kept = apartment::keep();
        if let Err(error) = taskbar() {
            assert_eq!(error.code(), E_NOTIMPL);
        }
        let badge = Badge {
            label: "99+",
            description: "99+",
            colors: Colors {
                fill: [200, 30, 30],
                ink: [255, 255, 255],
            },
        };
        assert!(icon(&badge).is_ok());
        assert!(
            icon(&Badge {
                label: "x",
                ..badge
            })
            .is_err()
        );
    }
}
