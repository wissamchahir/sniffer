use std::ffi::c_void;

use windows::Win32::NetworkManagement::IpHelper::NotifyNetworkConnectivityHintChange;
use windows::Win32::Networking::WinSock::NL_NETWORK_CONNECTIVITY_HINT;

use super::Reach;
use crate::notification::Registration;

type Callback = Box<dyn Fn(Reach) + Send + Sync>;

pub struct ConnectivityWatch {
    _registration: Registration<Callback>,
}

impl ConnectivityWatch {
    pub fn start(on_change: impl Fn(Reach) + Send + Sync + 'static) -> Option<Self> {
        let callback: Callback = Box::new(on_change);
        let registration = Registration::start(callback, |callback, handle| unsafe {
            NotifyNetworkConnectivityHintChange(
                Some(connectivity_changed),
                Some(callback.cast()),
                true,
                handle,
            )
        })?;
        Some(Self {
            _registration: registration,
        })
    }
}

unsafe extern "system" fn connectivity_changed(
    callback: *const c_void,
    hint: NL_NETWORK_CONNECTIVITY_HINT,
) {
    unsafe {
        Registration::<Callback>::deliver(callback, |callback| {
            callback(Reach::from_level(hint.ConnectivityLevel.0));
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::time::Duration;

    use windows::Win32::Networking::WinSock::{
        NetworkConnectivityLevelHintConstrainedInternetAccess, NetworkConnectivityLevelHintHidden,
        NetworkConnectivityLevelHintInternetAccess, NetworkConnectivityLevelHintLocalAccess,
        NetworkConnectivityLevelHintNone, NetworkConnectivityLevelHintUnknown,
    };

    use super::{ConnectivityWatch, Reach};

    #[test]
    fn reads_each_level_as_windows_defines_it() {
        let reaches = [
            NetworkConnectivityLevelHintUnknown,
            NetworkConnectivityLevelHintNone,
            NetworkConnectivityLevelHintLocalAccess,
            NetworkConnectivityLevelHintInternetAccess,
            NetworkConnectivityLevelHintConstrainedInternetAccess,
            NetworkConnectivityLevelHintHidden,
        ]
        .map(|level| Reach::from_level(level.0));
        assert_eq!(
            reaches,
            [
                Reach::Unknown,
                Reach::Offline,
                Reach::LocalOnly,
                Reach::Internet,
                Reach::CaptivePortal,
                Reach::Hidden,
            ]
        );
    }

    #[test]
    fn reports_internet_access_on_this_connected_pc_as_soon_as_it_starts() {
        let (sender, receiver) = mpsc::channel();
        let watch = ConnectivityWatch::start(move |reach| {
            let _ = sender.send(reach);
        })
        .expect("Windows accepts the connectivity watch");
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(5)),
            Ok(Reach::Internet)
        );
        drop(watch);
    }

    #[test]
    fn releases_its_callback_once_stopped() {
        let (sender, receiver) = mpsc::channel();
        let watch = ConnectivityWatch::start(move |reach| {
            let _ = sender.send(reach);
        })
        .expect("Windows accepts the connectivity watch");
        assert!(receiver.recv_timeout(Duration::from_secs(5)).is_ok());
        drop(watch);
        let end = loop {
            if let Some(error) = receiver.recv_timeout(Duration::from_secs(5)).err() {
                break error;
            }
        };
        assert_eq!(end, RecvTimeoutError::Disconnected);
    }

    #[test]
    fn returns_from_a_drop_inside_its_own_callback_then_releases_it() {
        let (watch_sender, watch_receiver) = mpsc::channel::<ConnectivityWatch>();
        let watch_receiver = Mutex::new(watch_receiver);
        let (sender, receiver) = mpsc::channel();
        let watch = ConnectivityWatch::start(move |_| {
            let own_watch = watch_receiver
                .lock()
                .map(|watch_receiver| watch_receiver.recv_timeout(Duration::from_secs(5)));
            if let Ok(Ok(own_watch)) = own_watch {
                drop(own_watch);
                let _ = sender.send(());
            }
        })
        .expect("Windows accepts the connectivity watch");
        watch_sender
            .send(watch)
            .expect("the callback holds the receiver");
        drop(watch_sender);
        assert_eq!(receiver.recv_timeout(Duration::from_secs(5)), Ok(()));
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(5)),
            Err(RecvTimeoutError::Disconnected)
        );
    }

    #[test]
    fn keeps_sniffer_running_when_its_callback_panics() {
        let (sender, receiver) = mpsc::channel();
        let watch = ConnectivityWatch::start(move |reach| {
            let _ = sender.send(reach);
            panic!("a callback that panics");
        })
        .expect("Windows accepts the connectivity watch");
        assert_eq!(
            receiver.recv_timeout(Duration::from_secs(5)),
            Ok(Reach::Internet)
        );
        drop(watch);
        let end = loop {
            if let Some(error) = receiver.recv_timeout(Duration::from_secs(5)).err() {
                break error;
            }
        };
        assert_eq!(end, RecvTimeoutError::Disconnected);
    }
}
