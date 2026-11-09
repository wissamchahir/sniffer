#[cfg(windows)]
mod windows;

use std::fmt;

#[cfg(windows)]
pub use windows::{NpcapLibrary, detect};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct NpcapVersion {
    major: u16,
    minor: u16,
}

impl NpcapVersion {
    pub const MINIMUM: Self = Self {
        major: 1,
        minor: 86,
    };

    fn from_library_version(library_version: &str) -> Option<Self> {
        let number = library_version
            .strip_prefix("Npcap version ")?
            .split(',')
            .next()?;
        let (major, minor) = number.split_once('.')?;
        Some(Self {
            major: major.parse().ok()?,
            minor: minor.parse().ok()?,
        })
    }
}

impl fmt::Display for NpcapVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{:02}", self.major, self.minor)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureAccess {
    StandardUser,
    Administrators,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Npcap {
    pub version: NpcapVersion,
    pub access: CaptureAccess,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NpcapProblem {
    Missing,
    Broken,
    Outdated(NpcapVersion),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NpcapInstall {
    pub(crate) is_service_registered: bool,
    pub(crate) is_admin_only: bool,
    pub(crate) library_version: Option<String>,
}

impl NpcapInstall {
    pub(crate) fn check(&self) -> Result<Npcap, NpcapProblem> {
        let Some(library_version) = &self.library_version else {
            return Err(if self.is_service_registered {
                NpcapProblem::Broken
            } else {
                NpcapProblem::Missing
            });
        };
        match NpcapVersion::from_library_version(library_version) {
            Some(version) if self.is_service_registered => {
                if version < NpcapVersion::MINIMUM {
                    Err(NpcapProblem::Outdated(version))
                } else if self.is_admin_only {
                    Ok(Npcap {
                        version,
                        access: CaptureAccess::Administrators,
                    })
                } else {
                    Ok(Npcap {
                        version,
                        access: CaptureAccess::StandardUser,
                    })
                }
            }
            Some(_) | None => Err(NpcapProblem::Broken),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    use super::{CaptureAccess, Npcap, NpcapInstall, NpcapProblem, NpcapVersion};

    const NPCAP_1_88: &str = "Npcap version 1.88, based on libpcap version 1.10.6 (64-bit time_t)";

    fn fixed(cases: u32) -> ProptestConfig {
        ProptestConfig {
            cases,
            rng_seed: RngSeed::Fixed(0),
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    fn service(library_version: Option<&str>) -> NpcapInstall {
        NpcapInstall {
            is_service_registered: true,
            is_admin_only: false,
            library_version: library_version.map(str::to_owned),
        }
    }

    fn administrator_service(library_version: Option<&str>) -> NpcapInstall {
        NpcapInstall {
            is_admin_only: true,
            ..service(library_version)
        }
    }

    fn no_service(library_version: Option<&str>) -> NpcapInstall {
        NpcapInstall {
            is_service_registered: false,
            ..service(library_version)
        }
    }

    fn version(text: &str) -> NpcapVersion {
        NpcapVersion::from_library_version(text).expect("a version Npcap reports")
    }

    #[test]
    fn missing_when_neither_the_library_nor_the_service_exists() {
        assert_eq!(no_service(None).check(), Err(NpcapProblem::Missing));
    }

    #[test]
    fn broken_when_the_service_exists_but_the_library_does_not_load() {
        assert_eq!(service(None).check(), Err(NpcapProblem::Broken));
    }

    #[test]
    fn broken_when_the_library_loads_without_its_service() {
        assert_eq!(
            no_service(Some(NPCAP_1_88)).check(),
            Err(NpcapProblem::Broken)
        );
    }

    #[test]
    fn broken_when_the_library_is_not_npcap() {
        let winpcap = "WinPcap version 4.1.3 (packet.dll version 4.1.0.2980), based on libpcap version 1.0 branch 1_0_rel0b (20091008)";
        assert_eq!(service(Some(winpcap)).check(), Err(NpcapProblem::Broken));
    }

    #[test]
    fn outdated_below_1_86() {
        let npcap_1_85 = "Npcap version 1.85, based on libpcap version 1.10.6";
        assert_eq!(
            administrator_service(Some(npcap_1_85)).check(),
            Err(NpcapProblem::Outdated(version(npcap_1_85)))
        );
    }

    #[test]
    fn installed_from_1_86() {
        let npcap_1_86 = "Npcap version 1.86, based on libpcap version 1.10.6";
        assert_eq!(
            service(Some(npcap_1_86)).check(),
            Ok(Npcap {
                version: NpcapVersion::MINIMUM,
                access: CaptureAccess::StandardUser,
            })
        );
    }

    #[test]
    fn installed_for_administrators_in_admin_only_mode() {
        assert_eq!(
            administrator_service(Some(NPCAP_1_88)).check(),
            Ok(Npcap {
                version: version(NPCAP_1_88),
                access: CaptureAccess::Administrators,
            })
        );
    }

    #[test]
    fn shows_the_version_as_npcap_writes_it() {
        assert_eq!(version(NPCAP_1_88).to_string(), "1.88");
        assert_eq!(
            version("Npcap version 1.00, based on libpcap version 1.9.1").to_string(),
            "1.00"
        );
    }

    #[test]
    fn orders_versions_by_number() {
        assert!(version("Npcap version 1.86, based on libpcap") < version(NPCAP_1_88));
        assert!(version("Npcap version 2.01, based on libpcap") > version(NPCAP_1_88));
    }

    #[test]
    fn refuses_a_version_without_numbers() {
        assert_eq!(
            service(Some("Npcap version one.two, based on libpcap")).check(),
            Err(NpcapProblem::Broken)
        );
        assert_eq!(
            service(Some("Npcap version 1, based on libpcap")).check(),
            Err(NpcapProblem::Broken)
        );
    }

    proptest! {
        #![proptest_config(fixed(256))]

        #[test]
        fn reads_every_version_it_prints(
            major in any::<u16>(),
            minor in any::<u16>(),
            rest in any::<String>(),
        ) {
            let reported = format!("Npcap version {major}.{minor}, based on libpcap{rest}");
            let version = NpcapVersion { major, minor };
            prop_assert_eq!(
                NpcapVersion::from_library_version(&reported),
                Some(version),
                "{}",
                reported
            );
            prop_assert_eq!(version.to_string(), format!("{major}.{minor:02}"));
        }

        #[test]
        fn reads_any_text_as_a_version_or_refuses_it(text in any::<String>()) {
            if let Some(version) = NpcapVersion::from_library_version(&text) {
                prop_assert_eq!(
                    NpcapVersion::from_library_version(&format!("Npcap version {version}")),
                    Some(version)
                );
            }
        }
    }
}
