//! The worker's on/off variables, all read by one strict parser.
//!
//! On: `on`, `true`, `1`. Off: `off`, `false`, `0`, `no`, `disabled` and empty. Upper case and
//! surrounding spaces do not matter. A Worker cannot refuse to start, so any
//! other value logs an error and takes the setting's safer reading
//! ([`Setting::safer`]).

use crate::zone_media::Vars;

/// An on/off variable of this worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setting {
    /// `ENCRYPTION_ENABLED`: encrypted zones take only encrypted files.
    Encryption,
    /// `ZONE_MEDIA_VIDEO_EPUB`: videos, EPUBs and encrypted files are taken.
    VideoEpub,
    /// `MEDIA_PUBLIC_REQUIRE_FOR`: a public file must say what it is for.
    PublicPurpose,
    /// `PAY_ENABLED`: the `/pay/` routes answer.
    Pay,
    /// `DEVICE_KEYS_ENABLED`: a device key stands in for its owner. On only for
    /// exactly `true`, the rule the auth and relay workers share (ADR-2004);
    /// `on` and `1` count as unclear here.
    DeviceKeys,
}

impl Setting {
    /// The variable's name.
    pub fn name(self) -> &'static str {
        match self {
            Setting::Encryption => "ENCRYPTION_ENABLED",
            Setting::VideoEpub => "ZONE_MEDIA_VIDEO_EPUB",
            Setting::PublicPurpose => "MEDIA_PUBLIC_REQUIRE_FOR",
            Setting::Pay => "PAY_ENABLED",
            Setting::DeviceKeys => nostr_bbs_core::feature_gate::DEVICE_KEYS_ENABLED_VAR,
        }
    }

    /// The reading when the variable is not set at all.
    pub fn unset(self) -> bool {
        match self {
            // Forgetting it cannot let unencrypted files through.
            Setting::Encryption | Setting::VideoEpub => true,
            Setting::PublicPurpose | Setting::Pay | Setting::DeviceKeys => false,
        }
    }

    /// The reading of a value that is neither on nor off: the one that stores,
    /// publishes, charges or admits less. An upload refused by mistake can be
    /// repeated; a file stored in clear or in public cannot be taken back.
    pub fn safer(self) -> bool {
        match self {
            // On refuses: unencrypted files, and files that may be a zone's.
            Setting::Encryption | Setting::PublicPurpose => true,
            // Off refuses: new files, payments, device keys.
            Setting::VideoEpub | Setting::Pay | Setting::DeviceKeys => false,
        }
    }

    /// Read a value (`None`: not set). `Err` holds the safer reading of a value
    /// that is neither on nor off.
    pub fn parse(self, raw: Option<&str>) -> Result<bool, bool> {
        let Some(raw) = raw else {
            return Ok(self.unset());
        };
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "off" | "false" | "0" | "no" | "disabled" => Ok(false),
            "on" | "true" | "1"
                if self != Setting::DeviceKeys
                    || nostr_bbs_core::feature_gate::device_keys_enabled(Some(raw)) =>
            {
                Ok(true)
            }
            _ => Err(self.safer()),
        }
    }

    /// The deployment's setting. An unclear value is logged, by name only.
    pub fn is_on(self, vars: Vars<'_>) -> bool {
        self.parse(vars(self.name()).as_deref())
            .unwrap_or_else(|safer| {
                #[cfg(target_arch = "wasm32")]
                worker::console_error!(
                    "{{\"unclear_setting\":{{\"name\":\"{}\",\"taken_as\":{safer}}}}}",
                    self.name()
                );
                safer
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Setting; 5] = [
        Setting::Encryption,
        Setting::VideoEpub,
        Setting::PublicPurpose,
        Setting::Pay,
        Setting::DeviceKeys,
    ];

    #[test]
    fn every_switch_reads_the_same_words() {
        for s in ALL {
            for off in [
                "", " ", "off", "false", "0", "no", "disabled", "OFF", " False ",
            ] {
                assert_eq!(s.parse(Some(off)), Ok(false), "{s:?} {off:?}");
            }
            assert_eq!(s.parse(Some("true")), Ok(true), "{s:?}");
            for unclear in ["yes", "enabled", "2", "\"true\"", "truee", "of"] {
                assert_eq!(s.parse(Some(unclear)), Err(s.safer()), "{s:?} {unclear:?}");
            }
            for on in ["on", "1", "TRUE", " true "] {
                let want = if s == Setting::DeviceKeys {
                    Err(false)
                } else {
                    Ok(true)
                };
                assert_eq!(s.parse(Some(on)), want, "{s:?} {on:?}");
            }
        }
    }

    #[test]
    fn unset_and_unclear_values_have_these_readings() {
        for (s, name, unset, safer) in [
            (Setting::Encryption, "ENCRYPTION_ENABLED", true, true),
            (Setting::VideoEpub, "ZONE_MEDIA_VIDEO_EPUB", true, false),
            (
                Setting::PublicPurpose,
                "MEDIA_PUBLIC_REQUIRE_FOR",
                false,
                true,
            ),
            (Setting::Pay, "PAY_ENABLED", false, false),
            (Setting::DeviceKeys, "DEVICE_KEYS_ENABLED", false, false),
        ] {
            let read =
                |value: Option<&str>| s.is_on(&|n| value.filter(|_| n == name).map(str::to_string));
            assert_eq!(read(None), unset, "{name}");
            assert_eq!(read(Some("perhaps")), safer, "{name}");
            assert!(read(Some("true")) && !read(Some("0")), "{name}");
        }
    }
}
