//! The workers' on/off variables, all read by one strict parser.
//!
//! On: `true`, `1`, `yes`, `on`, `enabled`. Off: `false`, `0`, `no`, `off`,
//! `disabled` and empty. Upper case and surrounding spaces do not matter. A
//! Worker cannot refuse to start, so any other value is logged as
//! `unclear_setting`, by name only, and takes the reading that stores,
//! publishes or admits less. So is an empty value of a variable that is safer
//! on (`ENCRYPTION_ENABLED`, `MESH_DELEGATION_REQUIRED`): nothing was said, and
//! it stays on.
//!
//! A value written without quotes in the Worker's configuration arrives as a
//! JSON value, not as text. [`worker_var`] reads `true`, `false` and numbers
//! as if they were quoted; anything else that is there but is not text counts
//! as unclear, never as not set.
//!
//! `DEVICE_KEYS_ENABLED` is the one exception: it is on only for exactly
//! `true` ([`crate::feature_gate`], ADR-2004).
//!
//! ```
//! use nostr_bbs_core::switches::{ENCRYPTION_ENABLED, PUSH_ENABLED};
//!
//! assert_eq!(PUSH_ENABLED.parse(Some("Yes")), Ok(true));
//! assert_eq!(PUSH_ENABLED.parse(None), Ok(false));
//! assert_eq!(PUSH_ENABLED.parse(Some("ture")), Err(false));
//! // Encryption is given up only by saying so.
//! assert_eq!(ENCRYPTION_ENABLED.parse(None), Ok(true));
//! assert_eq!(ENCRYPTION_ENABLED.parse(Some("ture")), Err(true));
//! assert_eq!(ENCRYPTION_ENABLED.parse(Some("")), Err(true));
//! ```

use std::sync::atomic::{AtomicBool, Ordering};

use wasm_bindgen::JsValue;

use crate::feature_gate::{device_keys_enabled, DEVICE_KEYS_ENABLED_VAR};
use crate::zone_rotation_sql::ZONE_ROTATION_ENABLED_VAR;

/// One on/off variable: its name and what it means when it is not set or not
/// clear.
#[derive(Debug)]
pub struct Switch {
    name: &'static str,
    unset: bool,
    unclear: bool,
    exact: bool,
    logged: AtomicBool,
}

impl Switch {
    /// A switch called `name` that reads as `unset` when the variable is
    /// absent and as `unclear` when its value is neither on nor off.
    pub const fn new(name: &'static str, unset: bool, unclear: bool) -> Self {
        Self {
            name,
            unset,
            unclear,
            exact: false,
            logged: AtomicBool::new(false),
        }
    }

    /// The same switch, on only for exactly `true`; the other on-spellings
    /// count as unclear.
    const fn exact_true(mut self) -> Self {
        self.exact = true;
        self
    }

    /// The variable's name.
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// Read a value (`None`: not set). `Err` holds the reading taken for a
    /// value that is neither on nor off, or empty where off must be said.
    pub fn parse(&self, raw: Option<&str>) -> Result<bool, bool> {
        let Some(raw) = raw else {
            return Ok(self.unset);
        };
        match raw.trim().to_ascii_lowercase().as_str() {
            "" if self.unset && self.unclear => Err(true),
            "" | "off" | "false" | "0" | "no" | "disabled" => Ok(false),
            "on" | "true" | "1" | "yes" | "enabled"
                if !self.exact || device_keys_enabled(Some(raw)) =>
            {
                Ok(true)
            }
            _ => Err(self.unclear),
        }
    }

    /// The deployment's setting. `vars` reads a worker variable by name. An
    /// unclear value is logged once per isolate, on wasm.
    pub fn is_on(&self, vars: &dyn Fn(&str) -> Option<String>) -> bool {
        self.parse(vars(self.name).as_deref())
            .unwrap_or_else(|taken_as| {
                if let Some(_line) = self.unclear_line(taken_as) {
                    #[cfg(target_arch = "wasm32")]
                    console_error(&_line);
                }
                taken_as
            })
    }

    /// The log line for an unclear value, the first time only: a switch may be
    /// read for every event, and its value cannot change within an isolate.
    fn unclear_line(&self, taken_as: bool) -> Option<String> {
        (!self.logged.swap(true, Ordering::Relaxed)).then(|| {
            format!(
                "{{\"unclear_setting\":{{\"name\":\"{}\",\"taken_as\":{taken_as}}}}}",
                self.name
            )
        })
    }
}

#[wasm_bindgen::prelude::wasm_bindgen]
extern "C" {
    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen(js_namespace = console, js_name = error)]
    fn console_error(line: &str);

    #[wasm_bindgen(js_namespace = Reflect, js_name = get, catch)]
    fn property(object: &JsValue, name: &str) -> Result<JsValue, JsValue>;
}

/// What an on/off variable that is no text, boolean or number reads as: a value
/// no switch knows.
const NOT_TEXT: &str = "(not text)";

/// The on/off variable `name` of a Worker's `env`, as text for
/// [`Switch::is_on`]; `None` when it is not set.
///
/// A boolean or number written without quotes reads as the same value in
/// quotes. Any other value is unclear to every switch. A name that is not one
/// of [`ALL`] is read as text only, and `None` when it holds something else.
pub fn worker_var(env: &JsValue, name: &str) -> Option<String> {
    let value = property(env, name)
        .ok()
        .filter(|value| !value.is_undefined())?;
    let text = value.as_string();
    if text.is_some() || ALL.iter().all(|switch| switch.name != name) {
        return text;
    }
    Some(unquoted(value.as_bool(), value.as_f64()))
}

/// The text of a value written without quotes.
fn unquoted(boolean: Option<bool>, number: Option<f64>) -> String {
    boolean
        .map(|b| b.to_string())
        .or(number.map(|n| n.to_string()))
        .unwrap_or_else(|| NOT_TEXT.to_string())
}

/// Encrypted zones take only encrypted posts (relay) and files (pod). Off lets
/// readable ones in, which cannot be taken back, so it must be said.
pub static ENCRYPTION_ENABLED: Switch = Switch::new("ENCRYPTION_ENABLED", true, true);

/// Relay: a mesh peer must hold a delegation to speak for another author.
pub static MESH_DELEGATION_REQUIRED: Switch = Switch::new("MESH_DELEGATION_REQUIRED", true, true);

/// Auth, relay and pod: a device key stands in for its owner.
pub static DEVICE_KEYS_ENABLED: Switch =
    Switch::new(DEVICE_KEYS_ENABLED_VAR, false, false).exact_true();

/// Auth and relay: members' registered inbox keys are honoured (ADR-2027).
pub static RECIPIENT_KEYS_ENABLED: Switch = Switch::new("RECIPIENT_KEYS_ENABLED", false, false);

/// Relay: the zone group key plane (ADR-2028).
pub static ZONE_GROUPS_ENABLED: Switch = Switch::new("ZONE_GROUPS_ENABLED", false, false);

/// Auth and relay: a removal owes a key rotation (ADR-2040). Unclear is off,
/// because on it stores debts that only a client can discharge.
pub static ZONE_ROTATION_ENABLED: Switch = Switch::new(ZONE_ROTATION_ENABLED_VAR, false, false);

/// Relay: Web Push is sent.
pub static PUSH_ENABLED: Switch = Switch::new("PUSH_ENABLED", false, false);

/// Relay: posts of public zones are sent for moderation advice.
pub static JEV_TRIAGE: Switch = Switch::new("JEV_TRIAGE", false, false);

/// Relay: moderation advice may come only from a local endpoint.
pub static JEV_TRIAGE_LOCAL_ONLY: Switch = Switch::new("JEV_TRIAGE_LOCAL_ONLY", false, true);

/// Auth: a reviewer's rationale is sent for advice.
pub static JEV_RATIONALE_CHECK: Switch = Switch::new("JEV_RATIONALE_CHECK", false, false);

/// Auth: rationale advice may come only from a local endpoint.
pub static JEV_RATIONALE_CHECK_LOCAL_ONLY: Switch =
    Switch::new("JEV_RATIONALE_CHECK_LOCAL_ONLY", false, true);

/// Auth and relay: the configured advice endpoint is local. Off keeps a
/// local-only consumer from using it.
pub static JEV_LOCAL: Switch = Switch::new("JEV_LOCAL", false, false);

/// Auth and relay: advice goes through the operator's own proxy. Unclear is
/// on, because off falls through to the vendor.
pub static AGENTBOX_SYSTEM_ONE_PROXY: Switch =
    Switch::new("AGENTBOX_SYSTEM_ONE_PROXY", false, true);

/// Auth and relay: that proxy's backend is local. Off keeps a local-only
/// consumer from using it.
pub static AGENTBOX_SYSTEM_ONE_BACKEND_LOCAL: Switch =
    Switch::new("AGENTBOX_SYSTEM_ONE_BACKEND_LOCAL", false, false);

/// Search: responses carry the number of storage reads.
pub static SEARCH_DEBUG_OPS: Switch = Switch::new("SEARCH_DEBUG_OPS", false, false);

/// Pod: videos, EPUBs and encrypted files are taken.
pub static ZONE_MEDIA_VIDEO_EPUB: Switch = Switch::new("ZONE_MEDIA_VIDEO_EPUB", true, false);

/// Pod: a public file must say what it is for.
pub static MEDIA_PUBLIC_REQUIRE_FOR: Switch = Switch::new("MEDIA_PUBLIC_REQUIRE_FOR", false, true);

/// Pod: the `/pay/` routes answer.
pub static PAY_ENABLED: Switch = Switch::new("PAY_ENABLED", false, false);

/// Every switch above.
pub static ALL: [&Switch; 18] = [
    &ENCRYPTION_ENABLED,
    &MESH_DELEGATION_REQUIRED,
    &DEVICE_KEYS_ENABLED,
    &RECIPIENT_KEYS_ENABLED,
    &ZONE_GROUPS_ENABLED,
    &ZONE_ROTATION_ENABLED,
    &PUSH_ENABLED,
    &JEV_TRIAGE,
    &JEV_TRIAGE_LOCAL_ONLY,
    &JEV_RATIONALE_CHECK,
    &JEV_RATIONALE_CHECK_LOCAL_ONLY,
    &JEV_LOCAL,
    &AGENTBOX_SYSTEM_ONE_PROXY,
    &AGENTBOX_SYSTEM_ONE_BACKEND_LOCAL,
    &SEARCH_DEBUG_OPS,
    &ZONE_MEDIA_VIDEO_EPUB,
    &MEDIA_PUBLIC_REQUIRE_FOR,
    &PAY_ENABLED,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_switch_reads_the_same_words() {
        for s in ALL {
            for off in ["off", "false", "0", "no", "disabled", "OFF", " False "] {
                assert_eq!(s.parse(Some(off)), Ok(false), "{} {off:?}", s.name());
            }
            for empty in ["", " "] {
                let want = match s.name() {
                    "ENCRYPTION_ENABLED" | "MESH_DELEGATION_REQUIRED" => Err(true),
                    _ => Ok(false),
                };
                assert_eq!(s.parse(Some(empty)), want, "{} {empty:?}", s.name());
            }
            assert_eq!(s.parse(Some("true")), Ok(true), "{}", s.name());
            for on in ["1", "yes", "on", "enabled", "TRUE", " true ", "Yes"] {
                let want = if s.name() == "DEVICE_KEYS_ENABLED" {
                    Err(false)
                } else {
                    Ok(true)
                };
                assert_eq!(s.parse(Some(on)), want, "{} {on:?}", s.name());
            }
            for unclear in ["2", "\"true\"", "truee", "of", "y", "none"] {
                assert_eq!(s.parse(Some(unclear)), Err(s.unclear), "{}", s.name());
            }
        }
    }

    #[test]
    fn unset_and_unclear_values_have_these_readings() {
        let table = [
            ("ENCRYPTION_ENABLED", true, true),
            ("MESH_DELEGATION_REQUIRED", true, true),
            ("DEVICE_KEYS_ENABLED", false, false),
            ("RECIPIENT_KEYS_ENABLED", false, false),
            ("ZONE_GROUPS_ENABLED", false, false),
            ("ZONE_ROTATION_ENABLED", false, false),
            ("PUSH_ENABLED", false, false),
            ("JEV_TRIAGE", false, false),
            ("JEV_TRIAGE_LOCAL_ONLY", false, true),
            ("JEV_RATIONALE_CHECK", false, false),
            ("JEV_RATIONALE_CHECK_LOCAL_ONLY", false, true),
            ("JEV_LOCAL", false, false),
            ("AGENTBOX_SYSTEM_ONE_PROXY", false, true),
            ("AGENTBOX_SYSTEM_ONE_BACKEND_LOCAL", false, false),
            ("SEARCH_DEBUG_OPS", false, false),
            ("ZONE_MEDIA_VIDEO_EPUB", true, false),
            ("MEDIA_PUBLIC_REQUIRE_FOR", false, true),
            ("PAY_ENABLED", false, false),
        ];
        assert_eq!(ALL.len(), table.len());
        for (s, (name, unset, unclear)) in ALL.into_iter().zip(table) {
            assert_eq!(s.name(), name);
            let read =
                |value: Option<&str>| s.is_on(&|n| value.filter(|_| n == name).map(str::to_string));
            assert_eq!(read(None), unset, "{name}");
            assert_eq!(read(Some("perhaps")), unclear, "{name}");
            assert!(read(Some("true")) && !read(Some("0")), "{name}");
        }
    }

    #[test]
    fn a_value_without_quotes_means_what_it_says() {
        for s in ALL {
            let read = |b, n| s.parse(Some(&unquoted(b, n)));
            assert_eq!(read(Some(true), None), Ok(true), "{}", s.name());
            assert_eq!(read(Some(false), None), Ok(false), "{}", s.name());
            assert_eq!(read(None, Some(0.0)), Ok(false), "{}", s.name());
            assert_eq!(read(None, Some(1.0)), s.parse(Some("1")), "{}", s.name());
            assert_eq!(read(None, Some(1.5)), Err(s.unclear), "{}", s.name());
            // An object, a list or null.
            assert_eq!(read(None, None), Err(s.unclear), "{}", s.name());
        }
    }

    #[test]
    fn an_unclear_value_is_logged_once_and_without_the_value() {
        let s = Switch::new("X", false, true);
        assert!(!s.is_on(&|_| Some("off".into())));
        assert_eq!(
            s.unclear_line(true).as_deref(),
            Some(r#"{"unclear_setting":{"name":"X","taken_as":true}}"#)
        );
        assert_eq!(s.unclear_line(true), None);

        let s = Switch::new("X", false, true);
        assert!(s.is_on(&|_| Some("secret".into())));
        assert_eq!(s.unclear_line(true), None, "is_on has logged it");
    }
}
