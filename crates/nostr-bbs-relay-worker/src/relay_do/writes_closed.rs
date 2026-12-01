//! Retired-relay mode: refuse every write while reads keep working.
//!
//! When a deployment moves to a new relay, the old one is usually kept for
//! switch-back and as a read-only record. Left as it was, it keeps answering
//! `["OK", id, true, ""]` to writes no member will ever read, so a forgotten
//! client or agent looks healthy while posting into the void. Setting the
//! `WRITES_CLOSED` var on the old relay makes every `EVENT` fail loudly with a
//! NIP-01 `blocked:` reason that says where to go instead. `REQ`, `COUNT` and
//! NIP-42 `AUTH` are unaffected, so history stays readable.

/// The worker var that switches the mode on. Its value is shown to clients.
pub(crate) const WRITES_CLOSED_VAR: &str = "WRITES_CLOSED";

/// Longest operator text carried into the `OK` reason.
const MAX_REASON_CHARS: usize = 200;

/// The `OK` reason for a refused write, or `None` when writes are open.
///
/// An unset, empty or all-whitespace var leaves writes open, so the var can be
/// cleared to undo the mode. Control characters are dropped and the text is
/// capped, because it is echoed to every client that tries to write.
pub(crate) fn writes_closed_reason(var: Option<&str>) -> Option<String> {
    let text: String = var?
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_REASON_CHARS)
        .collect();
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    Some(format!("blocked: this relay is closed to writes: {text}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unset_or_blank_leaves_writes_open() {
        assert_eq!(writes_closed_reason(None), None);
        assert_eq!(writes_closed_reason(Some("")), None);
        assert_eq!(writes_closed_reason(Some("  \t ")), None);
        assert_eq!(writes_closed_reason(Some("\u{7}\n")), None);
    }

    #[test]
    fn a_message_closes_writes_with_a_nip01_blocked_reason() {
        let r = writes_closed_reason(Some("use wss://new.example")).unwrap();
        assert!(r.starts_with("blocked: "), "NIP-01 machine prefix: {r}");
        assert!(r.ends_with("use wss://new.example"));
    }

    #[test]
    fn control_characters_are_dropped_and_length_is_capped() {
        let r = writes_closed_reason(Some("moved\r\n\u{1b}[31m to v2")).unwrap();
        assert!(!r.chars().any(char::is_control), "{r:?}");
        let long = "x".repeat(5000);
        let r = writes_closed_reason(Some(&long)).unwrap();
        assert!(r.len() < 300, "capped: {}", r.len());
    }
}
