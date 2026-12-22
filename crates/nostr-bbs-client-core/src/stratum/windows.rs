//! D30. Only text control replies on this authenticated socket reach this model.
//! A legacy node can ignore the one-shot probe without affecting PTY input.
use serde::Deserialize;
use std::collections::HashSet;

pub const LIST: &str = r#"{"type":"window_list"}"#;

#[derive(Deserialize, Clone, Debug, Eq, PartialEq)]
pub struct Window {
    pub id: String,
    pub name: String,
    pub active: bool,
    pub activity: u64,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Reply {
    WindowList { windows: Vec<Window> },
    WindowSwitched { id: String, nonce: String },
}

#[derive(Default)]
pub struct Windows {
    pub entries: Vec<Window>,
    pub pending: Option<String>,
    pub waiting: bool,
    pub cooling: bool,
    pub pinned: Option<String>,
}

#[derive(Debug, PartialEq)]
pub enum Action {
    Updated,
    Resume(String),
    Ignore,
    Close,
}

impl Windows {
    /// Whether typed input is frozen: a confirmed switch is not yet acknowledged.
    pub fn input_frozen(&self) -> bool {
        self.pending.is_some()
    }

    /// Put `typed` into the unsent `draft`, unless input is frozen.
    pub fn type_into(&self, draft: &mut String, typed: String) {
        if !self.input_frozen() {
            *draft = typed;
        }
    }

    /// The bytes a submitted `draft` sends: the line and Enter, or nothing while frozen.
    pub fn command_line(&self, draft: &str) -> Option<Vec<u8>> {
        (!self.input_frozen()).then(|| [draft.as_bytes(), b"\r"].concat())
    }

    /// [`Windows::pin`], clearing the unsent `draft` if the switch starts.
    pub fn pin_over(&mut self, draft: &mut String) -> Option<String> {
        let frame = self.pin()?;
        draft.clear();
        Some(frame)
    }

    /// [`Windows::reply`], clearing the unsent `draft` as the view changes.
    pub fn reply_over(&mut self, draft: &mut String, text: &str) -> Action {
        let action = self.reply(text);
        if matches!(action, Action::Resume(_)) {
            draft.clear();
        }
        action
    }

    pub fn probe(&mut self) -> bool {
        if self.cooling || self.waiting || self.pending.is_some() {
            return false;
        }
        self.waiting = true;
        true
    }

    pub fn select(&mut self, target: &Window) -> Option<String> {
        if target.active {
            return None;
        }
        self.switch(target)
    }

    /// Only after an explicit confirmation. Bind the initially shared view to a private window.
    pub fn pin(&mut self) -> Option<String> {
        if self.pinned.is_some() {
            return None;
        }
        let current = self.entries.iter().find(|w| w.active)?.clone();
        self.switch(&current)
    }

    fn switch(&mut self, target: &Window) -> Option<String> {
        if self.waiting || self.pending.is_some() || !self.entries.contains(target) {
            return None;
        }
        self.pending = Some(target.id.clone());
        Some(serde_json::json!({"type":"window_switch","id":target.id,"confirm":true}).to_string())
    }

    pub fn reply(&mut self, text: &str) -> Action {
        if text.len() > 65536 {
            return Action::Close;
        }
        match serde_json::from_str::<Reply>(text) {
            Ok(Reply::WindowList { windows }) if self.waiting => {
                self.waiting = false;
                if windows.is_empty() && self.pinned.is_none() {
                    self.entries.clear();
                    return Action::Updated;
                }
                let mut ids = HashSet::new();
                if windows.len() > 128
                    || windows.iter().filter(|w| w.active).count() != 1
                    || windows.iter().any(|w| {
                        !ids.insert(&w.id)
                            || !w.id.strip_prefix('@').is_some_and(|n| {
                                !n.is_empty()
                                    && n.len() <= 20
                                    && n.bytes().all(|b| b.is_ascii_digit())
                            })
                            || w.name.chars().count() > 96
                            || w.name.chars().any(char::is_control)
                    })
                    || self
                        .pinned
                        .as_ref()
                        .is_some_and(|id| !windows.iter().any(|w| w.active && w.id == *id))
                {
                    return Action::Close;
                }
                // The runner silently drops a second list within one second.
                // Start the cooldown at receipt so network latency cannot shorten it.
                self.cooling = true;
                self.entries = windows;
                Action::Updated
            }
            Ok(Reply::WindowSwitched { id, nonce }) => {
                if self.pending.as_ref() != Some(&id)
                    || nonce.is_empty()
                    || nonce.len() > 128
                    || !nonce
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return Action::Close;
                }
                self.pending = None;
                self.cooling = false;
                self.entries.clear();
                self.pinned = Some(id);
                Action::Resume(
                    serde_json::json!({"type":"window_resume","nonce":nonce}).to_string(),
                )
            }
            _ if self.pending.is_some() => Action::Close,
            _ => Action::Ignore,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const TWO: &str = r#"{"type":"window_list","windows":[{"id":"@2","active":true,"name":"a","activity":100},{"id":"@9","active":false,"name":"b","activity":101}]}"#;
    const ACK: &str = r#"{"type":"window_switched","id":"@9","nonce":"once"}"#;
    #[test]
    fn pin_single_active_window_requires_ack_and_new_snapshot() {
        let mut w = Windows::default();
        assert!(w.pin().is_none());
        assert!(w.probe());
        let one = r#"{"type":"window_list","windows":[{"id":"@9","active":true,"name":"only","activity":1}]}"#;
        assert_eq!(w.reply(one), Action::Updated);
        assert!(w.pin().unwrap().contains("@9"));
        assert!(w.pinned.is_none());
        assert!(w.pin().is_none());
        assert!(matches!(w.reply(ACK), Action::Resume(_)));
        assert!(w.entries.is_empty());
        assert!(w.probe());
        assert_eq!(w.reply(one), Action::Updated);
        assert!(w.pin().is_none());
    }
    #[test]
    fn needs_positive_snapshot_and_exact_pending_target() {
        let mut w = Windows::default();
        assert_eq!(w.reply(TWO), Action::Ignore);
        assert!(w.probe());
        assert_eq!(w.reply(TWO), Action::Updated);
        let target = w.entries[1].clone();
        assert!(w.select(&target).unwrap().contains(r#""id":"@9""#));
        assert!(!w.probe());
        assert!(w.select(&target).is_none());
        assert_eq!(w.reply(&ACK.replace("@9", "@2")), Action::Close);
        assert!(matches!(w.reply(ACK), Action::Resume(_)));
        assert!(w.select(&target).is_none());
        assert_eq!(w.reply(ACK), Action::Close);
        assert!(w.probe());
        assert_eq!(w.reply(TWO), Action::Close);
    }
    #[test]
    fn legacy_or_empty_list_keeps_controls_absent() {
        assert_eq!(LIST, r#"{"type":"window_list"}"#);
        let mut w = Windows::default();
        assert!(w.probe());
        assert_eq!(w.reply("regular PTY data"), Action::Ignore);
        assert!(w.entries.is_empty() && w.pending.is_none());
        assert_eq!(
            w.reply(r#"{"type":"window_list","windows":[]}"#),
            Action::Updated
        );
        assert!(w.entries.is_empty() && w.pending.is_none());
    }

    #[test]
    fn rejects_old_labels_and_current_window() {
        let mut w = Windows::default();
        assert!(w.probe());
        assert_eq!(w.reply(TWO), Action::Updated);
        let current = w.entries[0].clone();
        let mut stale = w.entries[1].clone();
        stale.name.push('!');
        assert!(w.select(&stale).is_none());
        assert!(w.select(&current).is_none());
        assert!(w.pending.is_none());
    }

    #[test]
    fn rapid_refresh_does_not_start_a_timeout_or_hide_valid_windows() {
        let mut w = Windows::default();
        assert!(w.probe());
        assert_eq!(w.reply(TWO), Action::Updated);
        assert!(!w.probe());
        assert!(!w.waiting);
        assert_eq!(w.entries.len(), 2);
        w.cooling = false;
        assert!(w.probe());
    }

    #[test]
    fn invalid_snapshot_never_authorizes_switch() {
        for s in [
            TWO.replace("@9", "@2"),
            TWO.replace("@9", "@9;cmd"),
            TWO.replace("false", "true"),
        ] {
            let mut w = Windows::default();
            assert!(w.probe());
            assert_eq!(w.reply(&s), Action::Close);
            assert!(w.entries.is_empty());
        }
    }
}
