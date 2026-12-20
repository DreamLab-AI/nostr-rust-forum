//! Pure-Rust client-side voice state machine and draft sanitiser (Stratum D28).
//!
//! Enforces explicit confirmation before any transcript bytes reach a workspace
//! PTY, strips terminal control sequences and newlines from voice drafts, clears
//! unsent drafts on mesh node switches, and maps combined local + remote state
//! to a [`VoicePose`].

use std::collections::VecDeque;

use super::terminal::VoicePose;

/// Maximum length of one voice draft sent to a workspace PTY.
pub const MAX_VOICE_DRAFT_CHARS: usize = 2048;

/// Local voice-loop phase on the client device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VoicePhase {
    /// Waiting for push-to-talk or typed input.
    #[default]
    Idle,
    /// Microphone is actively recording/transcribing.
    Listening,
    /// Transcript is held in the editable confirmation box; zero bytes sent.
    Drafting,
    /// Confirmed text was dispatched; awaiting pane output / reply.
    Thinking,
    /// Client TTS is speaking a marked reply.
    Speaking,
}

/// Strips ANSI escapes, C0/C1 control characters and line breaks (`\r`, `\n`)
/// from a voice transcript before it can be dispatched to a PTY (D28 item 6).
pub fn sanitise_voice_draft(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_VOICE_DRAFT_CHARS));
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // Skip CSI / OSC / single-byte escape sequence.
            if let Some(&next) = chars.peek() {
                if next == '[' {
                    chars.next();
                    for cc in chars.by_ref() {
                        if ('@'..='~').contains(&cc) {
                            break;
                        }
                    }
                    continue;
                } else if next == ']' {
                    chars.next();
                    while let Some(cc) = chars.next() {
                        if cc == '\x07' || (cc == '\x1b' && chars.peek() == Some(&'\\')) {
                            if cc == '\x1b' {
                                chars.next();
                            }
                            break;
                        }
                    }
                    continue;
                }
            }
            continue;
        }
        if c == '\r' || c == '\n' || c == '\t' {
            out.push(' ');
            continue;
        }
        if c.is_control() {
            continue;
        }
        out.push(c);
    }
    let collapsed = out.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(MAX_VOICE_DRAFT_CHARS).collect()
}

/// Client-side voice engine state (pure Rust; browser Web Speech API and
/// optional Layer 1 server speech endpoints drive this state).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VoiceEngineState {
    /// Current local voice phase.
    pub phase: VoicePhase,
    /// Editable transcript draft held strictly client-side until confirmed.
    pub draft: String,
    /// Explicit per-device consent before sending audio to a browser vendor's
    /// speech recognition service (Chrome/Safari).
    pub browser_stt_consent: bool,
    /// When `true`, client TTS playback is muted (transcripts still display).
    pub muted: bool,
    /// Queue of `OSC 7701 ; say` messages awaiting TTS playback.
    pub speech_queue: VecDeque<String>,
    /// Most recently spoken or queued message for the caption strip.
    pub last_spoken: Option<String>,
    /// Optional remote pose requested by the active pane via `OSC 7701 ; pose`.
    pub remote_pose: Option<VoicePose>,
    /// Optional Layer 1 server-side speech provider origin/endpoint fallback.
    pub server_fallback_endpoint: Option<String>,
}

impl VoiceEngineState {
    /// Updates the editable draft from speech recognition or typing.
    pub fn set_draft(&mut self, raw: &str) {
        self.draft = sanitise_voice_draft(raw);
        if self.draft.is_empty() && self.phase == VoicePhase::Drafting {
            self.phase = VoicePhase::Idle;
        } else if !self.draft.is_empty() && self.phase != VoicePhase::Listening {
            self.phase = VoicePhase::Drafting;
        }
    }

    /// Cancels the pending draft; sends zero bytes.
    pub fn cancel_draft(&mut self) {
        self.draft.clear();
        self.phase = VoicePhase::Idle;
    }

    /// Confirms and consumes the current draft as UTF-8 bytes ready to write
    /// to the PTY (`append_enter` is an explicit separate user action).
    pub fn confirm_dispatch(&mut self, append_enter: bool) -> Option<Vec<u8>> {
        let clean = sanitise_voice_draft(&self.draft);
        self.draft.clear();
        if clean.is_empty() {
            self.phase = VoicePhase::Idle;
            return None;
        }
        self.phase = VoicePhase::Thinking;
        let mut bytes = clean.into_bytes();
        if append_enter {
            bytes.push(b'\r');
        }
        Some(bytes)
    }

    /// Enqueues a remote `OSC 7701 ; say` message.
    pub fn enqueue_say(&mut self, text: String) {
        let clean = sanitise_voice_draft(&text);
        if clean.is_empty() {
            return;
        }
        self.last_spoken = Some(clean.clone());
        if !self.muted {
            if self.speech_queue.len() >= 16 {
                self.speech_queue.pop_front();
            }
            self.speech_queue.push_back(clean);
            self.phase = VoicePhase::Speaking;
        }
    }

    /// Clears unsent drafts, queued replies and remote pose when switching
    /// federated Stratum nodes so a prompt for Node A can never hit Node B.
    pub fn clear_on_node_switch(&mut self) {
        self.draft.clear();
        self.speech_queue.clear();
        self.last_spoken = None;
        self.remote_pose = None;
        self.phase = VoicePhase::Idle;
    }

    /// Resolves the effective capybara pose combining local mic/connection
    /// state with any remote `OSC 7701 ; pose` override.
    pub fn effective_pose(&self, connected: bool) -> VoicePose {
        match self.phase {
            VoicePhase::Listening => VoicePose::Listening,
            VoicePhase::Speaking => VoicePose::Speaking,
            VoicePhase::Thinking => self.remote_pose.unwrap_or(VoicePose::Thinking),
            VoicePhase::Drafting => VoicePose::Shy,
            VoicePhase::Idle => {
                if !connected {
                    self.remote_pose.unwrap_or(VoicePose::Sleepy)
                } else {
                    self.remote_pose.unwrap_or(VoicePose::Idle)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitiser_strips_controls_ansi_and_newlines() {
        let dirty = "run \x1b[31mtests\x1b[0m\r\nrm -rf /\x07";
        assert_eq!(sanitise_voice_draft(dirty), "run tests rm -rf /");
    }

    #[test]
    fn confirm_and_cancel_enforce_guardrails() {
        let mut v = VoiceEngineState::default();
        v.set_draft("check status\n");
        assert_eq!(v.phase, VoicePhase::Drafting);
        assert_eq!(v.draft, "check status");

        // Cancel sends nothing.
        v.cancel_draft();
        assert!(v.draft.is_empty());
        assert_eq!(v.confirm_dispatch(true), None);

        // Confirm without Enter keeps Enter separate.
        v.set_draft("git status");
        assert_eq!(v.confirm_dispatch(false), Some(b"git status".to_vec()));
        assert_eq!(v.phase, VoicePhase::Thinking);

        // Confirm with Enter appends CR only when asked.
        v.set_draft("ls");
        assert_eq!(v.confirm_dispatch(true), Some(b"ls\r".to_vec()));
    }

    #[test]
    fn node_switch_clears_draft_and_remote_pose() {
        let mut v = VoiceEngineState::default();
        v.set_draft("reboot node");
        v.remote_pose = Some(VoicePose::Delighted);
        v.enqueue_say("done".into());
        v.clear_on_node_switch();
        assert!(v.draft.is_empty());
        assert!(v.speech_queue.is_empty());
        assert!(v.last_spoken.is_none());
        assert_eq!(v.remote_pose, None);
        assert_eq!(v.effective_pose(false), VoicePose::Sleepy);
        assert_eq!(v.effective_pose(true), VoicePose::Idle);
    }
}
