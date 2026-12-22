//! Safety rules of the conversational workspace that the public API can prove:
//! the D30 window client (Stratum `docs/design/window-views.md`) and the
//! transcript sanitiser (D28). Synthetic control frames only.

use nostr_bbs_client_core::stratum::voice::{sanitise_voice_draft, MAX_VOICE_DRAFT_CHARS};
use nostr_bbs_client_core::stratum::windows::{Action, Windows};
use proptest::prelude::*;

const TWO: &str = r#"{"type":"window_list","windows":[{"id":"@2","active":true,"name":"a","activity":1},{"id":"@9","active":false,"name":"b","activity":2}]}"#;

fn ack(id: &str, nonce: &str) -> String {
    serde_json::json!({"type":"window_switched","id":id,"nonce":nonce}).to_string()
}

/// A client with `@9` confirmed and its switch request sent.
fn switching() -> Windows {
    let mut windows = Windows::default();
    assert!(windows.probe());
    assert_eq!(windows.reply(TWO), Action::Updated);
    let target = windows.entries[1].clone();
    let frame: serde_json::Value =
        serde_json::from_str(&windows.select(&target).expect("switch")).expect("JSON");
    assert_eq!(
        frame,
        serde_json::json!({"type":"window_switch","id":"@9","confirm":true})
    );
    windows
}

#[test]
fn anything_but_the_matching_marker_ends_a_pending_switch() {
    for reply in [
        TWO.to_owned(),
        "terminal output".to_owned(),
        r#"{"type":"error"}"#.to_owned(),
        r#"{"type":"window_switched","id":"@9"}"#.to_owned(),
        ack("@2", "once"),
        ack("@9", ""),
        ack("@9", "two words"),
        ack("@9", "a\"}"),
        ack("@9", &"a".repeat(129)),
        "x".repeat(65_537),
    ] {
        let mut windows = switching();
        assert_eq!(windows.reply(&reply), Action::Close, "{reply:.80}");
        assert!(windows.pinned.is_none(), "{reply:.80}");
    }
}

#[test]
fn nothing_else_is_requested_while_a_switch_is_pending() {
    let mut windows = switching();
    let other = windows.entries[0].clone();
    // With the list cooldown over, the pending switch alone must refuse.
    windows.cooling = false;
    assert!(!windows.probe());
    assert!(windows.select(&other).is_none());
    assert!(windows.pin().is_none());
}

#[test]
fn the_nonce_is_echoed_once_and_a_repeat_ends_the_connection() {
    let mut windows = switching();
    let Action::Resume(frame) = windows.reply(&ack("@9", "n-0_nce")) else {
        panic!("no resume");
    };
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&frame).expect("JSON"),
        serde_json::json!({"type":"window_resume","nonce":"n-0_nce"})
    );
    assert_eq!(windows.pinned.as_deref(), Some("@9"));
    // The old list is stale: it must be asked for again before another switch.
    assert!(windows.entries.is_empty());
    assert_eq!(windows.reply(&ack("@9", "n-0_nce")), Action::Close);
}

#[test]
fn a_marker_nobody_asked_for_ends_the_connection() {
    assert_eq!(Windows::default().reply(&ack("@9", "once")), Action::Close);
}

#[test]
fn a_pinned_window_that_vanishes_is_not_replaced() {
    for after in [
        r#"{"type":"window_list","windows":[]}"#,
        r#"{"type":"window_list","windows":[{"id":"@2","active":true,"name":"a","activity":1}]}"#,
    ] {
        let mut windows = switching();
        assert!(matches!(
            windows.reply(&ack("@9", "once")),
            Action::Resume(_)
        ));
        assert!(windows.probe());
        assert_eq!(windows.reply(after), Action::Close, "{after}");
    }
}

proptest! {
    /// Whatever a recogniser or node returns, the draft holds no byte that
    /// could press Enter or drive the terminal, and stays bounded.
    #[test]
    fn a_draft_can_never_press_enter(
        raw in proptest::collection::vec(any::<char>(), 0..3000),
        controls in proptest::collection::vec(
            prop_oneof![Just('\r'), Just('\n'), Just('\x1b'), Just('\x03'), Just('\u{85}'), Just('\u{9b}'), Just('['), Just(']'), Just('a')],
            0..64,
        ),
    ) {
        for input in [raw.iter().collect::<String>(), controls.iter().collect()] {
            let draft = sanitise_voice_draft(&input);
            prop_assert!(!draft.chars().any(char::is_control), "{draft:?}");
            prop_assert!(draft.chars().count() <= MAX_VOICE_DRAFT_CHARS);
        }
    }
}
