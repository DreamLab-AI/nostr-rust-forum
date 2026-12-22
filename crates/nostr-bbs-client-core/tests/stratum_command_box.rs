//! The Stratum terminal's command box across a window switch (Stratum D30,
//! "Client contract" step 2): input is frozen and unsent text cleared, so a
//! line reaches only the window it was written for.

use nostr_bbs_client_core::stratum::windows::{Action, Windows};

const ONE: &str =
    r#"{"type":"window_list","windows":[{"id":"@9","name":"only","active":true,"activity":1}]}"#;
const ACK: &str = r#"{"type":"window_switched","id":"@9","nonce":"once"}"#;

fn listed() -> Windows {
    let mut windows = Windows::default();
    assert!(windows.probe());
    assert_eq!(windows.reply(ONE), Action::Updated);
    windows
}

fn pending() -> (Windows, String) {
    let mut windows = listed();
    let mut draft = String::new();
    assert!(windows.pin_over(&mut draft).is_some());
    (windows, draft)
}

#[test]
fn a_starting_switch_clears_the_unsent_line() {
    let mut windows = listed();
    let mut draft = "rm -r build".to_owned();
    assert!(windows.pin_over(&mut draft).is_some());
    assert_eq!(draft, "");
}

#[test]
fn a_switch_that_does_not_start_keeps_the_line() {
    // Nothing is listed, so there is no window to pin. A dismissed confirmation
    // calls nothing at all.
    let mut windows = Windows::default();
    let mut draft = "ls".to_owned();
    assert!(windows.pin_over(&mut draft).is_none());
    assert_eq!(draft, "ls");
    assert!(!windows.input_frozen());
}

#[test]
fn input_is_frozen_until_the_matching_acknowledgement() {
    let (mut windows, mut draft) = pending();
    assert!(windows.input_frozen());
    let resume = windows.reply_over(&mut draft, ACK);
    assert!(matches!(resume, Action::Resume(_)));
    assert!(!windows.input_frozen());
}

#[test]
fn typing_during_a_switch_is_not_kept() {
    // Keystrokes, paste and a composition all arrive as the box's new value.
    let (windows, mut draft) = pending();
    windows.type_into(&mut draft, "typed for the old window".to_owned());
    assert_eq!(draft, "");
}

#[test]
fn typing_outside_a_switch_is_kept() {
    let windows = listed();
    let mut draft = String::new();
    windows.type_into(&mut draft, "ls".to_owned());
    assert_eq!(draft, "ls");
    assert_eq!(windows.command_line(&draft), Some(b"ls\r".to_vec()));
}

#[test]
fn submitting_during_a_switch_sends_nothing() {
    let (windows, _) = pending();
    assert_eq!(windows.command_line("ls"), None);
    assert_eq!(windows.command_line(""), None);
}

#[test]
fn the_new_view_starts_with_an_empty_line() {
    let (mut windows, _) = pending();
    let mut draft = "left over".to_owned();
    assert!(matches!(
        windows.reply_over(&mut draft, ACK),
        Action::Resume(_)
    ));
    assert_eq!(draft, "");
}

#[test]
fn an_ordinary_reply_keeps_the_line() {
    let mut windows = Windows::default();
    let mut draft = "ls".to_owned();
    assert!(windows.probe());
    assert_eq!(windows.reply_over(&mut draft, ONE), Action::Updated);
    assert_eq!(draft, "ls");
}
