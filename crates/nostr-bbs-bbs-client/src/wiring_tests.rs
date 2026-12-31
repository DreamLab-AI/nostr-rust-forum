//! Checks on view wiring that no unit test can reach: the views cannot be
//! rendered natively (no DOM), so these read the source, whitespace aside, and
//! fail when a view stops using the tested rule behind it.

/// `src` above its tests, comment lines dropped, whitespace collapsed.
fn code(src: &str) -> String {
    let end = src.find("#[cfg(test)]\nmod tests").unwrap_or(src.len());
    src[..end]
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>()
        .join(" ")
}

/// The part of `src` between the first `from` and the next `to`.
fn between<'a>(src: &'a str, from: &str, to: &str) -> &'a str {
    let rest = src
        .split_once(from)
        .unwrap_or_else(|| panic!("no {from}"))
        .1;
    rest.split_once(to).unwrap_or_else(|| panic!("no {to}")).0
}

#[test]
fn nothing_matching_is_said_only_when_the_relay_has_answered() {
    let search = code(include_str!("views/search.rs"));
    assert!(search.contains(".or_else(|| run.wait.get().line().map(str::to_string));"));
    assert!(search.contains("empty_label(line, searching_sealed.get())"));
    // The button starts it through the effect, where the relay is found.
    assert!(search.contains("pressed.track();"));
    assert!(search.contains("let search_again = move |_| { pressed.update(|n| *n += 1);"));
    assert_eq!(search.matches("run.start(").count(), 1);
    assert!(search
        .contains("self.wait.set(if found.complete { Wait::None } else { Wait::Unanswered });"));
}

#[test]
fn every_screen_has_the_sign_in_notice_above_its_content() {
    let app = code(include_str!("app.rs"));
    assert!(app.contains("<TuiShell> <SignInNotice /> {move || match screen.get()"));
}

#[test]
fn a_member_signed_out_at_load_is_told_why_and_where_to_sign_in() {
    let view = code(include_str!("components.rs"));
    let view = view.split_once("fn SignInNotice()").unwrap().1;
    let view = between(
        view,
        "<Show when=move || signed_out.with(Option::is_some)>",
        "</Show>",
    );
    assert!(view.contains("{move || signed_out.get()}"));
    assert!(view.contains("href=\"#/settings\""));
}

#[test]
fn the_notice_shows_its_line_and_its_button_asks_again() {
    let view = code(include_str!("components.rs"));
    let view = between(&view, "fn SignInNotice()", "</Show>");
    assert!(view.contains("<div node_ref=sign_in.root tabindex=\"-1\""));
    assert!(view.contains("<Show when=move || sign_in.shown.with(Option::is_some)>"));
    let button = between(view, "<button", "</button>");
    assert!(button.contains("on:click=move |_| sign_in.ask_again()"));
    assert!(button.contains("on:focus=move |_| sign_in.focus_taken()"));
    assert!(!button.contains(" disabled="), "it would drop the focus");
}

#[test]
fn try_again_on_a_board_asks_the_relay_and_starts_the_wait_again() {
    let board = code(include_str!("views/thread.rs"));
    let retry = between(&board, "let try_again = move || {", "};");
    assert!(retry.contains("relay_retry.with_value(RelayConnection::retry_page);"));
    assert!(retry.contains("attempt.update(|n| *n += 1);"));
    assert!(board.contains("on:click=move |_| try_again()"));
    assert!(board.contains("let Some(card) = card.try_get() else"));
}

#[test]
fn the_palette_asks_for_the_index_and_offers_to_try_again() {
    let search = code(include_str!("views/search.rs"));
    assert!(search.contains("if self.takes_up_loading() { load_index("));
    // A click handler has no owner: what it needs is looked up beforehand.
    let retry = between(&search, "let retry = move |_| {", "};");
    assert!(retry.contains("load_index(zone_store, auth);"));
    let load = between(&search, "fn load_index(", "impl SealedRun");
    assert!(!load.contains("use_auth") && !load.contains("use_zone_key_store"));
    assert!(search.contains("state.can_retry().then(|| view! { <button"));
    assert!(search.contains("on:click=retry"));
}

#[test]
fn the_key_check_is_offered_with_a_button_that_starts_it() {
    let view = code(include_str!("components.rs"));
    let view = view.split_once("fn SignInNotice()").unwrap().1;
    let view = between(
        view,
        "<Show when=move || keys.shown.with(Option::is_some)>",
        "</Show>",
    );
    assert!(view.contains("{move || keys.shown.get().map(|s| s.text)}"));
    let button = between(view, "<button", "</button>");
    assert!(button.contains("on:click=move |_| keys.check()"));
    assert!(button.contains("keys.shown.get().map(|s| s.button)"));
    assert!(!button.contains(" disabled="), "it would drop the focus");
}

#[test]
fn signing_out_settles_the_stored_keys_first() {
    assert!(code(include_str!("app.rs")).contains("<SignOutDialog />"));
    let page = code(include_str!("views/system.rs"));
    assert!(page.contains("sign_out.request("));
    assert!(!page.contains(".logout()") && !page.contains(".logout_to("));
    let view = code(include_str!("components.rs"));
    let dialog = view.split_once("fn SignOutDialog()").unwrap().1;
    assert!(dialog.contains("on:click=move |_| sign_out.choose(choice)"));
    assert!(dialog.contains("sign_out.choose(Choice::Stay)"));
    assert!(dialog.contains("show_what_stayed();"));
}

#[test]
fn the_relay_socket_is_kept_to_the_account_on_the_page() {
    let app = code(include_str!("app.rs"));
    assert!(app.contains("auth.keep_relay_signed_in(relay.clone(), true);"));
    assert!(!app.contains("set_auth_signer") && !app.contains(".connect();"));
}

#[test]
fn held_messages_are_offered_with_a_button_and_a_switch() {
    let view = code(include_str!("components.rs"));
    let view = view.split_once("fn OpenMessages(").unwrap().1;
    let button = between(view, "<button", "</button>");
    assert!(button.contains("on:click=move |_| mail.open()"));
    assert!(button.contains("button.get().map(|b| b.label)"));
    let switch = between(view, "<label", "</label>");
    assert!(switch.contains("prop:checked=move || mail.shown.get().is_some_and(|s| s.auto)"));
    assert!(switch.contains("on:change=move |ev| mail.set_auto(event_target_checked(&ev))"));
    assert!(switch.contains("AUTO_LABEL"));
    let pages = code(include_str!("views/dm.rs"));
    assert_eq!(pages.matches("<OpenMessages />").count(), 2);
}

#[test]
fn an_extension_is_not_asked_at_start_for_messages_already_announced() {
    let app = code(include_str!("app.rs"));
    let start = app
        .split_once("if signer.raw_key_bytes().is_some() {")
        .unwrap()
        .1;
    let (key, extension) = start.split_once("} else {").unwrap();
    assert!(key.contains("dm.subscribe_incoming(&r, signer, &me);"));
    assert!(between(extension, "", "}").contains("start_incoming_watcher(&r, signer, &me);"));
}

#[test]
fn a_closed_post_offers_the_way_to_its_key_in_place() {
    let thread = code(include_str!("views/thread.rs"));
    let locked = between(&thread, "PageCard::Locked { id }) =>", ".into_any()");
    assert!(locked.contains("<KeyOffer />"));
    assert!(thread.contains("{closed.then(|| view! { <KeyOffer /> })}"));
    let view = code(include_str!("components.rs"));
    let offer = view.split_once("fn KeyOffer()").unwrap().1;
    assert!(offer.contains("on:click=move |_| keys.check()"));
}

#[test]
fn a_live_table_shows_the_button_its_messages_wait_for() {
    let table = code(include_str!("views/games.rs"));
    assert!(table.contains("OpenMessages note="));
}

/// What was typed goes only once the relay has taken it: every line that
/// clears a form comes after the relay's yes.
#[test]
fn a_refused_post_edit_or_event_keeps_its_text() {
    let thread = code(include_str!("views/thread.rs"));
    let edit = between(&thread, "let save_edit = {", "let delete_post = {");
    let (before, after) = edit
        .split_once("match writer.publish(&relay, &signed).await { Ok(()) => {")
        .expect("waits for the relay");
    assert!(!before.contains("editing") && !before.contains("published"));
    let yes = after.split_once("Err(why) =>").unwrap().0;
    assert!(yes.contains("editing.try_set(false)") && yes.contains("\"Edit published\""));
    let post = between(&thread, "let submit = {", "let on_pick_file = {");
    let (before, after) = post
        .split_once("match writer.publish_once(&relay, &key, build).await { Ok(signed) => {")
        .expect("waits for the relay");
    assert!(!before.contains("text.set(") && !before.contains("text.try_set("));
    let (yes, no) = after.split_once("Err(why) =>").unwrap();
    assert!(yes.contains("text.try_set(String::new())"));
    assert!(!no.contains("text.") && no.contains("toasts.show(why, ToastVariant::Error)"));
    let events = code(include_str!("views/events.rs"));
    let event = between(&events, "let create_event = {", "view! {");
    let (before, after) = event
        .split_once("match relay.publish_and_wait(&signed).await { Ok(()) => {")
        .expect("waits for the relay");
    assert!(!before.contains("new_title.set(") && !before.contains("new_title.try_set("));
    let yes = after.split_once("Err(why) =>").unwrap().0;
    assert!(yes.contains("new_title.try_set(String::new())"));
}

/// The relay may answer when the page has gone: running one of its callbacks
/// then panics. And a second press must not send the same thing twice.
#[test]
fn a_form_that_waits_for_the_relay_can_be_left_and_sends_once() {
    let thread = code(include_str!("views/thread.rs"));
    let events = code(include_str!("views/events.rs"));
    let edit = between(&thread, "let save_edit = {", "let delete_post = {");
    let post = between(&thread, "let submit = {", "let on_pick_file = {");
    let event = between(&events, "let create_event = {", "view! {");
    for (form, busy) in [
        (&edit, "saving"),
        (&post, "sending"),
        (&event, "publishing"),
    ] {
        let refused = format!("|| {busy}.get_untracked() {{ return; }}");
        assert!(form.contains(&refused), "{busy}");
        assert_eq!(form.matches(&format!("{busy}.set(true);")).count(), 1);
        let after = form
            .split_once("wasm_bindgen_futures::spawn_local(")
            .unwrap()
            .1;
        assert!(after.contains(&format!("let _ = {busy}.try_set(false); }});")));
        assert!(!after.contains(".set("), "a signal of the page: {busy}");
    }
    assert!(post.contains(
        "if !sending.is_disposed() { on_sent.run(()); } \
         else if same_post(&load_draft(Some(&me), &cid)) == sent { save_draft(Some(&me), &cid, \"\"); } \
         note_accepted(&me, &cid, sent);"
    ));
    // A box opened meanwhile with the same text is emptied, and only that one.
    let composer = between(&thread, "fn PostComposer(", "let submit = {");
    assert!(composer.contains(
        "if key == draft_key(&me, &cid_accepted) \
         && text.try_with_untracked(|t| same_post(t) == sent) == Some(true) { \
         let _ = text.try_set(String::new()); let _ = reply_to.try_set(None); }"
    ));
    assert_eq!(post.matches(".run(").count(), 1);
    // Send is off for a text that is on its way, in whatever box, and a text
    // the relay was silent about goes out as the same event.
    assert!(post.contains("let Some(on_its_way) = posts.start(&me, &cid, &body) else { return; };"));
    assert!(post.contains("match writer.publish_once(&relay, &key, build).await {"));
    // The same event only for the same topic and quoted post, which is kept with
    // the draft from the moment the topic is known.
    assert!(post.contains("let key = post_key(&me, &tags, &body);"));
    assert!(composer.contains(
        "let held = keep_quote(draft, &opened_on, before.flatten().as_ref(), now); \
         if held.quote != chosen { reply_to.set(held.quote.clone()); } Some(held)"
    ));
    assert!(post.contains("drop(on_its_way); let _ = sending.try_set(false); });"));
    assert!(thread.contains("disabled=move || { on_its_way() ||"));
    let app = code(include_str!("app.rs"));
    assert!(app.contains("provide_context(crate::views::thread::PostsWaiting::default());"));
    assert!(events.contains("prop:disabled=move || publishing.try_get().unwrap_or(false)"));
    assert!(thread.contains("prop:disabled=move || saving.try_get().unwrap_or(false)"));
}

/// What a form says after waiting goes through `not_done`, which claims nothing
/// when the relay was silent.
#[test]
fn no_form_calls_silence_a_refusal() {
    let events = include_str!("views/events.rs");
    assert!(events.contains("not_done(\"Event not published\", &"));
}

/// A deletion is said to be published once the relay has taken it.
#[test]
fn a_deletion_waits_for_the_relay() {
    let thread = code(include_str!("views/thread.rs"));
    let delete = between(&thread, "let delete_post = {", "let report_post = {");
    let (before, after) = delete
        .split_once("match relay.publish_and_wait(&signed).await { Ok(()) =>")
        .expect("waits for the relay");
    assert!(before.contains("if deleting.get_untracked() { return; }"));
    assert!(before.contains("deleting.set(true);") && !before.contains("toasts"));
    let (yes, no) = after.split_once("Err(why) =>").unwrap();
    assert!(yes.contains("\"Deletion published (NIP-09)\""));
    assert!(no.contains("not_done(\"Delete failed\", &why)"));
    assert!(no.contains("let _ = deleting.try_set(false);"));
}

/// A failed read is repeated by the member's press only.
#[test]
fn governance_reads_that_failed_have_a_button() {
    let page = code(include_str!("views/governance.rs"));
    let notice = between(&page, "{CASES_NOT_READ}", "</Show>");
    assert!(notice.contains(".retry(); receipts.retry();"));
    assert_eq!(page.matches(".retry()").count(), 2);
}

/// Every way to sign in may have to ask first, on any page.
#[test]
fn the_question_before_a_key_is_removed_is_on_every_page() {
    assert!(code(include_str!("app.rs")).contains("<ReplaceDialog />"));
    let view = code(include_str!("components.rs"));
    let dialog = view.split_once("fn ReplaceDialog()").unwrap().1;
    assert!(dialog.contains("if ev.key() == \"Escape\" { answer(false); }"));
    // A click outside cancels, and one inside leaves the focus where Escape works.
    assert!(dialog.contains("<div tabindex=\"-1\" class=\"bbs-overlay\""));
    assert!(dialog.contains("on:click=move |_| answer(false) on:keydown="));
    assert!(dialog.contains("class=\"bbs-modal\" on:click=|ev| ev.stop_propagation()"));
    let (cancel, go_on) = dialog.split_once("{CANCEL}").unwrap();
    assert!(cancel.contains("node_ref=first"), "it has the focus");
    assert!(cancel.contains("on:click=move |_| answer(false)"));
    assert!(go_on.contains("on:click=move |_| answer(true)"));
    // The answer takes the dialog away, so it waits until the click is over.
    assert!(!dialog.contains("answer_question"));
    assert!(view.contains(
        "set_timeout_once( move || nostr_bbs_client_core::auth::answer_question(go_on), 0, );"
    ));
}

/// Of an account that is only stored on this device (locked) the BBS shows
/// nothing, so a page asks for the member who is signed in. `pubkey()` also
/// names a locked account: it is left to code that shows nothing.
#[test]
fn a_page_shows_nothing_of_a_locked_account() {
    for (page, left) in [
        (include_str!("shell.rs"), 0),
        (include_str!("views/system.rs"), 0),
        (include_str!("views/pod.rs"), 0),
        (include_str!("views/events.rs"), 0),
        (include_str!("views/bookmarks.rs"), 0),
        (include_str!("views/governance.rs"), 0),
        (include_str!("views/members.rs"), 0),
        (include_str!("views/wallet.rs"), 0),
        // With a signer beside it, which a locked account has not.
        (include_str!("views/dm.rs"), 3),
        (include_str!("views/games.rs"), 2),
    ] {
        assert_eq!(code(page).matches(".pubkey()").count(), left);
    }
    let system = code(include_str!("views/system.rs"));
    assert!(!system.contains("\"Anon\""), "a name nobody typed");
    assert!(system.contains("if !signed_in.get() { return view! { <EmptyCard"));
    let shell = code(include_str!("shell.rs"));
    assert_eq!(shell.matches("if signed_in.get() {").count(), 2);
    assert!(shell.contains("signed_in.get().then(|| view! { <SubsTopBarButton /> })"));
}
