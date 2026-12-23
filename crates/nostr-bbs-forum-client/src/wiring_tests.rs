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
fn every_page_has_the_sign_in_notice_above_its_content() {
    let app = code(include_str!("app.rs"));
    assert!(app
        .contains("<crate::components::sign_in_notice::SignInNotice /> <main id=\"main-content\""));
}

#[test]
fn a_member_signed_out_at_load_is_told_why_and_where_to_sign_in() {
    let view = code(include_str!("components/sign_in_notice.rs"));
    let view = view.split_once("fn SignInNotice()").unwrap().1;
    let view = between(
        view,
        "<Show when=move || signed_out.with(Option::is_some)>",
        "</Show>",
    );
    assert!(view.contains("{move || signed_out.get()}"));
    assert!(view.contains("href=base_href(\"/login\")"));
}

#[test]
fn the_notice_shows_its_line_and_its_button_asks_again() {
    let view = code(include_str!("components/sign_in_notice.rs"));
    let view = between(&view, "fn SignInNotice()", "</Show>");
    assert!(view.contains("<div node_ref=sign_in.root tabindex=\"-1\""));
    assert!(view.contains("<Show when=move || sign_in.shown.with(Option::is_some)>"));
    let button = between(view, "<button", "</button>");
    assert!(button.contains("on:click=move |_| sign_in.ask_again()"));
    assert!(button.contains("on:focus=move |_| sign_in.focus_taken()"));
    assert!(!button.contains(" disabled="), "it would drop the focus");
}

/// The strings in `src`, as the page shows them.
fn strings(src: &str) -> Vec<String> {
    let src = code(src);
    let mut chars = src.chars();
    let mut found = Vec::new();
    while chars.by_ref().any(|c| c == '"') {
        let mut text = String::new();
        while let Some(c) = chars.next().filter(|c| *c != '"') {
            match c {
                // A line continued in the source; `code` left one space.
                '\\' => text.extend(chars.next().filter(|c| *c != ' ')),
                c => text.push(c),
            }
        }
        found.push(text);
    }
    found
}

/// Whether a string is about who can read what.
fn speaks_of_secrecy(text: &str) -> bool {
    let text = text.to_lowercase();
    let any = |words: &[&str]| words.iter().any(|w| text.contains(w));
    any(&[
        "encrypt",
        "scrambl",
        "gibberish",
        "unwrap",
        "'t read",
        "’t read",
        "cannot read",
    ]) || any(&["only you", "only the", "no one", "nobody"])
        || any(&["message", "conversation", "picture"])
            && any(&["private", "secret", "secure", "safe"])
}

/// Each string of a page that speaks of secrecy, exactly and in order: one that
/// is added, changed or taken away fails here. Encryption covers the text of a
/// private message and not its pictures, and each place has to say so.
#[test]
fn every_word_about_private_messages_is_about_their_text() {
    const NIP44: &str = "The encryption standard that scrambles the text of your messages so \
        only you and the recipient can read it, not even the server. Pictures are not encrypted.";
    let pages: [(&str, &str, &[&str]); 6] = [
        (
            "components/image_upload.rs",
            include_str!("components/image_upload.rs"),
            &[
                "Pictures are not encrypted, only the text of a message is. Do not send a \
             picture that only the two of you should see.",
            ],
        ),
        (
            "pages/dm_chat.rs",
            include_str!("pages/dm_chat.rs"),
            &[
                "Text end-to-end encrypted",
                "This covers the text of your messages: it is scrambled on your device and \
             only unscrambled on theirs, so the server only sees gibberish. Pictures are \
             not encrypted.",
                "encryption",
                "The text of messages is encrypted (",
                NIP44,
            ],
        ),
        (
            "pages/dm_list.rs",
            include_str!("pages/dm_list.rs"),
            &[
                "Private conversations with encrypted text",
                "Text encrypted (",
                NIP44,
                "This browser extension can’t read encrypted messages",
                "You’re signed in with a Nostr extension that doesn’t support NIP-44 \
             encryption, which direct messages require. You can browse and post, but DMs \
             sent to you can’t be decrypted here. To read them, sign in with your key \
             (nsec) instead, or switch to an extension that supports NIP-44.",
                "Start a new conversation with encrypted text by clicking \"New Message\" \
             above.",
            ],
        ),
        (
            "pages/home.rs",
            include_str!("pages/home.rs"),
            &[
                "The text of your private messages stays between you and the people you \
             choose. We can't read it.",
                "End-to-end encrypted message text. ",
                "Direct messages use NIP-44 encryption, so only you and the person you're ",
                "talking to can read the text. Pictures are not encrypted.",
                "NIP-44 Encryption",
            ],
        ),
        (
            "pages/glossary.rs",
            include_str!("pages/glossary.rs"),
            &[
                "encryption",
                "End-to-end encryption",
                "end-to-end encrypted",
                ", it is scrambled on your device and only unscrambled on the other person's \
             device. The server that carries the message — and anyone who might be \
             watching it — only ever sees gibberish.",
                "The text of your private messages on this forum is end-to-end encrypted, so \
             no one in the middle can read it. Pictures you add to a private message are \
             not encrypted.",
                "\"NIP-44 Encrypted\"",
                "\"NIP-44\" is simply the name of the modern encryption recipe this forum uses \
             to scramble the text of private messages. \"NIP\" stands for ",
                " — a numbered standard that apps agree to follow so they all encrypt and \
             decrypt the same way.",
                "In short: \"NIP-44 encrypted\" means the text of your message is locked with \
             a strong, well-reviewed method that only you and the recipient can open. \
             Pictures are not encrypted. See ",
                "#encryption",
                "end-to-end encryption",
                "Gift wrap & private messages",
                "When you send a direct message, the forum doesn't just encrypt the words — it \
             also ",
                " the whole message so that even the fact that you two are talking, and when, \
             is hidden from onlookers. Only the recipient can unwrap it. Pictures are not \
             encrypted.",
                ": a private direct message between members.",
            ],
        ),
        (
            "app.rs",
            include_str!("app.rs"),
            &["Private message text is end-to-end encrypted"],
        ),
    ];
    for (page, src, expected) in pages {
        let all = strings(src);
        let said: Vec<_> = all.iter().filter(|s| speaks_of_secrecy(s)).collect();
        assert_eq!(said, expected, "{page}");
        // Nor may the list above be given a promise for a whole message.
        for text in all.iter().map(|s| s.to_lowercase()) {
            // The glossary's word to be explained.
            if text == "end-to-end encrypted" && page == "pages/glossary.rs" {
                continue;
            }
            for blanket in [
                "end-to-end encrypted",
                "messages are encrypted",
                "contents remain encrypted",
                "read them.",
            ] {
                let limited = text.contains("text") || text.contains("to read them, sign in");
                assert!(limited || !text.contains(blanket), "{page}: {text}");
            }
        }
    }

    // The note stands above the panel's states: there before and after a choice.
    let panel = code(include_str!("components/image_upload.rs"));
    let above = between(
        &panel,
        "view! { <div class=\"glass-card",
        "{move || match state",
    );
    assert!(above.contains("{PICTURE_NOTE}</p>"));
}

#[test]
fn the_relay_list_is_not_signed_before_the_relay_sign_in() {
    let app = code(include_str!("app.rs"));
    let effect = between(&app, "let published_relay_list =", "let pubkey =");
    assert!(effect.contains(
        "let relay_authed = relay.authenticated(); let auth_k10002 = auth; \
         Effect::new(move |_| { if !relay_authed.get() { return; }"
    ));
}

#[test]
fn a_page_that_timed_out_gives_the_sign_in_s_reason() {
    for (page, reason) in [
        (
            include_str!("pages/category.rs"),
            "relay_for_totals .with_value(|r| r.sign_in().get()) .page_reason(auth.get().is_nip07), \"",
        ),
        (
            include_str!("pages/section.rs"),
            "sign_in.get().page_reason(auth.get().is_nip07), detail,",
        ),
        (
            include_str!("pages/thread.rs"),
            "sign_in.try_get()?.page_reason(auth.state().try_get()?.is_nip07), \"",
        ),
    ] {
        let page = code(page);
        let gated = format!("timeout_detail( zone_is_gated(&category_slug(), &load_zones()), {reason}");
        assert!(page.contains(&gated), "{reason}");
        assert!(page.contains("= deadline_after_sign_in("), "{reason}");
    }
}

#[test]
fn counts_wait_for_an_answer_that_covers_the_zone() {
    let forums = code(include_str!("pages/forums.rs"));
    assert!(forums.contains(
        "let posts_known = answered.settles(zone.visibility != ZoneVisibility::Public); match"
    ));
    let section = code(include_str!("pages/section.rs"));
    assert!(section.contains(
        "class:invisible=move || !matches!(branch.try_get(), Some(ListBranch::List(_))) >"
    ));
}

#[test]
fn the_first_message_search_loads_every_index_together() {
    let search = code(include_str!("components/global_search.rs"));
    let run = between(&search, "let do_search = move || {", "let relay =");
    assert!(run.ends_with("searched.set(true); loading.set(true); "));
    assert!(search.contains("loads_index(is_open.get(), extension.get(), searched.get())"));
    let load = between(
        &search,
        "retries.track(); if !wants_index.get()",
        "let failure =",
    );
    assert!(load.contains("sealed_search::load_all(&store, &*signer).await;"));
    assert!(!load.contains("for zone in"));
}

#[test]
fn a_failed_index_is_shown_with_a_way_to_try_again() {
    let search = code(include_str!("components/global_search.rs"));
    let line = between(&search, "{move || failure.get().map(|why| view! {", "})} <");
    assert!(line.contains("{why} {readiness().can_retry().then(|| view! {"));
    assert!(line.contains("on:click=retry_index>\"Try again\""));
    assert!(search.contains("let retry_index = move |_| { retries.update("));
    assert!(
        search.contains("failure.with(Option::is_some) || search_error.with(Option::is_some))>")
    );
}

#[test]
fn the_key_check_is_offered_with_a_button_that_starts_it() {
    let view = code(include_str!("components/sign_in_notice.rs"));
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
fn every_way_to_sign_out_settles_the_stored_keys_first() {
    let app = code(include_str!("app.rs"));
    assert!(app.contains("<crate::components::sign_out_dialog::SignOutDialog />"));
    for (page, call) in [
        (app, "sign_out.request("),
        (code(include_str!("pages/settings.rs")), "sign_out.request("),
        (
            code(include_str!("components/welcome_onboarding.rs")),
            "leave.request(",
        ),
    ] {
        assert!(page.contains(call));
        assert!(!page.contains(".logout()") && !page.contains(".logout_to("));
    }
    let dialog = code(include_str!("components/sign_out_dialog.rs"));
    assert!(dialog.contains("on_close=stay"), "closing it is staying");
    assert!(dialog.contains("let stay = Callback::new(move |()| sign_out.choose(Choice::Stay));"));
    assert!(dialog.contains("show_what_stayed();"));
    assert!(dialog.contains("on:click=move |_| sign_out.choose(choice)"));
}

#[test]
fn held_messages_are_offered_with_a_button_and_a_switch() {
    let view = code(include_str!("components/open_messages.rs"));
    let view = view.split_once("fn OpenMessages(").unwrap().1;
    let button = between(view, "<button", "</button>");
    assert!(button.contains("on:click=move |_| mail.open()"));
    assert!(button.contains("button.get().map(|b| b.label)"));
    let switch = between(view, "<label", "</label>");
    assert!(switch.contains("prop:checked=move || mail.shown.get().is_some_and(|s| s.auto)"));
    assert!(switch.contains("on:change=move |ev| mail.set_auto(event_target_checked(&ev))"));
    assert!(switch.contains("AUTO_LABEL"));
    for page in [
        include_str!("pages/dm_list.rs"),
        include_str!("pages/dm_chat.rs"),
        include_str!("components/poker_coach.rs"),
    ] {
        assert!(code(page).contains("open_messages::OpenMessages />"));
    }
    assert_eq!(
        code(include_str!("app.rs"))
            .matches("<HeldCount />")
            .count(),
        2
    );
}

#[test]
fn a_closed_post_offers_the_way_to_its_key_in_place() {
    let thread = code(include_str!("pages/thread.rs"));
    let locked = thread
        .rsplit_once("PageCard::Locked { id } => {")
        .unwrap()
        .1;
    let locked = between(locked, "let note", ".into_any()");
    assert!(locked.contains("key_offer::key_offer_for(note)"));
    let body = thread.split_once("fn PostBody(").unwrap().1;
    let body = between(body, "let offer =", "{media_urls");
    assert!(body.starts_with(" crate::components::key_offer::key_offer_for(&content);"));
    assert!(body.contains("{offer}"));
    let bubble = code(include_str!("components/message_bubble.rs"));
    assert!(bubble.contains("key_offer::key_offer_for(&content)"));
    let offer = code(include_str!("components/key_offer.rs"));
    assert!(offer.contains("on:click=move |_| keys.check()"));
}

#[test]
fn a_live_table_shows_the_button_its_messages_wait_for() {
    let table = code(include_str!("pages/table.rs"));
    assert!(table.contains("OpenMessages note="));
}

/// What was typed goes only once the relay has taken it.
#[test]
fn a_refused_topic_edit_or_event_keeps_its_text() {
    for page in [
        include_str!("pages/category.rs"),
        include_str!("pages/section.rs"),
    ] {
        let page = code(page);
        let publish = page.split_once("async fn publish_topic_root(").unwrap().1;
        assert!(publish.contains("zone_writer.publish(relay, &signed).await }"));
    }
    let category = code(include_str!("pages/category.rs"));
    assert_eq!(
        category
            .matches("topic_name.try_set(String::new())")
            .count(),
        1
    );
    assert!(category.contains("Ok(()) => { let _ = topic_name.try_set(String::new());"));
    let section = code(include_str!("pages/section.rs"));
    assert!(section.contains(
        "if here { let _ = create_error.try_set(Some(e)); \
         let _ = topic_restore.try_set(Some(body_for_restore)); }"
    ));
    assert!(section.contains(
        "let here = resolved_channel.try_get_untracked().flatten().is_some_and(|c| c.id == cid);"
    ));
    // Said where the member is by then.
    let said =
        "Err(e) => { toasts.show( format!(\"Topic not created: {e}\"), ToastVariant::Error, );";
    assert!(category.contains(said));
    assert!(
        section.contains("toasts.show(format!(\"Topic not created: {e}\"), ToastVariant::Error);")
    );
    let thread = code(include_str!("pages/thread.rs"));
    let edit = between(&thread, "let publish_edit = {", "let publish_delete = {");
    // Not sealed, not signed, refused: each puts the text back.
    assert_eq!(edit.matches("put_back(typed);").count(), 3);
    assert!(edit.contains("if open() { let _ = edit_restore.try_set(Some(text)); }"));
    let (before, _) = edit
        .split_once("match zone_writer.publish(&relay, &signed).await { Ok(()) => {")
        .expect("waits for the relay");
    assert!(!before.contains("editing_id.try_set") && !before.contains("editing_id.set"));
    let reply = between(&thread, "let do_send_reply = {", "let send_callback =");
    assert_eq!(reply.matches("put_back(original);").count(), 3);
    assert!(reply.contains(
        "match zone_writer.publish(&relay, &signed).await { \
         Ok(()) => on_own_reply(signed, reply_root), \
         Err(why) => { toasts.show(why, ToastVariant::Error); put_back(original); } }"
    ));
    assert!(reply.contains(
        "if opened_root.try_get_untracked().flatten() == Some(written_for) { \
         let _ = restore_failed.try_set(Some(text)); }"
    ));
    assert_eq!(thread.matches("restore_failed=edit_restore").count(), 2);
    let event = code(include_str!("components/create_event_modal.rs"));
    assert!(event.contains("match relay.publish_and_wait(&event).await { Ok(()) => {"));
    let comment = code(include_str!("components/thread_view.rs"));
    assert!(comment.contains(
        "match relay.publish_and_wait(&signed).await { Ok(()) => { let _ = reply_text_sig"
    ));
    let report = code(include_str!("components/report_button.rs"));
    assert!(report.contains("let sent = relay.publish_and_wait(&signed).await;"));
    let game = code(include_str!("components/poker_schedule.rs"));
    let (_, after) = game
        .split_once("if let Err(why) = relay.publish_and_wait(&event).await {")
        .expect("waits for the relay");
    assert!(after.contains(".send_message(") && after.contains("on_close.run(())"));
}

/// The relay may answer when the page has gone: running one of its callbacks
/// then panics. And a second press must not send the same thing twice.
#[test]
fn a_form_that_waits_for_the_relay_can_be_left_and_sends_once() {
    let event = code(include_str!("components/create_event_modal.rs"));
    let game = code(include_str!("components/poker_schedule.rs"));
    let comment = code(include_str!("components/thread_view.rs"));
    let report = code(include_str!("components/report_button.rs"));
    let category = code(include_str!("pages/category.rs"));
    let submit = |form: &str| form.split_once("let on_submit = ").unwrap().1.to_string();
    for form in [submit(&event), submit(&game)] {
        assert!(form.contains("if submitting.get_untracked() { return; }"));
        let (_, after) = form.split_once(".publish_and_wait(&event).await").unwrap();
        let after = after.split_once("let on_modal_close").unwrap().0;
        let (unguarded, guarded) = after
            .split_once("if !submitting.is_disposed() {")
            .expect("asks whether the page is there");
        assert!(!unguarded.contains(".run(") && guarded.contains("on_close.run(())"));
        assert!(!unguarded.contains(".set("), "a signal of the page");
    }
    assert!(game.contains("toasts.show(msg.clone(), ToastVariant::Error);"));
    assert!(comment.contains("if content.trim().is_empty() || sending.get_untracked()"));
    assert!(report.contains("if reason.is_empty() || submitting.get_untracked()"));
    assert!(category.contains("if creating.get_untracked() { return; }"));
}
