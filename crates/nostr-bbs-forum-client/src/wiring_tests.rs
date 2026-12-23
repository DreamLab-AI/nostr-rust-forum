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
