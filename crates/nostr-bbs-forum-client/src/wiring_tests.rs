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
fn a_private_message_page_says_its_pictures_are_not_encrypted() {
    // Above the panel's states, so it is there before and after a picture is chosen.
    let panel = code(include_str!("components/image_upload.rs"));
    let view = panel
        .split_once("view! { <div class=\"glass-card")
        .unwrap()
        .1;
    let above = between(view, ">", "{move || match state.get()");
    assert!(above.contains("{PICTURE_NOTE}"));
    let note = between(&panel, "const PICTURE_NOTE: &str =", ";");
    assert!(note.contains("Pictures are not encrypted"));

    // Every promise of secrecy is about the text of a message.
    let promises = [
        include_str!("pages/dm_chat.rs"),
        include_str!("pages/dm_list.rs"),
    ]
    .map(code);
    let mut seen = 0;
    for page in &promises {
        for promise in page.split("explainer=\"").skip(1) {
            let (promise, slug) = promise.split_once("\" slug=\"").unwrap();
            if !["encryption", "nip44"].iter().any(|s| slug.starts_with(s)) {
                continue;
            }
            assert!(promise.contains("the text of your messages"), "{promise}");
            assert!(promise.contains("Pictures are not encrypted"), "{promise}");
            seen += 1;
        }
    }
    assert_eq!(seen, 3);
    let glossary = code(include_str!("pages/glossary.rs"));
    let entry = between(&glossary, "<Entry id=\"encryption\"", "</Entry>");
    assert!(entry.contains("The text of your private messages"));
    assert!(entry.contains("Pictures you add to a private message are not"));
    let home = code(include_str!("pages/home.rs"));
    let card = between(&home, "title=\"Private by default\"", "/>");
    assert!(card.contains("The text of your private messages"));
    let detail = between(&home, "\"End-to-end encrypted messages. \"", "</li>");
    assert!(detail.contains("can read the text. Pictures are not encrypted."));
    let footer = between(&code(include_str!("app.rs")), "<footer", "</footer>").to_string();
    assert!(footer.contains("Private message text is end-to-end encrypted"));
    assert!(!footer.contains("\"End-to-end encrypted\""));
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
fn held_messages_are_offered_with_a_button_and_a_switch() {
    let view = code(include_str!("components/open_messages.rs"));
    let view = view.split_once("fn OpenMessages()").unwrap().1;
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
