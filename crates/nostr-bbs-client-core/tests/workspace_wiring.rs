//! Checks of the source text of the two workspace views. **Not tests of
//! behaviour.** The views compile for the browser only, so nothing here runs
//! them: each test reads a view, comments and whitespace removed, and compares
//! the guarding statement in its context with what the safety rule needs.
//!
//! - Only the statements written below are checked. A guard that is not here
//!   can be removed without a failure.
//! - Those are compared whole, so any edit to one fails here, a reworded message
//!   included. Read the edit against the rule, then update the expected text.
//! - Input calls are counted, so another path to the PTY fails here too. A path
//!   that writes to the socket under a new name would not be counted.
//! - A pass shows that the text is as expected, not that a browser closes a
//!   microphone or discards a draft. Macros, `cfg` attributes and changes to
//!   the types a view calls are not seen.

/// `src` above its unit tests, with line and block comments removed. String
/// and character literals are kept as written.
fn uncommented(src: &str) -> String {
    let end = src.find("#[cfg(test)]\nmod tests").unwrap_or(src.len());
    let mut rest = &src[..end];
    let mut out = String::new();
    while let Some(c) = rest.chars().next() {
        let taken = if rest.starts_with("//") {
            rest.find('\n').unwrap_or(rest.len())
        } else if rest.starts_with("/*") {
            out.push(' ');
            block_comment(rest)
        } else {
            let taken = literal(rest).unwrap_or(c.len_utf8());
            out.push_str(&rest[..taken]);
            taken
        };
        rest = &rest[taken..];
    }
    out
}

/// The length of the (possibly nested) block comment opening `src`.
fn block_comment(src: &str) -> usize {
    let (mut depth, mut at) = (0, 0);
    while at < src.len() {
        if src[at..].starts_with("/*") {
            depth += 1;
            at += 2;
        } else if src[at..].starts_with("*/") {
            depth -= 1;
            at += 2;
            if depth == 0 {
                return at;
            }
        } else {
            at += src[at..].chars().next().map_or(1, char::len_utf8);
        }
    }
    panic!("unclosed block comment")
}

/// The length of the string or character literal opening `src`, if one does.
fn literal(src: &str) -> Option<usize> {
    let hashes = src
        .strip_prefix('r')
        .map(|s| s.len() - s.trim_start_matches('#').len());
    if let Some(n) = hashes.filter(|n| src[1 + n..].starts_with('"')) {
        let close = format!("\"{}", "#".repeat(n));
        return src[n + 2..].find(&close).map(|i| n + 2 + i + close.len());
    }
    if let Some(body) = src.strip_prefix('"') {
        let mut escaped = false;
        for (i, c) in body.char_indices() {
            match c {
                '"' if !escaped => return Some(i + 2),
                '\\' => escaped = !escaped,
                _ => escaped = false,
            }
        }
        return None;
    }
    // A character, not a lifetime: one character or an escape, then a quote.
    let body = src.strip_prefix('\'')?;
    let first = body.chars().next()?;
    let from = if first == '\\' { 2 } else { first.len_utf8() };
    let close = body.get(from..)?.find('\'')?;
    (first == '\\' || close == 0).then(|| 1 + from + close + 1)
}

fn squash(src: &str) -> String {
    src.split_whitespace().collect()
}

/// A view's text, comments and whitespace removed.
struct View {
    code: String,
    words: String,
}

impl View {
    fn of(src: &str) -> Self {
        let words = uncommented(src);
        Self {
            code: squash(&words),
            words,
        }
    }

    /// The text inside the braces of the one block that `opening` opens.
    fn block(&self, opening: &str) -> &str {
        block(&self.code, opening)
    }

    fn assert_block(&self, opening: &str, expected: &str) {
        assert_eq!(self.block(opening), squash(expected), "{opening}");
    }

    fn assert_has(&self, text: &str) {
        assert!(self.code.contains(&squash(text)), "missing: {text}");
    }

    /// How often the identifier `name` occurs, as a whole word.
    fn count(&self, name: &str) -> usize {
        self.words
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter(|word| *word == name)
            .count()
    }

    fn assert_counts(&self, expected: &[(&str, usize)]) {
        for (name, count) in expected {
            assert_eq!(self.count(name), *count, "occurrences of `{name}`");
        }
    }
}

/// Byte positions of `code` outside string literals, with the bracket depth
/// after each.
fn depths(code: &str) -> Vec<(usize, char, i32)> {
    let (mut at, mut depth, mut out) = (0, 0, Vec::new());
    while let Some(c) = code[at..].chars().next() {
        if let Some(n) = literal(&code[at..]) {
            at += n;
            continue;
        }
        match c {
            '{' | '(' | '[' => depth += 1,
            '}' | ')' | ']' => depth -= 1,
            _ => {}
        }
        out.push((at, c, depth));
        at += c.len_utf8();
    }
    out
}

/// The text inside the braces of the block that `opening`, ending in `{`,
/// opens. `opening` must occur exactly once.
fn block<'a>(code: &'a str, opening: &str) -> &'a str {
    let opening = squash(opening);
    assert!(opening.ends_with('{'), "{opening}");
    assert_eq!(code.matches(&opening).count(), 1, "one `{opening}`");
    let start = code.find(&opening).expect("counted") + opening.len();
    let end = depths(&code[start..])
        .into_iter()
        .find(|(_, c, depth)| *c == '}' && *depth < 0)
        .unwrap_or_else(|| panic!("unclosed `{opening}`"));
    &code[start..start + end.0]
}

/// The statements at the top level of a block, so that one moved under a
/// condition is no longer among them.
fn statements(block: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut from = 0;
    for (at, c, depth) in depths(block) {
        let rest = &block[at + 1..];
        let ends_block = c == '}'
            && (block[from..].starts_with("if") || block[from..].starts_with("match"))
            && !rest.starts_with("else")
            && !rest.starts_with(';');
        if depth == 0 && (c == ';' || ends_block) {
            out.push(&block[from..=at]);
            from = at + 1;
        }
    }
    out.push(&block[from..]);
    out
}

fn controls() -> View {
    View::of(include_str!("../src/stratum/speech/controls.rs"))
}
fn bbs_speech() -> View {
    View::of(include_str!("../src/stratum/speech/bbs.rs"))
}
fn bbs_view() -> View {
    View::of(include_str!("../src/stratum/ui.rs"))
}
fn forum_view() -> View {
    View::of(include_str!(
        "../../nostr-bbs-forum-client/src/workspace_panel/browser.rs"
    ))
}

#[test]
fn the_reader_of_these_checks_drops_comments_and_keeps_literals() {
    let src = "a(); // b()\n/* c() /* d() */ */ e(\"//f\", '\"', r#\"/*g\"#); // h\n";
    assert_eq!(squash(&uncommented(src)), "a();e(\"//f\",'\"',r#\"/*g\"#);");
    assert_eq!(
        statements("if x { a(); } b(\"}\"); c"),
        ["if x { a(); }", " b(\"}\");", " c"]
    );
}

#[test]
fn source_s1_forum_target_changes_and_disconnects_reset_the_panel() {
    let view = forum_view();
    view.assert_block(
        "fn reset(self, node: usize, reason: &str) {",
        "self.panel.update(|p| p.reset(node));
         self.voice_node.set(None);
         self.windows.set(windows::Windows::default());
         self.deadline.set_value(None);
         self.stream.set_value(None);
         self.follow.set(true);
         self.issue.set(reason.to_string());",
    );
    for (event, reason) in [
        ("close", "Session closed. Connect again when ready."),
        (
            "error",
            "Connection failed. Check session access and reconnect.",
        ),
    ] {
        view.assert_has(&format!(
            "let {event} = EventListener::new(&socket, \"{event}\", move |_| {{
                 if self.current(epoch) {{ self.stop(\"{reason}\"); }}
             }});"
        ));
    }
    view.assert_block(
        "let switch = move |event| {",
        "if let Ok(index) = event_target_value(&event).parse::<usize>() {
             if index < count { c.reset(index, \"\"); }
         }",
    );
    view.assert_has("<select on:change=switch>");
    view.assert_block(
        "impl Drop for Connection {",
        "fn drop(&mut self) {
             self.listeners.clear();
             let _ = self.socket.close();
         }",
    );
}

#[test]
fn source_s1_bbs_explicit_disconnect_and_node_switch_reset_the_view() {
    let view = bbs_view();
    view.assert_block(
        "let disconnect_ws = Callback::new(move |()| {",
        "#[cfg(target_arch = \"wasm32\")]
         {
             generation.update_value(|n| *n = n.wrapping_add(1));
             ws_sv.set_value(None);
         }
         connected.set(false);
         connecting.set(false);
         windows.set(windows::Windows::default());
         advertised.set(false);
         if active_tab.get_untracked() == StratumTab::Voice {
             active_tab.set(StratumTab::Text);
         }
         owner.set(None);
         cmd_input.set(String::new());
         terminal_sv.set_value(VtTerminal::new(80, 24));
         terminal_rev.update(|n| *n = n.wrapping_add(1));
         status_line.set(\"Detached\".to_owned());",
    );
    let select = statements(view.block("let select_node = Callback::new(move |idx: usize| {"));
    for statement in ["disconnect_ws.run(());", "selected_idx.set(idx);"] {
        assert!(select.contains(&squash(statement).as_str()), "{statement}");
    }
    let attach = view.block("let on_attach = Callback::new(move |()| {");
    assert!(statements(attach).contains(&"disconnect_ws.run(());"));
}

#[test]
fn source_s1_private_voice_is_keyed_to_the_pinned_window() {
    let controls = controls();
    controls.assert_block(
        "let view = Memo::new(move |_| {",
        "let node = node.get()?;
         let owner = owner.get()?;
         windows.with(|w| {
             if w.pending.is_some() { return None; }
             let active = w.entries.iter().find(|t| t.active)?;
             Some((
                 node,
                 owner,
                 active.id.clone(),
                 active.name.clone(),
                 w.pinned.as_ref() == Some(&active.id),
             ))
         })",
    );
    controls.assert_has(
        "key=|(n,o,id,name,pinned)|(n.node.clone(),n.origin.clone(),n.session.clone(),o.clone(),id.clone(),name.clone(),*pinned)",
    );
    let children = controls.block("children=move|target|{");
    assert!(children.contains(&squash("if !pinned { return view!{")));
    assert!(children.ends_with(&squash(
        "}
         let current=Callback::new(move|()|view.try_get_untracked().flatten().as_ref()==Some(&target));
         view!{<Speech node owner window current send pose/>}.into_any()"
    )));
    controls.assert_block(
        "fn valid(self) -> bool {",
        "!self.job.is_disposed()
             && self.current.run(())
             && self.key.get_untracked() == self.owner.try_get_value()
             && web_sys::window()
                 .and_then(|w| w.document())
                 .is_some_and(|d| !d.hidden())",
    );
}

/// BBS browser voice is not limited to a pinned window: with nothing pinned
/// its target is the shared session (ADR-2046 decision 6). This checks only
/// that it is keyed to the attachment, the account and what it shows.
#[test]
fn source_s1_browser_voice_is_keyed_to_the_attached_target() {
    let bbs = bbs_speech();
    bbs.assert_block(
        "let target = Memo::new(move |_| {",
        "if !browser.get() { return None; }
         let n = node.get()?;
         let key = owner.get()?;
         windows.with(|w| {
             if w.pending.is_some() { return None; }
             let view = match w.pinned.as_deref() {
                 Some(id) => {
                     let t = w.entries.iter().find(|t| t.active && t.id == id)?;
                     format!(\"{} ({id})\", t.name)
                 }
                 None => \"shared session (the active window can change)\".to_owned(),
             };
             Some((key, n.origin, format!(\"{} / {} / {view}\", n.alias, n.session),))
         })",
    );
    bbs.assert_has("key=|t|t.clone() children=move|entry|{");
    bbs.assert_block(
        "children=move|entry|{",
        "let label=entry.2.clone();
         let valid=Callback::new(move|()|target.try_get_untracked().flatten().as_ref()==Some(&entry));
         view!{<BrowserSpeech valid send pose target=label/>}",
    );
}

#[test]
fn source_s1_s4_both_views_drop_the_draft_when_a_switch_starts_or_lands() {
    let forum = forum_view();
    forum.assert_block(
        "fn switch_frame(self, frame: String) {",
        "let epoch = self.panel.with_untracked(|p| p.epoch);
         self.panel.update(|p| p.edit(String::new()));
         self.issue.set(String::new());
         if !self.send(|s| s.send_with_str(&frame)) {
             return self.stop(\"Window switch failed. Reconnect to continue.\");
         }
         self.deadline.set_value(Some(Timeout::new(10000, move || {
             if self.current(epoch) && self.windows.with_untracked(|w| w.pending.is_some()) {
                 self.stop(\"Window switch timed out. Reconnect to continue.\");
             }
         })));",
    );
    // What `pin_over` does with the draft is tested in `stratum_command_box.rs`.
    bbs_view().assert_block(
        "let pin = Callback::new(move |()| {",
        "if !connected.get_untracked() || owner.get_untracked() != principal.get_untracked() {
             return;
         }
         let started = cmd_input
             .try_update(|draft| windows.try_update(|w| w.pin_over(draft)).flatten())
             .flatten();
         if let Some(frame) = started {
             if !control(&frame) { return disconnect_ws.run(()); }
             let attempt = generation.get_value();
             wasm_bindgen_futures::spawn_local(async move {
                 crate::stratum::sleep_ms(10000).await;
                 if generation.try_get_value() == Some(attempt)
                     && windows.with_untracked(|w| w.pending.is_some() || w.entries.is_empty())
                 {
                     disconnect_ws.run(());
                 }
             });
         }",
    );
}

#[test]
fn source_s2_a_transcript_is_reviewed_confirmed_and_sent_without_enter() {
    let controls = controls();
    controls.assert_block(
        "let dispatch = move |_| {",
        "let line = draft.get_untracked();
         if s.get_untracked() != Stage::Review || !reviewed(&line) || !desk.valid() { return; }
         if confirm(&format!(\"Insert into {label} without Enter?\\n\\n{line}\")) && desk.valid() {
             if send.run(line) {
                 desk.clear(\"Text sent without Enter.\");
             } else {
                 desk.clear(\"Could not send. Check the window.\");
             }
         }",
    );
    let bbs = bbs_speech();
    bbs.assert_block(
        "let dispatch = move |_| {",
        "let text = draft.get_untracked();
         if !b.ready() || pose.get_untracked() != VoicePose::Idle || !reviewed(&text) { return; }
         if confirm(&format!(\"Insert into {target} without Enter?\\n\\n{text}\")) && b.ready() {
             if send.run(text) {
                 draft.set(String::new());
                 b.note.set(\"Text sent without Enter.\");
             } else {
                 b.note.set(\"Send failed. Check your connection.\");
             }
         }",
    );
    for view in [&controls, &bbs] {
        assert_eq!(view.code.matches("send.run(").count(), 1, "one way out");
        assert_eq!(view.code.matches("on:click=dispatch").count(), 1);
    }
    forum_view().assert_has(
        "send=Callback::new(move|line:String|c.send(|socket|socket.send_with_u8_array(line.as_bytes()))) />",
    );
    bbs_view().assert_has("send=Callback::new(move|line:String|send_pty_bytes(line.as_bytes()))/>");
}

#[test]
fn source_s3_listeners_and_drops_close_the_microphone() {
    let controls = controls();
    controls.assert_block(
        "if let Some(win) = web_sys::window() {",
        "listeners.update_value(|ls| {
             ls.push(EventListener::new(&win, \"pagehide\", move |_| {
                 desk.clear(\"Voice stopped.\")
             }));
             if let Some(doc) = win.document() {
                 ls.push(EventListener::new(&doc, \"visibilitychange\", move |_| {
                     if !desk.valid() { desk.clear(\"Voice stopped.\"); }
                 }));
             }
         });",
    );
    controls.assert_block(
        "fn clear(self, note: &'static str) {",
        "self.job.set_value(None);
         self.clip.set_value(vec![]);
         self.draft.set(String::new());
         self.status(Stage::Ready, note);",
    );
    controls.assert_block(
        "impl Drop for Job {",
        "fn drop(&mut self) { self.abort.abort(); cancel_media(&self.media); }",
    );
    let bbs = bbs_speech();
    bbs.assert_block(
        "let clear = move || {",
        "b.cancel(\"Cancelled.\"); draft.set(String::new());",
    );
    bbs.assert_block(
        "if let Some(win) = web_sys::window() {",
        "listeners.update_value(|ls| {
             ls.push(EventListener::new(&win, \"pagehide\", move |_| clear()));
             if let Some(doc) = win.document() {
                 ls.push(EventListener::new(&doc, \"visibilitychange\", move |_| {
                     if !b.ready() { clear(); }
                 }));
             }
         });",
    );
    bbs.assert_block(
        "fn cancel(self, note: &'static str) {",
        "self.job.set_value(None); self.pose.set(VoicePose::Idle); self.note.set(note);",
    );
    bbs.assert_block(
        "fn ready(self) -> bool {",
        "!self.job.is_disposed()
             && self.valid.run(())
             && web_sys::window()
                 .and_then(|w| w.document())
                 .is_some_and(|d| !d.hidden())",
    );
    bbs.assert_block(
        "impl Drop for Job {",
        "fn drop(&mut self) { abort_browser(&self.handle); }",
    );
}

#[test]
fn source_s1_s3_a_socket_close_or_error_clears_the_line_and_withdraws_bbs_voice() {
    let view = bbs_view();
    view.assert_block(
        "move |ev: web_sys::CloseEvent| {",
        "connecting.set(false);
         connected.set(false);
         advertised.set(false);
         cmd_input.set(String::new());
         if active_tab.get_untracked() == StratumTab::Voice {
             active_tab.set(StratumTab::Text);
         }
         status_line.set(format!(\"Closed :: {alias_close} (code {})\", ev.code()));",
    );
    view.assert_block(
        "let onerror = Closure::<dyn FnMut(web_sys::Event)>::new( move |_| {",
        "connecting.set(false);
         connected.set(false);
         advertised.set(false);
         cmd_input.set(String::new());
         if active_tab.get_untracked() == StratumTab::Voice {
             active_tab.set(StratumTab::Text);
         }
         status_line.set(\"Detached\".to_owned());
         error_msg.set(Some(
             \"WebSocket stream refused or unreachable. Verify node.session_browser_origins includes this origin.\"
                 .to_owned(),
         ));",
    );
    // The closures are the ones installed, and what they withdraw is what
    // mounts the voice controls.
    view.assert_has("); ws.set_onclose(Some(onclose.as_ref().unchecked_ref())); let onerror =");
    view.assert_has("); ws.set_onerror(Some(onerror.as_ref().unchecked_ref())); ws_sv.set_value(");
    view.assert_has(
        "node=Signal::derive(move||if connected.get() && active_tab.get()==StratumTab::Voice{active_node.get()}else{None})",
    );
}

#[test]
fn source_s1_s4_the_bbs_command_box_and_keys_are_wired_to_the_freeze() {
    let view = bbs_view();
    view.assert_block(
        "on:submit=move |ev: leptos::ev::SubmitEvent| {",
        "ev.prevent_default();
         let line = cmd_input
             .with_untracked(|draft| windows.with_untracked(|w| w.command_line(draft)));
         if line.is_some_and(|bytes| send_pty_bytes(&bytes)) {
             cmd_input.set(String::new());
         }",
    );
    // The box, from its value to the end of the element.
    view.assert_has(
        "prop:value=move || cmd_input.get()
         disabled=move || windows.with(windows::Windows::input_frozen)
         on:input=move |ev| {
             let typed = event_target_value(&ev);
             cmd_input.update(|draft| {
                 windows.with_untracked(|w| w.type_into(draft, typed));
             });
         }
         />",
    );
    view.assert_has(
        "<button type=\"submit\"
         disabled=move || !connected.get() || windows.with(windows::Windows::input_frozen)
         class=",
    );
    // A window key that was sent clears the unsent line; the other keys keep it.
    for send in [
        "send_pty_bytes(&seq);",
        "if send_pty_bytes(&[0x02, b'0' + win]) { cmd_input.set(String::new()); }",
    ] {
        view.assert_has(&format!(
            "disabled=move || !connected.get() on:click=move |_| {{ {send} }} >"
        ));
    }
    // The line as it arrives, the switch's reply and the way to disconnect.
    view.assert_has(
        "let Some(action) = cmd_input
             .try_update(|draft| { windows.try_update(|w| w.reply_over(draft, &text)) })
             .flatten()
         else { return; };",
    );
    view.assert_has("on:click=move |_| disconnect_ws.run(()) > \"DISCONNECT\"");
    // A new use of the draft is a new way to keep or restore it.
    view.assert_counts(&[("cmd_input", 11)]);
}

#[test]
fn source_s3_voice_starts_only_from_its_buttons() {
    let controls = controls();
    // Each name: its definition and its one use (`stop` also ends at 5 s,
    // `transcribe` is also the request's `op`).
    controls.assert_counts(&[("listen", 2), ("record", 2), ("stop", 3), ("transcribe", 3)]);
    for button in [
        "on:click=move |_|desk.listen()>\"Record\"",
        "on:click=move |_|desk.stop()>\"Stop\"",
        "on:click=move |_|desk.transcribe()>\"Transcribe\"",
    ] {
        controls.assert_has(button);
    }
    let bbs = bbs_speech();
    bbs.assert_has("let browser = RwSignal::new(false);");
    bbs.assert_has("on:click=move |_|browser.update(|v| *v = !*v)>");
    assert_eq!(bbs.code.matches("browser.update(").count(), 1);
    assert_eq!(bbs.code.matches("b.run(None)").count(), 1);
    bbs.assert_has("on:click=move |_|b.run(None)>\"Push to talk\"");
}

#[test]
fn source_s2_s4_the_shared_question_takes_only_yes_for_yes() {
    controls().assert_block(
        "pub(super) fn confirm(message: &str) -> bool {",
        "web_sys::window()
             .and_then(|w| w.confirm_with_message(message).ok())
             .unwrap_or(false)",
    );
}

/// The target, account and connection are asked about again after each wait.
#[test]
fn source_s1_s3_late_answers_for_another_target_are_dropped() {
    let controls = controls();
    assert!(controls.block("fn listen(self) {").starts_with(&squash(
        "if !self.valid() || self.stage.get_untracked() != Stage::Ready { return; }"
    )));
    controls.assert_has(
        "record(&m).await
             .map_err(|_| \"Microphone unavailable. Check permission or type instead.\")?;
         if !self.valid() { return Err(\"Recording cancelled.\"); }",
    );
    controls.assert_has(
        "if !self.valid() || reply.status != 200 || reply.truncated { return Err(fail); }",
    );

    let speech = bbs_speech();
    assert!(speech
        .block("fn run(self, reply: Option<String>) {")
        .starts_with(&squash(
            "if !self.ready() || self.job.with_value(Option::is_some) { return; }"
        )));
    speech.assert_has(
        "recognise_browser(&handle).await };
         if !current() { return; }
         let Ok(value) = result else {",
    );

    let bbs = bbs_view();
    bbs.assert_has(
        "if idx == selected_idx.get_untracked() { return; }
         disconnect_ws.run(());",
    );
    bbs.assert_has("owner.get().is_some() && owner.get() != principal.get()");
    bbs.assert_has("if generation.try_with_value(|n| *n) != Some(attempt) { return; }");
    bbs.assert_has("let _ = self.socket.close();");

    let forum = forum_view();
    forum.assert_has(
        "let message = EventListener::new(&socket, \"message\", move |event| {
             if !self.current(epoch) { return; }",
    );
    forum.assert_has(
        "let result = request_attach_ticket(&*signer, &node, grid.0, grid.1).await;
         if !self.current(epoch) { return; }",
    );
    forum.assert_has("if actual == expected)");
}

#[test]
fn source_s4_a_switch_is_confirmed_and_input_is_frozen() {
    let forum = forum_view();
    forum.assert_block(
        "fn select(self, target: &windows::Window) {",
        "if !self.authorized() { return; }
         let prompt = format!(
             \"Switch to {} ({})? Discard the current draft and clear the terminal.\",
             target.name, target.id
         );
         if !web_sys::window()
             .and_then(|win| win.confirm_with_message(&prompt).ok())
             .unwrap_or(false)
         {
             return;
         }
         let Some(frame) = self.windows.try_update(|w| w.select(target)).flatten() else {
             return;
         };
         self.switch_frame(frame);",
    );
    forum
        .assert_has("let switching = Memo::new(move |_| c.windows.with(|w| w.pending.is_some()));");
    forum.assert_has("let offline = move || phase.get() != Phase::Live || switching.get();");
    assert_eq!(forum.code.matches("disabled=offline").count(), 2);
    assert!(forum
        .block("let submit = move || {")
        .starts_with("ifswitching.get_untracked(){return;}"));
    assert!(forum
        .block("let edit = move |ev| {")
        .starts_with("ifswitching.get_untracked(){return;}"));
    forum.assert_has("windows::Action::Close => { self.stop(");

    let children = controls();
    children.assert_has(
        "if confirm(&format!(\"Pin {} / {} / {window} for voice? This clears the terminal and unsent input. The microphone stays off.\",node.alias,node.session)) && view.get_untracked().as_ref()==Some(&target){pin.run(());}",
    );
    assert_eq!(children.code.matches("pin.run(").count(), 1);

    let bbs = bbs_view();
    let send = bbs.block("let send_pty_bytes = move |bytes: &[u8]| -> bool {");
    assert_eq!(
        statements(send)[0],
        squash(
            "if bytes.is_empty()
                 || !connected.get_untracked()
                 || windows.with_untracked(windows::Windows::input_frozen)
                 || owner.get_untracked() != principal.get_untracked()
             { return false; }"
        )
    );
    bbs.assert_has("windows::Action::Close => disconnect_ws.run(()),");
}

/// No automatic resend: the calls that carry input are counted, and the two
/// places where one could be added after a switch are compared whole (the
/// forum's timeout is in `switch_frame`, checked above).
#[test]
fn source_s4_input_has_no_second_path() {
    let forum = forum_view();
    forum.assert_counts(&[
        ("send_with_u8_array", 2),
        ("send_with_str", 4),
        ("send", 10),
        ("submit", 4),
    ]);
    forum.assert_block(
        "windows::Action::Resume(frame) => {",
        "self.panel.update(|p| {
             p.edit(String::new());
             p.screen = p
                 .grid
                 .map(|g| crate::stratum::terminal::VtTerminal::new(g.0.into(), g.1.into()));
         });
         self.follow.set(true);
         if !self.send(|s| s.send_with_str(&frame)) {
             return self.stop(\"Window resume failed. Reconnect to continue.\");
         }
         self.deadline
             .set_value(Some(Timeout::new(1100, move || self.probe(epoch))));",
    );
    let bbs = bbs_view();
    bbs.assert_counts(&[
        ("send_pty_bytes", 5),
        ("send_with_u8_array", 1),
        ("send_with_str", 1),
        ("control", 5),
    ]);
    bbs.assert_block(
        "windows::Action::Resume(frame) => {",
        "terminal_sv.set_value(VtTerminal::new(80, 24));
         terminal_rev.update(|n| *n = n.wrapping_add(1));
         if !control(&frame) { return disconnect_ws.run(()); }
         wasm_bindgen_futures::spawn_local(async move {
             crate::stratum::sleep_ms(1100).await;
             if generation.try_get_value() == Some(attempt)
                 && windows.try_update(|w| w.probe()) == Some(true)
             {
                 control(windows::LIST);
             }
         });",
    );
}

#[test]
fn source_s5_terminal_output_cannot_ask_for_speech() {
    bbs_view().assert_has("Osc7701Event::Pose(_) | Osc7701Event::Say(_) => (),");
    View::of(include_str!(
        "../../nostr-bbs-forum-client/src/workspace_panel/mod.rs"
    ))
    .assert_has("drop(screen.drain_osc_events());");
    let controls = controls();
    let bbs = bbs_speech();
    for view in [&bbs_view(), &forum_view(), &controls, &bbs] {
        view.assert_counts(&[("enqueue_say", 0), ("speech_queue", 0)]);
    }
    // Private speech: a selection, shown and confirmed, before it is sent.
    let read = controls.block("fn read(self) {");
    let at = |what| read.find(what).unwrap_or_else(|| panic!("no {what}"));
    assert!(at("if!selection(&text)") < at("if!confirm(&format!("));
    assert!(at("if!confirm(&format!(") < at(r#""op":"speak""#));
    assert!(read.contains(&squash(
        r#"if !confirm(&format!(
            "Send only this selection to {} for Jarvis playback?\n\n{text}",
            self.node.get_value().origin
        )) { return; }"#
    )));
    assert_eq!(controls.code.matches("desk.read()").count(), 1);
    controls.assert_has("on:click=move |_|desk.read()>\"Read selection\"");
    // Browser speech: muted at first, then a selection and a confirmation.
    bbs.assert_has("let muted = RwSignal::new(true);");
    bbs.assert_has("if speaking && self.muted.get_untracked() { return; }");
    assert_eq!(bbs.code.matches("b.run(Some(").count(), 1);
    bbs.assert_has("if !selection(&text){return");
    bbs.assert_has(
        r#"if confirm(&format!("Allow the browser speech service to read this selection?\n\n{text}")){b.run(Some(text));}"#,
    );
}

#[test]
fn source_s6_private_voice_follows_the_offer_on_the_attached_node() {
    let forum = forum_view();
    forum.assert_has("self.voice_node.set(ticket.voice.then_some(node));");
    assert_eq!(forum.code.matches("voice_node.set(").count(), 2);
    let bbs = bbs_view();
    assert!(bbs
        .block("if ticket.voice {")
        .starts_with("advertised.set(true);"));
    assert_eq!(bbs.code.matches("advertised.set(true)").count(), 1);
    bbs_speech().assert_has("node=Signal::derive(move||if advertised.get(){node.get()}else{None})");
    controls().assert_has(
        "StratumUrl::from_trusted_raw(format!(\"{}/api/v1/sessions/voice\", node.origin()))",
    );
}
