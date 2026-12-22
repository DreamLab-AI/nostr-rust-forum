//! Safety wiring of the two workspace clients that no native test can render:
//! the views compile for the browser only. These read the source, whitespace
//! aside, and fail when a view drops a guard. They show that the call is
//! written where the rule needs it, not that a browser behaves.

/// `src` without its comment lines, with all whitespace removed.
fn code(src: &str) -> String {
    src.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .flat_map(str::split_whitespace)
        .collect()
}

/// The part of `src` between the first `from` and the next `to`.
fn between<'a>(src: &'a str, from: &str, to: &str) -> &'a str {
    let rest = src
        .split_once(from)
        .unwrap_or_else(|| panic!("no {from}"))
        .1;
    rest.split_once(to)
        .unwrap_or_else(|| panic!("no {to} after {from}"))
        .0
}

fn controls() -> String {
    code(include_str!("../src/stratum/speech/controls.rs"))
}
fn bbs_speech() -> String {
    code(include_str!("../src/stratum/speech/bbs.rs"))
}
fn bbs_view() -> String {
    code(include_str!("../src/stratum/ui.rs"))
}
fn forum_view() -> String {
    code(include_str!(
        "../../nostr-bbs-forum-client/src/workspace_panel/browser.rs"
    ))
}

#[test]
fn s1_a_forum_target_change_or_disconnect_drops_the_draft_and_voice() {
    let view = forum_view();
    let reset = between(&view, "fnreset(self,node:usize", "fnstop(");
    for call in [
        "p.reset(node)",
        "self.voice_node.set(None)",
        "self.windows.set(windows::Windows::default())",
        "self.stream.set_value(None)",
    ] {
        assert!(reset.contains(call), "{call}");
    }
    assert!(between(&view, "letclose=EventListener::new(", "leterror=").contains("self.stop("));
    assert!(between(&view, "letswitch=move|event|", "lettarget=").contains("c.reset(index,"));
    for (from, to) in [
        ("fnswitch_frame(", "fncontrol("),
        ("windows::Action::Resume(frame)=>{", "self.send("),
    ] {
        assert!(between(&view, from, to).contains("p.edit(String::new())"));
    }
}

#[test]
fn s1_a_bbs_disconnect_or_node_switch_drops_typed_input_and_voice() {
    let view = bbs_view();
    let drop = between(&view, "letdisconnect_ws=", "letselect_node=");
    for call in [
        "ws_sv.set_value(None)",
        "windows.set(windows::Windows::default())",
        "advertised.set(false)",
        "cmd_input.set(String::new())",
        "owner.set(None)",
    ] {
        assert!(drop.contains(call), "{call}");
    }
    assert!(between(&view, "letselect_node=", "Effect::new").contains("disconnect_ws.run(())"));
    assert!(
        between(&view, "leton_attach=", "connecting.set(true)").contains("disconnect_ws.run(())")
    );
    assert!(between(&view, "letpin=", "letattempt=").contains("cmd_input.set(String::new())"));
}

#[test]
fn s1_voice_is_keyed_to_the_exact_target() {
    let controls = controls();
    let dock = controls.split_once("pubfnDock(").expect("Dock").1;
    assert!(dock.contains("ifw.pending.is_some(){returnNone;}"));
    assert!(dock.contains(
        "key=|(n,o,id,name,pinned)|(n.node.clone(),n.origin.clone(),n.session.clone(),o.clone(),id.clone(),name.clone(),*pinned)"
    ));
    assert!(dock.contains("if!pinned{"));
    let bbs = bbs_speech();
    assert!(between(&bbs, "lettarget=Memo::new", "letavailable=")
        .contains("ifw.pending.is_some(){returnNone;}"));
}

#[test]
fn s2_a_transcript_is_reviewed_confirmed_and_sent_without_enter() {
    for src in [controls(), bbs_speech()] {
        let dispatch = between(&src, "letdispatch=move|_|{", "view!{");
        assert!(dispatch.contains("!reviewed(&"));
        assert!(dispatch.contains("ifconfirm(&format!("));
        assert!(dispatch.contains("withoutEnter?"));
        assert_eq!(src.matches("send.run(").count(), 1, "one way to the PTY");
        assert!(dispatch.contains("send.run(line)") || dispatch.contains("send.run(text)"));
    }
    let forum = forum_view();
    assert!(forum.contains(
        "send=Callback::new(move|line:String|c.send(|socket|socket.send_with_u8_array(line.as_bytes())))"
    ));
    assert!(
        bbs_view().contains("send=Callback::new(move|line:String|send_pty_bytes(line.as_bytes()))")
    );
}

#[test]
fn s3_a_hidden_or_departing_page_and_disposal_close_the_microphone() {
    for src in [controls(), bbs_speech()] {
        for event in ["\"pagehide\"", "\"visibilitychange\""] {
            assert!(src.contains(event), "{event}");
        }
    }
    let controls = controls();
    assert!(
        between(&controls, "implDropforJob{", "enumStage").contains("cancel_media(&self.media)")
    );
    assert!(between(&controls, "fnclear(self,", "fnstart<").contains("self.job.set_value(None)"));
    let bbs = bbs_speech();
    assert!(
        between(&bbs, "implDropforJob{", "structBrowser").contains("abort_browser(&self.handle)")
    );
    // Recording starts from the Record button alone.
    assert_eq!(controls.matches("record(&m)").count(), 1);
    assert_eq!(controls.matches("desk.listen()").count(), 1);
    assert!(controls.contains("on:click=move|_|desk.listen()>\"Record\""));
}

#[test]
fn s3_browser_speech_needs_its_own_consent_and_a_push() {
    let bbs = bbs_speech();
    assert!(bbs.contains("letbrowser=RwSignal::new(false);"));
    assert!(between(&bbs, "lettarget=Memo::new", "letn=node.get()?")
        .contains("if!browser.get(){returnNone;}"));
    assert_eq!(bbs.matches("b.run(None)").count(), 1);
    assert!(bbs.contains("on:click=move|_|b.run(None)>\"Pushtotalk\""));
}

#[test]
fn s4_a_switch_is_confirmed_timed_and_freezes_input() {
    let forum = forum_view();
    let select = between(&forum, "fnselect(self,", "fnswitch_frame(");
    assert!(
        select.find("confirm_with_message").expect("asks")
            < select.find("w.select(target)").expect("switches")
    );
    let frame = between(&forum, "fnswitch_frame(", "fncontrol(");
    assert!(frame.contains("Timeout::new(10000,") && frame.contains("self.stop("));
    assert!(forum.contains("windows::Action::Close=>{self.stop("));
    assert!(between(&forum, "letsubmit=move||{", "letcount=")
        .starts_with("ifswitching.get_untracked(){return;}"));
    let bbs = bbs_view();
    assert!(between(&bbs, "letsend_pty_bytes=", "letingest_pty=")
        .contains("windows.with_untracked(|w|w.pending.is_some())"));
    let pin = between(&bbs, "letpin=", "leton_attach=");
    assert!(pin.contains("sleep_ms(10000)") && pin.contains("disconnect_ws.run(())"));
    assert!(bbs.contains("windows::Action::Close=>disconnect_ws.run(())"));
    assert!(between(
        &controls(),
        "ifconfirm(&format!(\"Pin",
        "}}>\"Pinforvoice\""
    )
    .contains("pin.run(())"));
}

#[test]
fn s5_terminal_output_cannot_ask_for_speech() {
    assert!(bbs_view().contains("Osc7701Event::Pose(_)|Osc7701Event::Say(_)=>(),"));
    assert!(code(include_str!(
        "../../nostr-bbs-forum-client/src/workspace_panel/mod.rs"
    ))
    .contains("drop(screen.drain_osc_events());"));
    for src in [bbs_view(), forum_view(), controls(), bbs_speech()] {
        for queue in ["enqueue_say(", "speech_queue"] {
            assert!(!src.contains(queue), "{queue}");
        }
    }
    // Private speech: a selection, shown and confirmed, before it is sent.
    let controls = controls();
    let read = between(&controls, "fnread(self){", "pub(super)fnconfirm(");
    let at = |what| read.find(what).unwrap_or_else(|| panic!("no {what}"));
    assert!(at("if!selection(&text)") < at("if!confirm(&format!("));
    assert!(at("if!confirm(&format!(") < at(r#""op":"speak""#));
    assert_eq!(controls.matches("desk.read()").count(), 1);
    assert!(controls.contains(r#"on:click=move|_|desk.read()>"Readselection""#));
    // Browser speech: muted at first, then a selection and a confirmation.
    let bbs = bbs_speech();
    assert!(bbs.contains("letmuted=RwSignal::new(true);"));
    assert!(bbs.contains("ifspeaking&&self.muted.get_untracked(){return;}"));
    assert_eq!(bbs.matches("b.run(Some(").count(), 1);
    assert!(bbs.contains("if!selection(&text){"));
    assert!(bbs.contains(
        r#"ifconfirm(&format!("Allowthebrowserspeechservicetoreadthisselection?\n\n{text}")){b.run(Some(text));}"#
    ));
}

#[test]
fn s6_voice_follows_the_offer_and_requests_go_to_the_attached_node() {
    assert!(forum_view().contains("self.voice_node.set(ticket.voice.then_some(node));"));
    let bbs = bbs_view();
    assert!(between(&bbs, "ifticket.voice{", "status_line.set(").contains("advertised.set(true)"));
    assert!(bbs_speech()
        .contains("node=Signal::derive(move||ifadvertised.get(){node.get()}else{None})"));
    assert!(controls().contains(
        "StratumUrl::from_trusted_raw(format!(\"{}/api/v1/sessions/voice\",node.origin()))"
    ));
}
