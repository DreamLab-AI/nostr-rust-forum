//! End-to-end migration over an in-memory relay: seal → verify → purge,
//! resume, adoption, refusal paths, chunking and grant harvesting.

mod common;

use common::*;
use nostr_bbs_core::{sign_event, NostrEvent, UnsignedEvent};
use nostr_bbs_sealed_original::{open_sealed, parse_sealed};
use nostr_bbs_zone_migrate::channels::ChannelSpec;
use nostr_bbs_zone_migrate::engine::{self, EngineError, PURGE_REASON};
use nostr_bbs_zone_migrate::grants::{
    fetch_grants, fetch_grants_with, GroupBinding, KIND_EPOCH_TICKET, KIND_ZONE_KEY_GRANT,
};
use nostr_bbs_zone_migrate::keys::{KeyRing, KeySource};
use nostr_bbs_zone_migrate::state::{State, Status, Step};

fn channels() -> Vec<ChannelSpec> {
    vec![ChannelSpec {
        id: CHANNEL.into(),
        zone: "zone3".into(),
    }]
}

fn new_state() -> State {
    State::new(RELAY_URL, &pk(MIGRATOR))
}

/// A relay holding `n` plaintext posts in CHANNEL plus one post elsewhere.
fn seeded(n: usize) -> (FakeRelay, Vec<NostrEvent>) {
    let mut relay = FakeRelay::with_admin(&pk(MIGRATOR));
    let originals: Vec<NostrEvent> = (0..n)
        .map(|i| {
            let author = if i % 2 == 0 { AUTHOR } else { AUTHOR2 };
            post(
                author,
                CHANNEL,
                1_600_000_000 + i as u64,
                &format!("message {i}"),
            )
        })
        .collect();
    for o in &originals {
        relay.insert(o.clone());
    }
    relay.insert(post(AUTHOR, OTHER_CHANNEL, 1_600_000_000, "not listed"));
    // The zone's real current key, as its live encrypted posts show it.
    relay.insert(live_zk_post(CHANNEL, "zone3", 2, ZONE3_E2));
    (relay, originals)
}

fn seal(
    relay: &mut FakeRelay,
    keys: &KeyRing,
    st: &mut State,
    limit: Option<usize>,
    sink: &mut Sink,
) -> Result<engine::SealReport, EngineError> {
    let ch = channels();
    sink.run(|h| block_on(engine::seal(relay, &sk(MIGRATOR), &ch, keys, st, limit, h)))
}

fn verify(
    relay: &mut FakeRelay,
    keys: &KeyRing,
    st: &mut State,
    sink: &mut Sink,
) -> engine::VerifyReport {
    sink.run(|h| block_on(engine::verify(relay, keys, st, h)))
        .unwrap()
}

fn purge(
    relay: &mut FakeRelay,
    keys: &KeyRing,
    st: &mut State,
    yes: bool,
    sink: &mut Sink,
) -> Result<engine::PurgeReport, EngineError> {
    sink.run(|h| block_on(engine::purge(relay, keys, st, yes, h)))
}

fn refused(r: Result<impl std::fmt::Debug, EngineError>) -> String {
    match r {
        Err(EngineError::Refused(msg)) => msg,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn full_run_seals_verifies_and_purges_preserving_every_original() {
    let (mut relay, originals) = seeded(5);
    let keys = ring();
    let mut st = new_state();
    let mut sink = Sink::default();

    let report = seal(&mut relay, &keys, &mut st, None, &mut sink).unwrap();
    assert_eq!((report.sealed, report.adopted, report.remaining), (5, 0, 0));
    assert!(report.failed.is_empty());
    assert_eq!(report.counts.sealed, 5);
    assert_eq!(relay.published.len(), 5);
    // Saved after recording the plan, a checkpoint per entry (the CLI turns
    // those into a save every --persist-every), and at the end of the phase.
    assert_eq!(sink.saves.len(), 7);

    // Every envelope is on the relay, sealed with the newest epoch, at the
    // original's created_at, and opens to the original byte for byte.
    for o in &originals {
        let entry = &st.entries[&o.id];
        assert_eq!(entry.status, Status::Sealed);
        assert_eq!(entry.epoch, Some(2));
        let outer = relay
            .events
            .iter()
            .find(|e| Some(&e.id) == entry.outer_id.as_ref())
            .unwrap();
        assert_eq!(outer.created_at, o.created_at);
        assert_eq!(parse_sealed(&outer.tags).unwrap().inner_id, o.id);
        let inner = open_sealed(outer, &ZONE3_E2).unwrap();
        assert_eq!(
            serde_json::to_string(&inner).unwrap(),
            serde_json::to_string(o).unwrap()
        );
    }
    // Sealing is oldest first.
    let published_inner: Vec<String> = relay
        .published
        .iter()
        .map(|e| parse_sealed(&e.tags).unwrap().inner_id)
        .collect();
    let expected: Vec<String> = originals.iter().map(|o| o.id.clone()).collect();
    assert_eq!(published_inner, expected);

    let v = verify(&mut relay, &keys, &mut st, &mut sink);
    assert_eq!((v.checked, v.verified), (5, 5));
    assert!(v.failed.is_empty());

    assert!(refused(purge(&mut relay, &keys, &mut st, false, &mut sink)).contains("--yes"));
    assert!(relay.delete_calls.is_empty());

    let p = purge(&mut relay, &keys, &mut st, true, &mut sink).unwrap();
    assert_eq!((p.requests, p.deleted), (1, 5));
    assert_eq!(p.counts.purged, 5);
    assert_eq!(relay.delete_calls[0].1, PURGE_REASON);
    for o in &originals {
        assert!(!relay.has(&o.id), "plaintext must be gone");
        assert!(relay.has(st.entries[&o.id].outer_id.as_ref().unwrap()));
    }
    // The unlisted channel is untouched and nothing was published as kind 5.
    assert_eq!(relay.events.iter().filter(|e| e.kind == 42).count(), 7);
    assert!(relay.published.iter().all(|e| e.kind == 42));

    // After purge, verify still proves the envelopes byte for byte via the
    // recorded digest, without any plaintext in the state file.
    let json = serde_json::to_string(&st).unwrap();
    assert!(!json.contains("message 0"));
    let mut resealed = st.clone();
    for e in resealed.entries.values_mut() {
        e.status = Status::Sealed;
    }
    let v = verify(&mut relay, &keys, &mut resealed, &mut sink);
    assert_eq!(v.verified, 5);
}

#[test]
fn seal_is_resumable_across_runs_and_state_reloads() {
    let (mut relay, _) = seeded(5);
    let keys = ring();
    let mut st = new_state();
    let mut sink = Sink::default();

    let first = seal(&mut relay, &keys, &mut st, Some(2), &mut sink).unwrap();
    assert!(first.limit_reached);
    assert_eq!((first.sealed, first.remaining), (2, 3));
    assert_eq!(relay.published.len(), 2);

    // Round-trip the last persisted snapshot through JSON, as a new process would.
    let saved = serde_json::to_string(sink.saves.last().unwrap()).unwrap();
    let mut reloaded = State::from_json(&saved, std::path::Path::new("state.json")).unwrap();
    assert_eq!(reloaded, st);

    let second = seal(&mut relay, &keys, &mut reloaded, None, &mut sink).unwrap();
    assert_eq!((second.sealed, second.remaining), (3, 0));
    assert_eq!(
        relay.published.len(),
        5,
        "sealed entries are not re-published"
    );

    let third = seal(&mut relay, &keys, &mut reloaded, None, &mut sink).unwrap();
    assert_eq!(third.sealed + third.adopted, 0);
    assert_eq!(relay.published.len(), 5);
}

#[test]
fn lost_state_adopts_envelopes_already_on_the_relay() {
    let (mut relay, _) = seeded(3);
    let keys = ring();
    let mut sink = Sink::default();
    seal(&mut relay, &keys, &mut new_state(), None, &mut sink).unwrap();
    assert_eq!(relay.published.len(), 3);

    let mut fresh = new_state();
    let report = seal(&mut relay, &keys, &mut fresh, None, &mut sink).unwrap();
    assert_eq!((report.adopted, report.sealed), (3, 0));
    assert_eq!(report.plan.channels[0].already_sealed, 3);
    assert_eq!(relay.published.len(), 3, "no duplicate envelopes");
    assert_eq!(fresh.counts().sealed, 3);
    assert_eq!(verify(&mut relay, &keys, &mut fresh, &mut sink).verified, 3);
}

#[test]
fn relay_rejection_marks_failed_and_blocks_purge() {
    let (mut relay, _) = seeded(2);
    relay.admins.clear();
    let keys = ring();
    let mut st = new_state();
    let mut sink = Sink::default();
    let report = seal(&mut relay, &keys, &mut st, None, &mut sink).unwrap();
    assert_eq!(report.failed.len(), 2);
    assert!(st.entries.values().all(|e| e.status
        == Status::Failed {
            step: Step::Seal,
            reason: "blocked: sealed originals are admin-only".into()
        }));
    let msg = refused(purge(&mut relay, &keys, &mut st, true, &mut sink));
    assert!(msg.contains("2 of 2 entries are not verified"), "{msg}");
    assert!(relay.delete_calls.is_empty());

    // Fixing the cause and re-running seal retries the failed entries.
    relay.admins.insert(pk(MIGRATOR));
    let report = seal(&mut relay, &keys, &mut st, None, &mut sink).unwrap();
    assert_eq!(report.sealed, 2);
}

#[test]
fn read_back_mismatch_or_missing_envelope_fails_the_entry() {
    let (mut relay, originals) = seeded(2);
    let keys = ring();
    let mut st = new_state();
    let mut sink = Sink::default();

    relay.tamper_next_store = true;
    let report = seal(&mut relay, &keys, &mut st, Some(1), &mut sink).unwrap();
    let e = &st.entries[&originals[0].id];
    assert!(
        matches!(&e.status, Status::Failed { step: Step::Seal, reason } if reason.contains("does not verify"))
    );
    assert!(e.outer_id.is_some() && e.inner_sha256.is_none());
    assert_eq!(report.failed.len(), 1);

    relay.drop_next_store = true;
    seal(&mut relay, &keys, &mut st, Some(1), &mut sink).unwrap();
    assert!(matches!(
        &st.entries[&originals[0].id].status,
        Status::Failed { reason, .. } if reason.contains("not returned")
    ));

    // verify does not touch entries that failed at seal.
    let v = verify(&mut relay, &keys, &mut st, &mut sink);
    assert_eq!(v.checked, 0);

    let report = seal(&mut relay, &keys, &mut st, None, &mut sink).unwrap();
    assert_eq!(report.sealed, 2);
    assert!(report.failed.is_empty());
}

#[test]
fn verify_catches_a_vanished_envelope_and_purge_refuses() {
    let (mut relay, originals) = seeded(3);
    let keys = ring();
    let mut st = new_state();
    let mut sink = Sink::default();
    seal(&mut relay, &keys, &mut st, None, &mut sink).unwrap();
    let gone = st.entries[&originals[1].id].outer_id.clone().unwrap();
    relay.events.retain(|e| e.id != gone);

    let v = verify(&mut relay, &keys, &mut st, &mut sink);
    assert_eq!(v.verified, 2);
    assert_eq!(
        v.failed,
        vec![(
            originals[1].id.clone(),
            "envelope not found on the relay".to_string()
        )]
    );
    assert!(refused(purge(&mut relay, &keys, &mut st, true, &mut sink)).contains("1 of 3"));
    assert!(relay.delete_calls.is_empty());
    for o in &originals {
        assert!(relay.has(&o.id));
    }

    // seal re-seals the failed-at-verify entry; verify then passes.
    let report = seal(&mut relay, &keys, &mut st, None, &mut sink).unwrap();
    assert_eq!(report.sealed, 1);
    assert_eq!(verify(&mut relay, &keys, &mut st, &mut sink).verified, 3);
}

#[test]
fn purge_rechecks_each_chunk_before_deleting() {
    let (mut relay, originals) = seeded(2);
    let keys = ring();
    let mut st = new_state();
    let mut sink = Sink::default();
    seal(&mut relay, &keys, &mut st, None, &mut sink).unwrap();
    verify(&mut relay, &keys, &mut st, &mut sink);
    // An envelope disappears between verify and purge.
    let gone = st.entries[&originals[0].id].outer_id.clone().unwrap();
    relay.events.retain(|e| e.id != gone);

    let msg = refused(purge(&mut relay, &keys, &mut st, true, &mut sink));
    assert!(msg.contains("nothing in that chunk was deleted"), "{msg}");
    assert!(relay.delete_calls.is_empty());
    assert!(relay.has(&originals[0].id) && relay.has(&originals[1].id));
    assert!(matches!(
        st.entries[&originals[0].id].status,
        Status::Failed {
            step: Step::Verify,
            ..
        }
    ));
}

#[test]
fn purge_refuses_an_empty_state_and_missing_keys() {
    let (mut relay, _) = seeded(1);
    let keys = ring();
    let mut sink = Sink::default();
    assert!(
        refused(purge(&mut relay, &keys, &mut new_state(), true, &mut sink)).contains("no entries")
    );

    let mut st = new_state();
    seal(&mut relay, &keys, &mut st, None, &mut sink).unwrap();
    verify(&mut relay, &keys, &mut st, &mut sink);
    let mut only_epoch1 = KeyRing::new();
    only_epoch1
        .insert(zone_key("zone3", 1, ZONE3_E1, KeySource::KeyFile))
        .unwrap();
    match purge(&mut relay, &only_epoch1, &mut st, true, &mut sink) {
        Err(EngineError::MissingKeys(z)) => assert_eq!(z, vec!["zone3:2".to_string()]),
        other => panic!("expected MissingKeys, got {other:?}"),
    }
    assert!(relay.delete_calls.is_empty());
}

#[test]
fn seal_without_a_zone_key_refuses_before_publishing() {
    let (mut relay, _) = seeded(2);
    let mut st = new_state();
    let mut sink = Sink::default();
    match seal(&mut relay, &KeyRing::new(), &mut st, None, &mut sink) {
        Err(EngineError::MissingKeys(z)) => assert_eq!(z, vec!["zone3".to_string()]),
        other => panic!("expected MissingKeys, got {other:?}"),
    }
    assert!(relay.published.is_empty());
    // The plan was still recorded so status shows what is pending.
    assert_eq!(st.counts().planned, 2);
}

#[test]
fn purge_deletes_in_chunks_of_at_most_200_and_handles_gone_and_skipped_ids() {
    let (mut relay, originals) = seeded(401);
    let keys = ring();
    let mut st = new_state();
    let mut sink = Sink::default();
    seal(&mut relay, &keys, &mut st, None, &mut sink).unwrap();
    assert_eq!(verify(&mut relay, &keys, &mut st, &mut sink).verified, 401);

    // One original already deleted (an interrupted earlier purge); another id
    // now names a non-kind-42 row, which the endpoint refuses to delete.
    let gone = originals[10].id.clone();
    relay.events.retain(|e| e.id != gone);
    let odd = originals[20].id.clone();
    let pos = relay.events.iter().position(|e| e.id == odd).unwrap();
    relay.events[pos].kind = 1;

    let p = purge(&mut relay, &keys, &mut st, true, &mut sink).unwrap();
    let sizes: Vec<usize> = relay
        .delete_calls
        .iter()
        .map(|(ids, _)| ids.len())
        .collect();
    assert_eq!(sizes, vec![200, 200, 1]);
    assert_eq!(p.requests, 3);
    assert_eq!(p.deleted, 399);
    assert_eq!(p.not_found, vec![gone.clone()]);
    assert_eq!(p.skipped, vec![odd.clone()]);
    assert_eq!(st.entries[&gone].status, Status::Purged);
    assert!(matches!(
        st.entries[&odd].status,
        Status::Failed {
            step: Step::Purge,
            ..
        }
    ));
    assert_eq!(p.counts.purged, 400);
}

#[test]
fn interrupted_purge_resumes_from_purged_entries() {
    let (mut relay, originals) = seeded(3);
    let keys = ring();
    let mut st = new_state();
    let mut sink = Sink::default();
    seal(&mut relay, &keys, &mut st, None, &mut sink).unwrap();
    verify(&mut relay, &keys, &mut st, &mut sink);
    // Pretend the first run purged one entry before dying.
    relay.events.retain(|e| e.id != originals[0].id);
    st.entries.get_mut(&originals[0].id).unwrap().status = Status::Purged;

    let p = purge(&mut relay, &keys, &mut st, true, &mut sink).unwrap();
    assert_eq!(relay.delete_calls[0].0.len(), 2);
    assert_eq!(p.deleted, 2);
    assert_eq!(st.counts().purged, 3);
}

// ── Grants ───────────────────────────────────────────────────────────────────

/// A zone-key grant wrapped to MIGRATOR by `sealer`, built with core
/// primitives exactly as the forum client's `build_grant_wrap` does.
fn grant_wrap(sealer: [u8; 32], rumor_kind: u64, zone_secret: [u8; 32], epoch: u32) -> NostrEvent {
    let me = pk(MIGRATOR);
    let content = format!(
        r#"{{"zone":"zone3","epoch":{epoch},"secret":"{}","pubkey":"{}","created_at":1}}"#,
        hex::encode(zone_secret),
        pk(zone_secret)
    );
    let rumor = UnsignedEvent {
        pubkey: pk(sealer),
        created_at: 1,
        kind: rumor_kind,
        tags: vec![tag(&["p", &me])],
        content,
    };
    let me_bytes: [u8; 32] = hex::decode(&me).unwrap().try_into().unwrap();
    let sealed_content =
        nostr_bbs_core::nip44::encrypt(&sealer, &me_bytes, &serde_json::to_string(&rumor).unwrap())
            .unwrap();
    let seal = sign_event(
        UnsignedEvent {
            pubkey: pk(sealer),
            created_at: 1,
            kind: 13,
            tags: vec![],
            content: sealed_content,
        },
        &nostr_bbs_core::keys::signing_key_from_bytes(&sealer).unwrap(),
    )
    .unwrap();
    nostr_bbs_core::gift_wrap::wrap_seal(&seal, &me).unwrap()
}

#[test]
fn grants_from_admins_are_accepted_and_others_refused_or_ignored() {
    let admin = [0x55; 32];
    let stranger = [0x66; 32];
    let mut relay = FakeRelay::with_admin(&pk(MIGRATOR));
    relay.admins.insert(pk(admin));
    relay.insert(grant_wrap(admin, KIND_ZONE_KEY_GRANT, ZONE3_E2, 2));
    relay.insert(grant_wrap(stranger, KIND_ZONE_KEY_GRANT, ZONE3_E1, 1));
    // An ordinary DM (kind-14 rumor) addressed to the migrator.
    relay.insert(
        nostr_bbs_core::gift_wrap::gift_wrap(&admin, &pk(admin), &pk(MIGRATOR), "hello").unwrap(),
    );
    // A wrap for someone else is never returned by the #p filter.
    relay.insert(
        nostr_bbs_core::gift_wrap::gift_wrap(&admin, &pk(admin), &pk(AUTHOR), "not yours").unwrap(),
    );

    let harvest = block_on(fetch_grants(&mut relay, &sk(MIGRATOR), None)).unwrap();
    assert_eq!(harvest.keys.len(), 1);
    let k = &harvest.keys[0];
    assert_eq!(
        (k.zone(), k.epoch(), k.pubkey()),
        ("zone3", 2, pk(ZONE3_E2).as_str())
    );
    assert_eq!(
        k.source(),
        &KeySource::Grant {
            granted_by: pk(admin)
        }
    );
    assert_eq!(harvest.rejected.len(), 1);
    assert!(harvest.rejected[0]
        .reason
        .contains("not sealed by an admin"));
    assert_eq!(harvest.ignored, 1);
    assert_eq!(relay.queries[0].p_tags, Some(vec![pk(MIGRATOR)]));
    assert_eq!(relay.queries[0].kinds, Some(vec![1059]));

    // The granted key seals and verifies a real run.
    let mut keys = KeyRing::new();
    for key in harvest.keys {
        keys.insert(key).unwrap();
    }
    relay.insert(post(AUTHOR, CHANNEL, 1_600_000_000, "granted"));
    relay.insert(live_zk_post(CHANNEL, "zone3", 2, ZONE3_E2));
    let mut st = new_state();
    let mut sink = Sink::default();
    assert_eq!(
        seal(&mut relay, &keys, &mut st, None, &mut sink)
            .unwrap()
            .sealed,
        1
    );
    assert_eq!(verify(&mut relay, &keys, &mut st, &mut sink).verified, 1);
}

// ── NIP-171 epoch tickets (kind 1014) ────────────────────────────────────────

/// A signed ticket by `group` for `member`, wrapped to MIGRATOR with a seal
/// signed by `seal_by`, the way the forum client's `wrap_ticket` does.
fn ticket_wrap(
    group: [u8; 32],
    seal_by: [u8; 32],
    tags: Vec<Vec<String>>,
    content: &str,
) -> NostrEvent {
    let me = pk(MIGRATOR);
    let ticket = sign(group, KIND_EPOCH_TICKET, 5, tags, content);
    let me_bytes: [u8; 32] = hex::decode(&me).unwrap().try_into().unwrap();
    let sealed = nostr_bbs_core::nip44::encrypt(
        &seal_by,
        &me_bytes,
        &serde_json::to_string(&ticket).unwrap(),
    )
    .unwrap();
    let seal = sign(seal_by, 13, 1, vec![], &sealed);
    nostr_bbs_core::gift_wrap::wrap_seal(&seal, &me).unwrap()
}

fn good_tags(epoch: &str) -> Vec<Vec<String>> {
    vec![tag(&["p", &pk(MIGRATOR)]), tag(&["epoch", epoch])]
}

fn binding(group: [u8; 32]) -> GroupBinding {
    format!("zone3={}", pk(group)).parse().unwrap()
}

#[test]
fn ticket_from_the_bound_group_is_accepted_beside_a_21453_grant() {
    let group = [0x71; 32];
    let admin = [0x55; 32];
    let mut relay = FakeRelay::with_admin(&pk(MIGRATOR));
    relay.admins.insert(pk(admin));
    relay.insert(ticket_wrap(
        group,
        group,
        good_tags("3"),
        &hex::encode(ZONE3_E2),
    ));
    relay.insert(grant_wrap(admin, KIND_ZONE_KEY_GRANT, ZONE3_E1, 1));
    let h = block_on(fetch_grants_with(
        &mut relay,
        &sk(MIGRATOR),
        None,
        &[binding(group)],
    ))
    .unwrap();
    assert!(h.rejected.is_empty(), "{:?}", h.rejected);
    let mut got: Vec<_> = h.keys.iter().map(|k| (k.zone(), k.epoch())).collect();
    got.sort();
    assert_eq!(got, vec![("zone3", 1), ("zone3", 3)]);
    let t = h.keys.iter().find(|k| k.epoch() == 3).unwrap();
    assert_eq!(t.pubkey(), pk(ZONE3_E2));
    assert_eq!(
        t.source(),
        &KeySource::Grant {
            granted_by: pk(group)
        }
    );
}

#[test]
fn ticket_without_a_binding_or_from_another_signer_is_refused() {
    let group = [0x71; 32];
    let other = [0x72; 32];
    let content = hex::encode(ZONE3_E2);
    for (label, wrap, bindings) in [
        (
            "no binding",
            ticket_wrap(group, group, good_tags("3"), &content),
            vec![],
        ),
        (
            "binding names another group",
            ticket_wrap(group, group, good_tags("3"), &content),
            vec![binding(other)],
        ),
        (
            "seal signed by an impostor",
            ticket_wrap(group, other, good_tags("3"), &content),
            vec![binding(group)],
        ),
        (
            "two p tags",
            ticket_wrap(
                group,
                group,
                vec![
                    tag(&["p", &pk(MIGRATOR)]),
                    tag(&["p", &pk(MIGRATOR)]),
                    tag(&["epoch", "3"]),
                ],
                &content,
            ),
            vec![binding(group)],
        ),
        (
            "missing epoch",
            ticket_wrap(group, group, vec![tag(&["p", &pk(MIGRATOR)])], &content),
            vec![binding(group)],
        ),
        (
            "non-hex content",
            ticket_wrap(group, group, good_tags("3"), "not hex"),
            vec![binding(group)],
        ),
        (
            "out-of-range scalar",
            ticket_wrap(group, group, good_tags("3"), &"f".repeat(64)),
            vec![binding(group)],
        ),
        (
            "uppercase hex",
            ticket_wrap(
                group,
                group,
                good_tags("3"),
                &hex::encode([0xab; 32]).to_uppercase(),
            ),
            vec![binding(group)],
        ),
        (
            "epoch 0 is record-only",
            ticket_wrap(group, group, good_tags("0"), &content),
            vec![binding(group)],
        ),
        (
            "ticket for someone else",
            ticket_wrap(
                group,
                group,
                vec![tag(&["p", &pk(AUTHOR)]), tag(&["epoch", "3"])],
                &content,
            ),
            vec![binding(group)],
        ),
    ] {
        let mut relay = FakeRelay::with_admin(&pk(MIGRATOR));
        relay.insert(wrap);
        let h = block_on(fetch_grants_with(
            &mut relay,
            &sk(MIGRATOR),
            None,
            &bindings,
        ))
        .unwrap();
        assert!(h.keys.is_empty(), "{label}: accepted");
        assert_eq!(h.rejected.len(), 1, "{label}");
    }
    // The plain entry point has no bindings, so it refuses tickets too.
    let mut relay = FakeRelay::with_admin(&pk(MIGRATOR));
    relay.insert(ticket_wrap(group, group, good_tags("3"), &content));
    let h = block_on(fetch_grants(&mut relay, &sk(MIGRATOR), None)).unwrap();
    assert!(h.keys.is_empty() && h.rejected.len() == 1);
}

#[test]
fn group_pubkey_flag_parses_zone_equals_hex() {
    assert!("zone3=zz".parse::<GroupBinding>().is_err());
    assert!("=".parse::<GroupBinding>().is_err());
    assert!("nothing".parse::<GroupBinding>().is_err());
    assert_eq!(binding([0x71; 32]).group, pk([0x71; 32]));
}

#[test]
fn ticket_naming_the_inbox_key_is_refused_like_the_client() {
    let group = [0x71; 32];
    let inbox = [0x23; 32];
    let mut relay = FakeRelay::with_admin(&pk(MIGRATOR));
    relay.insert(ticket_wrap(
        group,
        group,
        vec![tag(&["p", &pk(inbox)]), tag(&["epoch", "3"])],
        &hex::encode(ZONE3_E2),
    ));
    let h = block_on(fetch_grants_with(
        &mut relay,
        &sk(MIGRATOR),
        Some(&sk(inbox)),
        &[binding(group)],
    ))
    .unwrap();
    assert!(h.keys.is_empty());
    assert_eq!(h.rejected.len(), 1);
}

// ── Seal key anchored to the zone's observed key ─────────────────────────────

fn refusal_with(relay_posts: Vec<NostrEvent>, keys: &KeyRing) -> Result<String, usize> {
    let mut relay = FakeRelay::with_admin(&pk(MIGRATOR));
    relay.insert(post(AUTHOR, CHANNEL, 1_600_000_000, "plain"));
    for p in relay_posts {
        relay.insert(p);
    }
    let mut st = new_state();
    let mut sink = Sink::default();
    match seal(&mut relay, keys, &mut st, None, &mut sink) {
        Err(EngineError::Refused(m)) => {
            assert!(relay.published.is_empty(), "nothing may be published");
            Ok(m)
        }
        Ok(r) => Err(r.plan.channels[0].would_seal.len() + 1000 * r.failed.len().max(1)),
        Err(e) => panic!("unexpected {e:?}"),
    }
}

#[test]
fn higher_epoch_grant_with_no_observed_post_is_never_a_seal_key() {
    // The ring holds a granted epoch 3, but every live post uses epoch 2.
    let mut keys = ring();
    keys.insert(zone_key(
        "zone3",
        3,
        [0x35; 32],
        KeySource::Grant {
            granted_by: pk([0x55; 32]),
        },
    ))
    .unwrap();
    let msg = refusal_with(vec![live_zk_post(CHANNEL, "zone3", 2, ZONE3_E2)], &keys).unwrap();
    assert!(
        msg.contains("epoch 3") && msg.contains("highest observed epoch is 2"),
        "{msg}"
    );
    assert!(
        !msg.contains(&hex::encode([0x35; 32])),
        "no key material in the message"
    );
    // No live post at all: nothing confirms any key.
    let msg = refusal_with(vec![], &ring()).unwrap();
    assert!(msg.contains("no live encrypted post"), "{msg}");
}

#[test]
fn observed_pubkey_mismatch_at_the_same_epoch_is_refused_and_a_match_seals() {
    // The posts name a different epoch-2 key than the one held.
    let msg = refusal_with(vec![live_zk_post(CHANNEL, "zone3", 2, [0x36; 32])], &ring()).unwrap();
    assert!(msg.contains("differs"), "{msg}");
    // Two keys claimed at the highest observed epoch: ambiguous, refused.
    let msg = refusal_with(
        vec![
            live_zk_post(CHANNEL, "zone3", 2, ZONE3_E2),
            live_zk_post(CHANNEL, "zone3", 2, [0x36; 32]),
        ],
        &ring(),
    )
    .unwrap();
    assert!(msg.contains("more than one key"), "{msg}");
    // A match seals.
    assert!(refusal_with(vec![live_zk_post(CHANNEL, "zone3", 2, ZONE3_E2)], &ring()).is_err());
}

#[test]
fn ticket_epoch_key_must_match_what_the_zone_posts_use() {
    let group = [0x71; 32];
    let mut relay = FakeRelay::with_admin(&pk(MIGRATOR));
    relay.insert(ticket_wrap(
        group,
        group,
        good_tags("2"),
        &hex::encode([0x36; 32]),
    ));
    let h = block_on(fetch_grants_with(
        &mut relay,
        &sk(MIGRATOR),
        None,
        &[binding(group)],
    ))
    .unwrap();
    assert_eq!(h.keys.len(), 1);
    let mut keys = KeyRing::new();
    for k in h.keys {
        keys.insert(k).unwrap();
    }
    // The ticket's epoch-2 key differs from the observed epoch-2 key.
    let msg = refusal_with(vec![live_zk_post(CHANNEL, "zone3", 2, ZONE3_E2)], &keys).unwrap();
    assert!(msg.contains("differs"), "{msg}");
}

// --- --allow-unanchored-first-encryption ---

/// A ring whose only zone3 key (epoch 2) came from a grant by another admin.
fn granted_ring() -> KeyRing {
    let mut r = KeyRing::new();
    r.insert(zone_key(
        "zone3",
        2,
        ZONE3_E2,
        KeySource::Grant {
            granted_by: pk([0x55; 32]),
        },
    ))
    .unwrap();
    r
}

fn expect() -> Vec<(String, u32, String)> {
    vec![("zone3".to_string(), 2, pk(ZONE3_E2))]
}

fn seal_first(
    relay: &mut FakeRelay,
    keys: &KeyRing,
    st: &mut State,
    allow: bool,
    expected: &[(String, u32, String)],
    limit: Option<usize>,
    sink: &mut Sink,
) -> Result<engine::SealReport, EngineError> {
    let ch = channels();
    let opts = engine::SealOptions {
        limit,
        allow_unanchored_first_encryption: allow,
        expect_zone_keys: expected,
    };
    sink.run(|h| {
        block_on(engine::seal_with(
            relay,
            &sk(MIGRATOR),
            &ch,
            keys,
            st,
            opts,
            h,
        ))
    })
}

fn refused_with(r: Result<engine::SealReport, EngineError>, needle: &str) {
    match r {
        Err(EngineError::Refused(m)) => assert!(m.contains(needle), "{m}"),
        other => panic!("expected a refusal containing {needle:?}, got {other:?}"),
    }
}

#[test]
fn an_all_plaintext_zone_seals_with_the_flag_and_is_recorded_and_warned() {
    let mut relay = FakeRelay::with_admin(&pk(MIGRATOR));
    relay.insert(post(AUTHOR, CHANNEL, 1_600_000_000, "plain"));
    let mut st = new_state();
    let mut sink = Sink::default();
    // Without the flag: refused as before.
    assert!(matches!(
        seal_first(
            &mut relay,
            &granted_ring(),
            &mut st,
            false,
            &[],
            None,
            &mut sink
        ),
        Err(EngineError::Refused(_))
    ));
    let report = seal_first(
        &mut relay,
        &granted_ring(),
        &mut st,
        true,
        &expect(),
        None,
        &mut sink,
    )
    .unwrap();
    assert_eq!(report.sealed, 1);
    assert!(sink
        .lines
        .iter()
        .any(|l| l.contains("WARNING: UNANCHORED FIRST ENCRYPTION")
            && l.contains("zone3")
            && l.contains(&pk([0x55; 32]))));
    assert_eq!(report.unanchored.len(), 1);
    assert_eq!(st.unanchored_zones["zone3"].epoch, 2);
    // Every kind naming the zone was asked for (no kind restriction).
    assert!(relay
        .queries
        .iter()
        .any(|q| q.zk_tags.as_deref() == Some(&["zone3".to_string()][..]) && q.kinds.is_none()));
}

#[test]
fn a_resumed_first_encryption_accepts_only_its_own_envelopes_at_the_current_key() {
    let mut relay = FakeRelay::with_admin(&pk(MIGRATOR));
    relay.insert(post(AUTHOR, CHANNEL, 1_600_000_000, "one"));
    relay.insert(post(AUTHOR, CHANNEL, 1_600_000_001, "two"));
    let mut st = new_state();
    let mut sink = Sink::default();
    let first = seal_first(
        &mut relay,
        &granted_ring(),
        &mut st,
        true,
        &expect(),
        Some(1),
        &mut sink,
    )
    .unwrap();
    assert_eq!(first.sealed, 1);
    let second = seal_first(
        &mut relay,
        &granted_ring(),
        &mut st,
        true,
        &expect(),
        None,
        &mut sink,
    )
    .unwrap();
    assert_eq!(second.sealed + second.adopted, 1);
}

#[test]
fn the_flag_needs_auth_an_expected_key_and_a_clean_grant() {
    let base = || {
        let mut r = FakeRelay::with_admin(&pk(MIGRATOR));
        r.insert(post(AUTHOR, CHANNEL, 1_600_000_000, "plain"));
        r
    };
    let mut sink = Sink::default();
    // Unauthenticated session.
    let mut r = base();
    r.unauthenticated = true;
    refused_with(
        seal_first(
            &mut r,
            &granted_ring(),
            &mut new_state(),
            true,
            &expect(),
            None,
            &mut sink,
        ),
        "not NIP-42",
    );
    // No or wrong --expect-zone-key.
    refused_with(
        seal_first(
            &mut base(),
            &granted_ring(),
            &mut new_state(),
            true,
            &[],
            None,
            &mut sink,
        ),
        "--expect-zone-key",
    );
    let wrong = vec![("zone3".to_string(), 1, pk(ZONE3_E1))];
    refused_with(
        seal_first(
            &mut base(),
            &granted_ring(),
            &mut new_state(),
            true,
            &wrong,
            None,
            &mut sink,
        ),
        "names epoch 1",
    );
    // Key-file key.
    let mut file_ring = KeyRing::new();
    file_ring
        .insert(zone_key("zone3", 2, ZONE3_E2, KeySource::KeyFile))
        .unwrap();
    refused_with(
        seal_first(
            &mut base(),
            &file_ring,
            &mut new_state(),
            true,
            &expect(),
            None,
            &mut sink,
        ),
        "not a grant",
    );
    // Self-grant.
    let mut self_ring = KeyRing::new();
    self_ring
        .insert(zone_key(
            "zone3",
            2,
            ZONE3_E2,
            KeySource::Grant {
                granted_by: pk(MIGRATOR),
            },
        ))
        .unwrap();
    refused_with(
        seal_first(
            &mut base(),
            &self_ring,
            &mut new_state(),
            true,
            &expect(),
            None,
            &mut sink,
        ),
        "sealer itself",
    );
    // An earlier epoch held too: the zone was encrypted before.
    let mut two = granted_ring();
    two.insert(zone_key("zone3", 1, ZONE3_E1, KeySource::KeyFile))
        .unwrap();
    refused_with(
        seal_first(
            &mut base(),
            &two,
            &mut new_state(),
            true,
            &expect(),
            None,
            &mut sink,
        ),
        "other key",
    );
}

#[test]
fn the_flag_never_bypasses_live_ciphertext_of_any_kind_anywhere() {
    let mut sink = Sink::default();
    // A live encrypted post of the zone in another channel.
    let mut relay = FakeRelay::with_admin(&pk(MIGRATOR));
    relay.insert(post(AUTHOR, CHANNEL, 1_600_000_000, "plain"));
    relay.insert(live_zk_post(OTHER_CHANNEL, "zone3", 1, ZONE3_E1));
    refused_with(
        seal_first(
            &mut relay,
            &granted_ring(),
            &mut new_state(),
            true,
            &expect(),
            None,
            &mut sink,
        ),
        "live encrypted",
    );
    assert!(relay.published.is_empty());
    // Zone ciphertext in another kind (e.g. a kind-1 note).
    let mut relay = FakeRelay::with_admin(&pk(MIGRATOR));
    relay.insert(post(AUTHOR, CHANNEL, 1_600_000_000, "plain"));
    relay.insert(sign(
        AUTHOR2,
        1,
        5,
        vec![tag(&["zk", "zone3", "1", &pk(ZONE3_E1)])],
        "c",
    ));
    refused_with(
        seal_first(
            &mut relay,
            &granted_ring(),
            &mut new_state(),
            true,
            &expect(),
            None,
            &mut sink,
        ),
        "kind 1",
    );
    // A malformed zone tag still refuses (never skipped).
    let mut relay = FakeRelay::with_admin(&pk(MIGRATOR));
    relay.insert(post(AUTHOR, CHANNEL, 1_600_000_000, "plain"));
    relay.insert(sign(
        AUTHOR2,
        42,
        5,
        vec![
            tag(&["e", OTHER_CHANNEL, "", "root"]),
            tag(&["zk", "zone3"]),
        ],
        "c",
    ));
    refused_with(
        seal_first(
            &mut relay,
            &granted_ring(),
            &mut new_state(),
            true,
            &expect(),
            None,
            &mut sink,
        ),
        "live encrypted",
    );
}

#[test]
fn purge_of_an_unanchored_zone_waits_for_a_member_post_at_the_sealed_key() {
    use nostr_bbs_zone_migrate::engine::unanchored_purge_refusal;
    use nostr_bbs_zone_migrate::state::UnanchoredZone;
    let sealed = UnanchoredZone {
        epoch: 2,
        pubkey: pk(ZONE3_E2),
        granted_by: pk([0x55; 32]),
    };
    let me = pk(MIGRATOR);
    assert!(unanchored_purge_refusal("zone3", &sealed, &me, &[]).is_some());
    // The sealer's own encrypted post does not prove members hold the key.
    let mine = sign(
        MIGRATOR,
        42,
        5,
        vec![
            tag(&["e", CHANNEL, "", "root"]),
            tag(&["zk", "zone3", "2", &pk(ZONE3_E2)]),
        ],
        "c",
    );
    assert!(unanchored_purge_refusal("zone3", &sealed, &me, &[mine]).is_some());
    // A member post at another epoch does not either.
    let other_epoch = live_zk_post(CHANNEL, "zone3", 1, ZONE3_E1);
    assert!(unanchored_purge_refusal("zone3", &sealed, &me, &[other_epoch]).is_some());
    // A member post at the sealed key does.
    let member = live_zk_post(CHANNEL, "zone3", 2, ZONE3_E2);
    assert!(unanchored_purge_refusal("zone3", &sealed, &me, &[member]).is_none());
}
