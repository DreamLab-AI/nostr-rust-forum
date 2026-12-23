//! Every link of a decision chain is verifiable from the decisions API alone.
//!
//! A 31403 is addressable by `(kind, signer, d)` and `d` is the case, so a
//! signer's newer decision on a case replaces their older envelope on the
//! relay, by design (and a kind-5 or a NIP-40 `expiration` could remove one
//! too, before KF-44 was fixed). The decision rows used to keep the outcome,
//! the signer and the time, but not the signature, so a subscriber that
//! verifies each 31403 itself could not check an older link once its envelope
//! had gone. The relay now writes the full signed event into the decision row
//! (`broker_decisions.signed_event`, migration `0021`) when it projects a
//! first-order decision or a supersession, and the auth worker's
//! `GET /api/governance/decisions` serves it
//! (`nostr-bbs-auth-worker/src/decision_records.rs`, included here by path).

#[cfg(test)]
#[allow(dead_code)]
#[path = "../../../nostr-bbs-auth-worker/src/decision_records.rs"]
mod decision_records;

#[cfg(test)]
mod tests {
    use crate::relay_do::decision_gate;
    use crate::relay_do::governance_harness::{block_on, decide, sign, tag, Relay, CASE, DECIDER};
    use crate::relay_do::supersession_gate;
    use nostr_bbs_core::event::NostrEvent;
    use nostr_bbs_core::governance;
    use serde_json::Value;

    use super::decision_records;

    const APPROVE: &str = r#"{"action":"approve","reasoning":"the grant holds"}"#;

    /// A decision taken before the relay refused late ones (ADR-2013) is still
    /// served, marked, through the route's own statement.
    #[test]
    fn a_stored_decision_signed_after_expiry_is_served_and_marked() {
        let (relay, request) = Relay::with_case("open", None);
        let d = decide(DECIDER, 100, &request, APPROVE);
        let admitted = block_on(decision_gate::admit(&relay, &d)).unwrap().unwrap();
        block_on(decision_gate::project_and_store(&relay, &d, &admitted)).unwrap();
        for (expiry, late) in [(100, false), (99, true)] {
            relay
                .conn
                .execute("UPDATE broker_cases SET stale_after = ?1", [expiry])
                .unwrap();
            let v: Value = serde_json::from_str(&api_response(&relay)).unwrap();
            let entry = &v["decisions"][0];
            assert_eq!(entry["proposal_stale_after"], f64::from(expiry));
            assert_eq!(entry["signed_after_expiry"], late);
            assert_eq!(entry["link_status"], "signed");
        }
    }

    fn supersede(relay: &Relay, at: u64, target: &NostrEvent, content: &str) -> NostrEvent {
        let e = sign(
            DECIDER,
            governance::KIND_ACTION_RESPONSE,
            at,
            vec![tag(&["d", CASE]), tag(&["e", &target.id, "", "supersedes"])],
            content,
        );
        let admitted = block_on(supersession_gate::admit(relay, &e))
            .unwrap()
            .expect("a supersession");
        block_on(supersession_gate::store_and_project(relay, &e, &admitted)).unwrap();
        e
    }

    /// The response the decisions route gives for `CASE`, as JSON text:
    /// the route's own statement and shaping over the rows the relay wrote.
    fn api_response(relay: &Relay) -> String {
        let mut st = relay
            .conn
            .prepare(decision_records::DECISIONS_FOR_CASE_SQL)
            .unwrap();
        let names: Vec<String> = st.column_names().map(|s| s.to_string()).collect();
        let rows: Vec<decision_records::DecisionRow> = st
            .query_map(rusqlite::params![CASE, 100, 0], |r| {
                let mut obj = serde_json::Map::new();
                for (i, name) in names.iter().enumerate() {
                    let v = match r.get_ref(i)? {
                        rusqlite::types::ValueRef::Null => Value::Null,
                        rusqlite::types::ValueRef::Integer(n) => Value::from(n as f64),
                        rusqlite::types::ValueRef::Real(f) => Value::from(f),
                        rusqlite::types::ValueRef::Text(t) => {
                            Value::from(String::from_utf8_lossy(t).into_owned())
                        }
                        rusqlite::types::ValueRef::Blob(_) => Value::Null,
                    };
                    obj.insert(name.clone(), v);
                }
                Ok(serde_json::from_value(Value::Object(obj)).unwrap())
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        serde_json::to_string(&decision_records::decisions_response(&rows, 100, 0)).unwrap()
    }

    /// A first-order decision and three supersessions by one signer: the relay
    /// serves only the last envelope, and the API response alone lets a
    /// subscriber verify all four signatures (with the kit's own verifier) and
    /// every link between them.
    #[test]
    fn a_chain_of_three_supersessions_is_verifiable_from_the_api_response_alone() {
        let (relay, request) = Relay::with_case("open", None);
        let first = decide(DECIDER, 100, &request, APPROVE);
        let admitted = block_on(decision_gate::admit(&relay, &first))
            .unwrap()
            .unwrap();
        block_on(decision_gate::project_and_store(&relay, &first, &admitted)).unwrap();
        let s1 = supersede(
            &relay,
            200,
            &first,
            r#"{"action":"reject","reasoning":"the grant was withdrawn"}"#,
        );
        let s2 = supersede(
            &relay,
            300,
            &s1,
            r#"{"action":"approve","reasoning":"the grant was restored"}"#,
        );
        let s3 = supersede(
            &relay,
            400,
            &s2,
            r#"{"action":"reject","reasoning":"the grant lapsed"}"#,
        );
        // Replaceable by (kind, signer, d): only the newest envelope is served.
        assert_eq!(relay.stored_of_kind(31403), vec![s3.id.clone()]);

        // A subscriber with nothing but the API response.
        let response: Value = serde_json::from_str(&api_response(&relay)).unwrap();
        let mut links: Vec<&Value> = response["decisions"].as_array().unwrap().iter().collect();
        links.reverse(); // the route lists newest first
        assert_eq!(links.len(), 4);
        let mut previous: Option<NostrEvent> = None;
        for link in &links {
            let signed: NostrEvent = serde_json::from_value(link["signed_event"].clone())
                .unwrap_or_else(|e| {
                    panic!("link {} carries no signed event: {e}", link["decision_id"])
                });
            nostr_bbs_core::verify_event_strict(&signed).expect("the signature verifies");
            assert_eq!(signed.kind, governance::KIND_ACTION_RESPONSE);
            assert_eq!(
                link["decision_id"],
                governance::decision_id_for_event(&signed.id)
            );
            assert_eq!(link["broker_pubkey"], signed.pubkey);
            assert_eq!(
                governance::extract_d_tag(&signed.tags),
                link["case_id"].as_str()
            );
            assert_eq!(link["decided_at"].as_f64(), Some(signed.created_at as f64));
            match &previous {
                None => {
                    assert_eq!(governance::extract_supersedes_target(&signed.tags), None);
                    assert_eq!(link["prior_decision_id"], Value::Null);
                }
                Some(prev) => {
                    assert_eq!(
                        governance::extract_supersedes_target(&signed.tags),
                        Some(prev.id.as_str()),
                        "each supersession names the previous link's signed event"
                    );
                    assert_eq!(
                        link["prior_decision_id"],
                        governance::decision_id_for_event(&prev.id)
                    );
                }
            }
            previous = Some(signed);
        }
        // The chain's head is the event the relay still serves; every earlier
        // link is marked superseded by the next.
        assert_eq!(previous.unwrap().id, s3.id);
        for pair in links.windows(2) {
            assert_eq!(pair[0]["superseded_by"], pair[1]["decision_id"]);
        }
        assert_eq!(links[3]["superseded_by"], Value::Null);
        // The served events are exactly the ones signed.
        let ids: Vec<&str> = links
            .iter()
            .map(|l| l["signed_event"]["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, [&first.id, &s1.id, &s2.id, &s3.id]);
    }

    /// A row written before migration `0021` has no signed event; the route
    /// serves `null` for it rather than failing.
    #[test]
    fn a_row_from_before_the_column_serves_a_null_signed_event() {
        let (relay, _) = Relay::with_case("open", None);
        relay
            .conn
            .execute(
                "INSERT INTO broker_decisions (decision_id, case_id, outcome, broker_pubkey, decided_at) \
                 VALUES ('dec-legacy', ?1, 'approve', 'p', 1)",
                [CASE],
            )
            .unwrap();
        let response: Value = serde_json::from_str(&api_response(&relay)).unwrap();
        assert_eq!(response["decisions"][0]["signed_event"], Value::Null);
    }

    /// A decision whose content a moderator removed, with
    /// their signed kind-30914 attestation, is served as
    /// `removed_by_moderation`, with what still binds the link and an
    /// attestation a consumer can verify; the content is served to no one.
    #[test]
    fn a_moderated_decision_is_served_with_a_verifiable_attestation() {
        use nostr_bbs_core::moderation_events::{
            build_removal_attestation, removal_attestation_refusal,
        };
        const MODERATOR: [u8; 32] = [0x44; 32];
        let (relay, request) = Relay::with_case("open", None);
        let d = decide(DECIDER, 100, &request, APPROVE);
        let admitted = block_on(decision_gate::admit(&relay, &d)).unwrap().unwrap();
        block_on(decision_gate::project_and_store(&relay, &d, &admitted)).unwrap();
        let moderator = crate::relay_do::governance_harness::pubkey(MODERATOR);
        let u = build_removal_attestation(&moderator, &d.id, &d.pubkey, "unlawful", 900);
        let att = sign(MODERATOR, u.kind, u.created_at, u.tags, &u.content);
        let record = crate::governance_evidence::redacted_envelope_attested(
            &d,
            &moderator,
            900,
            crate::governance_evidence::ROUTE_REPORT_DELETE,
            Some(&att),
        );
        crate::relay_do::governance_harness::d1_batch(
            &relay.conn,
            crate::governance_evidence::decision_removal_statements(&d.id, &record, 900),
        )
        .unwrap();
        let text = api_response(&relay);
        assert!(!text.contains("the grant holds"), "the content is served");
        let v: Value = serde_json::from_str(&text).unwrap();
        let entry = &v["decisions"][0];
        assert_eq!(entry["link_status"], "removed_by_moderation");
        assert_eq!(entry["signed_event"], Value::Null);
        assert_eq!(entry["removal"]["bound"]["id"], d.id.as_str());
        assert_eq!(entry["removal"]["bound"]["sig"], d.sig.as_str());
        let served: NostrEvent =
            serde_json::from_value(entry["removal"]["attestation"].clone()).unwrap();
        let by = entry["removal"]["removed_by"].as_str().unwrap();
        assert_eq!(
            removal_attestation_refusal(&served, by, &d.id, served.created_at),
            None
        );
    }
}
