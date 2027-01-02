---
id: ADR-2045
title: Private member storage on a Stratum node replaces the native pod tier
date: 2026-12-09
decision_status: accepted
implementation_status: complete
activation_status: staged
supersedes: []
superseded_by: []
verified_commit: "3537801d (worktree HEAD on fix/estate-audit-2026-12-20, three commits past 9b551c1d; read from source on 20 December 2026, nothing built or run). The 20 December note below is the check; the Verification section stands on its own base 11e7ba2c"
owner: jjohare
review_trigger: acceptance of this ADR (then record the supersession of ADR-093's native tier); the Stratum gate shipping cross-origin support; a stratum-node-core release past 0.1.0-alpha.30 (the client-core dependency pin moves with it); a Stratum release that publishes the steward route's types (they replace the local copies); Stratum gaining delegated invitation rights or device-key delegation; any proposal for a Worker to call a Stratum node
repo: nostr-rust-forum
domain: BASELINE-architecture.md
evidence_class: source+test
acceptance_boundary: Source on main shows decisions 1 to 6 built (removal of the native tier, the validated [stratum] section and its runtime projection, the signed storage card and join flow, steward invitations, the unchanged R2 tier), and the client-core and config tests listed in Verification exercise them natively. They do not establish a run in a browser, a run against a live Stratum gate or any deployment that sets [stratum]; activation stays staged, not live, until an operator configures a node and a member completes a join on it. The owner accepted the decision on 2026-12-20.
---

# ADR-2045 — Private member storage on a Stratum node replaces the native pod tier

> Owner decision, 2 January 2027: accepted in principle. Activation stays staged until one member has completed a join on a live node and the run is recorded here.

## Context

ADR-093 (archive) added a self-hosted pod tier: a bare solid-pod-rs server behind a Cloudflare Tunnel,
provisioned through `POST /api/native-pod/provision` on the auth worker with a pre-shared `X-Pod-Admin-Key`.
In practice the `[native_pod]` section was never read, the card was switched on by the build-time
`NATIVE_POD_URL`, the reference deployment's native host had no DNS record, and the forwarder kept a node
credential in a Worker and relayed upstream answers verbatim (CLOSEOUT-SECURITY-AUDIT findings on the provision
forwarder and the unvalidated section). A Stratum node now provides private member storage: its gate enforces
NIP-98 and membership on every pod request, and it admits members by invitation.

## Decision

1. The kit removes the native tier: the `[native_pod]` schema, the auth-worker provision route and its
   `NATIVE_POD_URL` / `NATIVE_POD_ADMIN_KEY` bindings, the client's native card and the admin provisioning tab.
   A leftover `[native_pod]` table in `forum.toml` is ignored, not refused.
2. The kit adds an optional `[stratum]` section (`origin`, `node`), set together or not at all. `origin` is a
   canonical `https` origin under the node's own canonical-origin rules (lowercase host, optional non-default
   port, nothing after the authority); `node` is `did:nostr:` plus 64 lowercase hex. The pair is projected to
   the client at runtime as `window.__ENV__.STRATUM_ORIGIN` and `STRATUM_NODE` (the `forum-env` command prints them
   from the validated `forum.toml` for the deploy step to inject), and the client re-checks it with
   the same code (`nostr_bbs_config::stratum::StratumNode`); a malformed pair turns the feature off.
3. When the pair is present, the forum client shows signed-in members a private storage card. It checks
   membership with a signed GET of the member's own pod root, using `GET /api/v1/admission/operation` only
   during a join because that route's rate bucket is node-wide. It browses the member's pod at `/pods/<hex>/`
   with GET, HEAD, PUT and DELETE only, and redeems an invitation in-app following Stratum's admission sequence
   (notice pinned to the configured node and origin, claim, poll, profile card, confirm). A redemption whose
   answer is lost is not resent: the client reads the membership instead, as the node's own clients do.
4. No Worker calls Stratum and no Worker holds a Stratum credential. Every request is signed in the browser by
   the member's identity key through the nonce-carrying signer path (`client-core` `stratum` module over
   `sign_nip98_token`), never `nostr_bbs_core::nip98::create_token_at`. A request URL is built only from
   characters no URL parser re-encodes, signed immediately before `fetch`, and sent as the exact signed string.
   A body travels exactly with PUT and POST, so a bodiless POST cannot be sent.
5. Invitations are issued by the node: by its operator with the `stratum` CLI, or by a forum administrator whose
   key the node lists as a steward (`membership.stewards`), through `POST /api/v1/steward/invitations` signed in
   the browser. The node bounds stewards by its free capacity and binds each invitation to the member's key. The
   forum delivers the invitation by NIP-17 DM or a fragment link (`#stratum-join=`), never a query string, log or
   clear relay event. The forum holds no admission authority of its own: a key the node does not list as a
   steward sees no invitation control.
6. The R2 pod worker remains the open public-media tier, unchanged.

On acceptance this supersedes ADR-093's native tier; ADR-093's Workers pod tier stands.

## Consequences

- One fewer Worker secret and one fewer server-side forwarder; anti-drift rule 4 keeps both out of `crates/`.
- Operators who ran the native tier must clean up by hand, because removing a binding does not remove a secret:
  `wrangler secret delete NATIVE_POD_ADMIN_KEY` on the auth worker; revoke or rotate that key on, or decommission,
  any native pod server that accepted it; remove the `NATIVE_POD_URL` build variable from CI (SETUP.md, "Removing
  the old native pod tier").
- Removing `ForumConfig::native_pod` and `schema::NativePod` is a breaking change to `nostr-bbs-config`, released
  with the next library version.
- The private tier works only where the Stratum gate allows the forum's origin and answers CORS preflights and
  refusals. Until it does, a configured deployment's requests fail in the browser.
- Git features are not offered on the private tier: the gate takes no POST on pod routes.
- Membership is decided by the node, not by forum cohorts; there is no cohort allow-list to configure.
- Device-key sessions cannot use the private tier: a device subkey's DID is not the member's. A key change means
  a new membership.
- A steward invites only keys new to the node. The node refuses, with nothing written, the steward's own key (403
  `self_invitation`), a key whose membership its administrator ended (409 `subject_removed`; only the administrator
  can re-admit it) and a key that is a member in any state (409 `subject_is_member`). These answers tell a steward
  whether a key is a member or was removed.
- Each check for the steward panel (a signed probe when the admin members list is opened from another view; a
  click on the view already showing sends none) spends one request from that
  steward's own per-minute window at the node's gate; other callers cannot spend it.
- The node's gate checks the signature before the steward list, so 403 `forbidden` means only "validly signed, not
  a steward". A 401 is not an answer about stewardship: besides a signature the gate did not accept, it is what a
  validly signed non-steward gets while the gate-wide signature budget is spent, which anyone sending junk can
  keep spent. The panel stays hidden on a 401, the console reason names both causes, and the probe is not retried.
- Anyone holding one captured steward request can keep the gate's resend window spent, so a resend gets 429 for
  every steward. The client never resends: each attempt, a retry after 429 included, is a newly signed event with
  the same `operation_id`, which the steward's own window counts and the node answers with the stored invitation
  if the first attempt was issued.
- The operation id is kept whenever the node may have issued: a lost answer, 500, 502 and 504 (the gate lost the
  controller's answer after handing the request on), any 503 but `runner_unavailable`, and a 429. It is cleared
  only after a refusal that wrote nothing. The node does not refuse a second invitation for the same member, so a
  new id after an unknown outcome could leave two, each holding a capacity slot until it expires.
- The forum reads the node's issue answer ignoring unknown fields, as Stratum's CLI does: the node is upgraded
  apart from the forum, and an added field must not turn an issued invitation into an unreadable answer.
- Alternatives rejected: keeping the Worker forwarder re-pointed at Stratum's admin API (a node credential in a
  Worker); browser-signed calls to the node's administrator API (one Stratum administrator key, with full power,
  in a public-site browser session; the narrower steward role was adopted instead); a link to Stratum's own page only (passkey members have no NIP-07
  extension).

## Verification

Implementation is partial: decisions 1 to 5 are built, including the steward half of 5, against the Stratum forum
tier as released in 0.1.0-alpha.14 (release commit `3e180b6`; `stratum-node-core` `=0.1.0-alpha.14` from
crates.io). The steward route's request and answer types are local copies: no published crate exposes them (the
controller is unpublished, and the CLI's copies are private and it does not build for wasm32). Nothing has run against a live gate. Checked on the base above:

- `cargo test -p nostr-bbs-client-core --test stratum_verifier`: tokens from the forum's signer path verify
  under `stratum_node_core::verify_request` (published crate, `=0.1.0-alpha.14`) for GET, PUT, an empty PUT and
  POST; a payload on GET, a trailing-slash difference, a wrong method, a tampered body and a token 61 s old are
  refused; two identical requests in one second have distinct event ids; every URL production builds
  (`StratumUrl::for_path` over a `PodPath`, covering every character the pod grammar admits) parses as a gate
  `PodPath` and is unchanged by a WHATWG URL parser. Removing the nonce tag fails two of these tests.
- `cargo test -p nostr-bbs-config`: `[stratum]` absent or empty is off; both or neither; each non-canonical
  origin and DID is refused with the rule it breaks; unknown keys are refused; a leftover `[native_pod]` loads.
- `bash scripts/anti-drift-lint.sh`: rule 4 passes on this tree and fails on the pre-removal sources.
- `cargo test -p nostr-bbs-client-core --test stratum_join`: every request of a scripted join (operation, redeem,
  poll, card and ACL reads and writes, confirm) is accepted by `verify_request`, and the redeem body by the
  controller's `AdmissionClaim::parse(..).check(..)`.
- `cargo test -p nostr-bbs-client-core --lib stratum::`: the join state machine (resume without redeeming, a lost
  redemption never resent, bounded polling, 412 re-read, bounded retry while the gate lags, confirmation checked);
  the notice pinned to the configured node, origin and compiled hash; the pod-root probe and the operation read
  mapped to member states; a sentence for each gate and controller refusal code; listings confined to direct
  children in the member's pod; previews of text and raster images only; files-only delete. The join tests were
  run red against a stub before the transitions were written.
- `cargo test -p nostr-bbs-client-core --lib stratum::transport` and `-p nostr-bbs-config --test forum_env_cli`:
  the transport's decisions (an answer is read only if it came, unredirected, from the signed URL; a streamed body
  is cut and the request aborted at the limit) and the `forum-env` projection of `[stratum]`.
- `cargo test -p nostr-bbs-client-core --lib stratum::steward` and `--test stratum_verifier`: the steward probe
  tells a steward (400, or the gate's 429 `too_many_requests`, which only a verified steward reaches) from anyone
  else (403 `forbidden`, the gate's body and the controller's alike) without issuing, and treats both of the gate's
  401s as trouble whose reason names a refused signature and a spent signature budget; the client's copies of the
  route's types agree with a hand-written mirror of the alpha.14 controller's `IssueRequest` (unknown fields
  refused) and `IssueResponse`. The mirror was checked against the controller source at `3e180b6` by review only:
  the test catches drift in the client's copies, not a change on the node. Two signings of the same issue with two
  nonces the test picks are two events with the same body under `verify_request` (the panel's own nonces come from
  `next_nonce` on every `signed_fetch`, which the test does not call). The operation id is kept or cleared by
  `keep_operation_after` as above; an answer with an unknown field is read; an answer naming another member, node,
  origin or join link is refused; each refusal, `self_invitation`, `subject_removed` and `subject_is_member` included, has its own
  message; the issue and probe requests pass `verify_request`.
- `cargo test -p nostr-bbs-client-core --lib stratum::tests` and `--test stratum_join`: every request to an
  admission or steward route sends only `Accept`, `Authorization` and `Content-Type`, the gate's narrower preflight
  list there; pod requests stay within the pod list.
- Not done: anything in a browser. The `URL.href` round trip (guarded at runtime in `signed_fetch`), NIP-07
  signing, redirect handling (`redirect: "manual"`), the streamed body reader, the `no-cors` reachability probe (which reports "answers but refused this site", covering both an
  unlisted origin and a gate still without a member directory, since neither answer carries CORS fields),
  preflights and the card itself have not run; a two-origin browser
  test against a local Stratum node needs the gate's cross-origin support (`node.browser_origins`).

## Amendment 2026-12-10

No decision changes; the review trigger "a stratum-node-core release past 0.1.0-alpha.14" has fired, and the record's
statements of the pin and of the member's card are brought up to date.

- **Pin.** `nostr-bbs-client-core` pins `stratum-node-core = "=0.1.0-alpha.16"` (`crates/nostr-bbs-client-core/Cargo.toml`),
  not `=0.1.0-alpha.14` as the Verification section says. The pin is still exact. The Verification section stands as the
  record of what was checked on its own base; it was not re-run for this amendment.
- **Card.** The member's Stratum profile card is JSON-LD at `profile/card.jsonld` (ACL `profile/card.jsonld.acl`), no
  longer at `profile/card`. The join flow (Decision 3, "profile card") treats a card reply as published only when its
  `Content-Type` is exactly `application/ld+json`; a `charset` parameter, `text/turtle` or no type leaves the card as
  "not ours", which the flow never overwrites.
- **Why.** alpha.16 moved the node's card and its ACL to the JSON-LD path, and the crate now provides `profile_card`,
  `profile_acl` and `profile_card_path`, which the client uses instead of its own path strings (CHANGELOG, "Stratum
  client: `stratum-node-core` `=0.1.0-alpha.16`", PR #188). The forum's own pod worker moved new pods to a JSON-LD card
  in the same period (PR #189); that is the Workers tier and does not change this record.
- **Consequence for operators.** A node on alpha.14 or alpha.15 does not publish the new path, and an alpha.16 node does
  not publish the old one, so deploy the client after the nodes upgrade. A member whose card is unpublished repairs it
  with `stratum profile init`.
- **Unchanged.** The steward route's request and answer types are still local copies (`stratum/steward.rs`), so that
  review trigger stands.
- **Review trigger, restated.** A `stratum-node-core` release past 0.1.0-alpha.16 (the client-core pin moves with it);
  the other triggers in the front matter stand.

## Note, 20 December 2026

No decision text changes. This note brings the header and the record of what is built up to date; it does not accept the
record. **Acceptance is the owner's ruling and is still awaited:** `decision_status` stays `proposed`.

- **What is built (read from source at `3537801d`, three commits past `9b551c1d`; nothing was built or run for this note).**
  - Decision 1: the native tier is gone. Commit `ca256cca` ("Remove the dead native pod tier (ADR-2045, slice 1)")
    deleted it; `git grep` finds no `NATIVE_POD`, `native-pod/provision` or `NativePod` under `crates/`, and
    `scripts/anti-drift-lint.sh:187-198` fails the build if one returns. A leftover `[native_pod]` table still loads
    (`crates/nostr-bbs-config/src/validate.rs:1839`).
  - Decision 2: `[stratum]` has `origin` and `node` (`crates/nostr-bbs-config/src/schema.rs:655-670`), validated together
    by `StratumNode` (`crates/nostr-bbs-config/src/stratum.rs:98`) and projected to the client as `STRATUM_ORIGIN` and
    `STRATUM_NODE` (`crates/nostr-bbs-config/src/client_env.rs:137`). ADR-2046 later added `mesh_nodes` and
    `default_delegated_pubkeys` to the same section (`schema.rs:665-669`).
  - Decisions 3 and 4: the private storage card (`crates/nostr-bbs-forum-client/src/components/private_storage.rs`) and
    the Stratum logic in `crates/nostr-bbs-client-core/src/stratum/` (`admission.rs`, `join.rs`, `files.rs`,
    `membership.rs`, `transport.rs`) sign in the browser through `sign_nip98_token`
    (`crates/nostr-bbs-client-core/src/auth/nip98.rs:226`); the invitation fragment key is `stratum-join`
    (`stratum/admission.rs:22`).
  - Decision 5: steward invitations are `POST /api/v1/steward/invitations` (`stratum/steward.rs:66`) behind
    `components/steward_invite.rs`. The request and answer types are still local copies, so that review trigger stands.
  - Decision 6: the R2 pod worker still binds `PODS` and `POD_META` (`crates/nostr-bbs-pod-worker/wrangler.toml:9,16`).
- **Header corrected.** `implementation_status` is `complete` because every numbered decision is built. `activation_status`
  is `staged`, not `inactive`: the code is on main and configuration-gated, but no deployment evidence exists, so it
  is not `live`. `evidence_class` and `acceptance_boundary`, blank until now, are filled in as the contract requires for
  a record that becomes complete.
- **Pin.** The review trigger "a `stratum-node-core` release past 0.1.0-alpha.16" has fired and been followed:
  `crates/nostr-bbs-client-core/Cargo.toml:25-26` pins `stratum-node-core` and `stratum-animation` at
  `=0.1.0-alpha.30`. The Verification section's tests were written against alpha.14 and were not re-run for this note.
- **`supersedes` left empty, on purpose.** The status contract does not forbid a proposed record from listing a supersession,
  and ADR-2028 does. This record's own text, though, says "On acceptance this supersedes ADR-093's native tier", and the
  supersession is partial (ADR-093's Workers pod tier stands), which the contract says needs a section-level mapping.
  ADR-093 is also a frozen archive record (`docs/archive/adr/ADR-093-native-pod-mesh.md`) outside the ledger's scan, so
  the generator would warn that the target is absent from the tree. The edge should be written when the owner accepts:
  `supersedes: [ADR-093]`, mapped as ADR-093's native tier (hybrid two-tier mesh, the `[native_pod]` config, the
  provision route) replaced here, and its Cloudflare R2 tier retained. ADR-093's own header already says
  "native tier superseded by ADR-2045 (proposed)".
- **Still true.** Nothing has run against a live gate or in a browser.

## Owner ruling (2026-12-20)

Accepted by the owner on 2026-12-20, on the coordinator's recommendation; `decision_status` moves from `proposed` to `accepted`. Implementation and activation fields are unchanged (`complete`, `staged`). As the Decision section states, acceptance supersedes ADR-093's native pod tier only; ADR-093's Workers pod tier stands. ADR-093 is a frozen archive record (`docs/archive/adr/ADR-093-native-pod-mesh.md`) and is not edited: this note is the section-level mapping (ADR-093 native tier -> this record; ADR-093 Workers tier -> unchanged). Nothing was deployed by this ruling.

## Two-origin test (2026-12-21)

`crates/nostr-bbs-client-core/tests/stratum_two_origin.rs` takes the pod, admission, steward and session-attach requests
the client builds, works out the preflight a browser would send for each, and judges the gate's answers by the Fetch rules.

- Run once against the real `stratum-gate` (0.1.0-alpha.30, Stratum commit `b6c3af77`) on loopback: 19 requests served to
  the listed forum origin, 20 refused to other origins, and no mismatch between what the client sends and what the gate allows.
  This run is `#[ignore]`d because no published crate provides the gate; it fails if asked for without `STRATUM_GATE_BIN`.
  The file's header gives the commands.
- A second test always runs, against a hand copy of the gate's CORS tables: a model, not the gate. The first compares the two.
- Session attach needs the forum's origin in `node.session_browser_origins`; `node.browser_origins` alone is refused.
- For about five seconds after a gate restart, writes get a 503 with `Retry-After`. The join flow shows that as a lost answer
  and the member must check again.
- On 21 December, read and not run: the voice control posts to `/api/v1/sessions/voice`, which `b6c3af77` does not serve.
  The control appears only when a node's attach ticket offers voice.

Not shown: a real browser, TLS, the WebSocket stream, or Stratum's own controller and pod server, which are stand-ins here.
`activation_status` stays `staged`.

### Voice requests (2026-12-22)

Run against the `stratum-gate` of Stratum commit `bb4bec94`, which serves `/api/v1/sessions/voice`. The test now sends
the speak and transcribe requests as the speech control builds them, and its model lists the route.

- 21 requests served to the listed forum origin, 24 refused to other origins. An origin listed for storage alone and an
  unlisted origin are refused both voice requests, and nothing of a refused request is forwarded.
- Voice, like session attach, needs the forum's origin in `node.session_browser_origins`.
- Limits: loopback, a debug build of the gate, stand-ins for the controller and the pod server, no browser and no TLS.
  The stand-in answers a voice request without judging it, so this says nothing about the node's speech grants, its
  broker or any speech engine.
