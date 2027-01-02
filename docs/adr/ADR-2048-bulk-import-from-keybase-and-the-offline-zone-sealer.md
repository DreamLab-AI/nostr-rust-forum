---
id: ADR-2048
title: Bulk import from Keybase runs offline and seals encrypted zones before upload
date: 2026-12-20
decision_status: accepted
implementation_status: complete
activation_status: staged
supersedes: []
superseded_by: []
verified_commit: "3537801d (worktree HEAD on fix/estate-audit-2026-12-20, three commits past 9b551c1d; read from source on 20 December 2026, nothing built or run)"
owner: jjohare
review_trigger: a second source adapter (Discord, Slack or Matrix); the first production cutover that uses the pipeline; any proposal for the tool to make a network call or to mint or grant zone keys itself; a change to how archive keys or profile successors are shown
repo: nostr-rust-forum
evidence_class: source
acceptance_boundary: Source on main shows the crate, its binary and Keybase adapter, the no-network dependency position, the zone-migrate offline sealing commands it hands over to, and the design and security documents. It does not establish that the pipeline has been run against a real archive or a production stack, that its end-to-end test passes at this commit (not run), or that the operator's cutover runbook has been followed. implementation_status is complete for the stated scope, one adapter (Keybase), because the design lists other adapters as non-goals. The owner accepted the decision on 2026-12-20.
---

# ADR-2048 — Bulk import from Keybase runs offline and seals encrypted zones before upload

> Owner decision, 2 January 2027: accepted in principle. Activation stays staged until the owner has confirmed that the production move used this pipeline.

**Recorded after the fact on 20 December 2026.** The pipeline was built and reviewed between 23 and 27 November 2026
under `docs/bulk-import/` without a decision record. This record states what was built so the owner can ratify,
amend or reverse it.

## Context

A community moving from Keybase to a forum deployment needs its history with original timestamps, reply structure,
attachments and reactions, and needs encrypted zones to hold no plaintext once deployed. A Node migrator written for
the Keybase pilot did this once. Any import touches signing keys, membership and zone keys, so a mistake is a privilege
grant or a plaintext leak, and a run must not be able to reach production by accident.

## Decision

1. **A kit-native crate, `nostr-bbs-bulk-import`, with the binary `nostr-bbs-import`**, unpublished (`publish = false`,
   `crates/nostr-bbs-bulk-import/Cargo.toml:16,21-22`) because its keystore, ledger and plan files are project-private
   formats. Keybase is one adapter (`src/adapter/keybase.rs`); a generic JSONL v1 adapter (`src/adapter/generic.rs`)
   defines the intermediate format (`docs/bulk-import/FORMAT.md`).
2. **Offline and idempotent.** The crate makes no network calls and links no HTTP or WebSocket client; remote steps (D1
   upload, R2 copy, cutover) are written as a plan and runbook for the operator to run
   (`crates/nostr-bbs-bulk-import/src/lib.rs:29-31`, `Cargo.toml:36-48`; `docs/bulk-import/DESIGN.md` section 1). Every step is resumable
   and re-running one with the same inputs changes nothing.
3. **Authorship by purpose-made keys.** History is signed by per-person archive keys and never by the operator's key or
   anyone's live secret; a profile successor (`pubkey_aliases`) shows the live identity wherever an archive key
   appears. Archive keys are never whitelisted. The keystore refuses any change that would remove or replace a key
   (`docs/bulk-import/SECURITY.md`, "Keys" and "Why archive keys and profile successors").
4. **Seal, verify, purge before upload.** The pipeline builds a local D1 with ingest parity, hands encrypted zones to
   `nostr-bbs-zone-migrate` `seal-offline`, `seal-offline-commit`, `verify` and `purge-offline`
   (`crates/nostr-bbs-zone-migrate/src/cli.rs:195-240`), and writes the search input for `nostr-bbs-search-build`
   before the purge (ADR-2047). The sealer refuses to encrypt a zone with a key it cannot confirm against a live
   encrypted post in the same channel (the anchor rule, `SECURITY.md`).
5. **Key distribution stays in the forum client.** The tool neither mints nor grants zone keys. DMs are not migrated
   unless the operator passes `--include-dms`, and then only already-signed gift wraps travel
   (`crates/nostr-bbs-bulk-import/src/main.rs:131,199`).

## Consequences

- A signature on an imported event proves the operator's tool produced it from the archive, not that the person signed
  it. Source authorship is exactly as trustworthy as the archive and the identity plan.
- `identities.json`, `structure.json` and `target.json` are trusted input: a mistake is a privilege grant. They are to be
  reviewed like code.
- Local plaintext residue (work directory, keystore, archive) is the operator's to destroy; `SECURITY.md` lists it.
- Adding Discord, Slack or Matrix means writing an adapter against FORMAT.md. None exists.
- The design's section 14 lists deferred items and known gaps; this record does not repeat them.

## Verification

Read at `3537801d` on 20 December 2026; nothing was built or run. `DESIGN.md` calls the pipeline "implemented
(2026-11-24) after the architecture and security reviews" and section 15 records the reviews. The crate has an end-to-end
test (`crates/nostr-bbs-bulk-import/tests/e2e.rs`, 4 tests) that was not run for this record. The dev-dependency
position of `nostr-bbs-zone-migrate` was read from `Cargo.toml:36-48`. Not verified: any real archive import or
production cutover.

## Owner ruling (2026-12-20)

Ratified as accepted by the owner on 2026-12-20, on the coordinator's recommendation: this record was written retrospectively on 2026-12-20 to describe work already on `main`, and `decision_status` moves from `proposed` to `accepted`. Implementation and activation fields, `verified_commit` and the acceptance boundary are unchanged; nothing was built, run or deployed by this ruling.
