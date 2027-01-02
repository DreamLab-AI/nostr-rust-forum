# External review reconciliation — 2026-12-28

Source baseline: `3edb99551e66458f3f299dad9d03cf5571e1c661`. This is a source recheck of the claims an external review
made about this repository, not a production observation: every verdict comes from reading the code and configuration
at that commit, and nothing was built or run. The review's `NF-*` identifiers are not defined in this repository (the
2026-11-02 record cites some as VisionFlow evidence), so each claim is named here by its subject. ADR decisions and
activation declarations keep their existing scope. The review's claims about other repositories are not recorded here.

Verdicts: **confirmed**, **partly** (which part is said), **stale** (fixed since, with the commit).

| External concern | Verdict | Evidence at the baseline | Recorded in |
| --- | --- | --- | --- |
| Removing a member does not rotate an encrypted zone's keys | Confirmed | `ZONE_ROTATION_ENABLED = "false"` in `crates/nostr-bbs-relay-worker/wrangler.toml:79` and `crates/nostr-bbs-auth-worker/wrangler.toml:66`; with it off a removal records no debt (`relay-worker/src/user_admin.rs:359-369`). A removed member keeps the keys they were granted, for earlier and later posts; the relay's read gate (`relay_do/nip_handlers.rs:3464`) is the only barrier to the later ones. | ADR-2040, which already declares `activation_status: inactive`; its note of 2026-12-28 |
| Four admin rules that differ, and a hardcoded key in the search worker's template | Partly. The relay and auth rules and the search worker's static-only rule are as claimed. The pod worker is not "whitelist only": two of its routes also take `ADMIN_PUBKEYS`. The key is at `wrangler.toml:34`, not `:41`. | `nostr-bbs-rate-limit/src/admin_standing.rs:143-148`; `search-worker/src/auth.rs:77-82`, `src/lib.rs:996-998`; `pod-worker/src/lib.rs:1256-1263`, `:1614`, `:1693`, `src/pay_ledger.rs:1329`; `search-worker/wrangler.toml:34` | KF-81 (the template's key and ids), KF-82 (the rules) |
| The relay template's comment says the relay has no `ADMIN_PUBKEYS` reader | Confirmed | `relay-worker/wrangler.toml:49-52` against `src/user_admin.rs:906-909` and `src/auth.rs:187` | KF-83 |
| The relay template ships `RELAY_URL` blank, which refuses every NIP-42 AUTH | Confirmed, already recorded and deliberate: the relay fails closed and never takes its identity from the request. The template, `SETUP.md` and the deploy runbook say it must be set. | `relay-worker/wrangler.toml:101-110`; `relay_do/nip42.rs:226-228` | KF-29, already open; its line reference re-derived |
| A revoked device key keeps cached access for up to 60 seconds | Confirmed. Device keys ship off. ADR-2018 accepts the 60-second window for cohort and zone changes; no record accepts it for a device revocation. | `relay_do/read_cache.rs:41`; `relay_do/nip_handlers.rs:3880`, `:5479`; `auth-worker/src/devices.rs:501`; `DEVICE_KEYS_ENABLED = "false"` (`relay-worker/wrangler.toml:82`) | ADR-2018, note of 2026-12-28 |
| A member purge deletes by the member's own key only | Confirmed | `relay-worker/src/governance_evidence.rs:228`; `src/lib.rs:1492`; `src/user_admin.rs:414-447`; governance events that have taken effect are kept | KF-16, already open; note of 2026-12-28 |
| The kanban approval gate ships in `warn`, and a kanban decision never joins its case | Partly. `warn` is the shipped default. The second half is stale: fixed by `a094d35e` (2026-12-20), which is on `main`; the gate never depended on that projection. | `relay-worker/wrangler.toml:34`; `relay_do/kanban_gate.rs:202`; `nostr-bbs-core/src/kanban.rs:1071-1074`; test `kf37_kanban_decision_joins_the_request_case` | KF-36 (the default, unchanged); KF-37, where the fix is |
| The wallet accepts a chain shorter than the one it had | Confirmed | `nostr-bbs-client-core/src/wallet/mod.rs:426-461` | KF-84; ADR-2015 note |
| The wallet shows a fixed fee of about 250 sats | Partly. The constant is as claimed and is a hint, not a charge. The review's figure for a spend of many coins (1,500 sats or more) was not measured. | `nostr-bbs-forum-client/src/pages/wallet.rs:48`, `:652`; `sidestr-wallet` 0.5.4 `src/compose.rs:180` | KF-85; ADR-2015 note |
| A tip is not bound to the post's author | Confirmed | `nostr-bbs-client-core/src/wallet/chain.rs:532-551` | KF-86, fixed in source 2027-01-02; ADR-2015 note |
| No browser or deployed-worker end-to-end tests remain | Partly. Browser and local-worker tests were added by `944cd169`, `5f33954c`, `d6022a28` (2026-12-22) and `4a0e7ced` (2026-12-23); nothing runs against a deployed worker. | `.github/workflows/ci.yml`: jobs `browser-storage`, `pod-handler`, `composer-browser`, `worker-handlers` | Here only |

What is still true of the last row: every one of those jobs runs against workers and a browser started for the run, by
design (the scripts refuse any address but the local one), so nothing is tested against a deployed worker, and no test
walks a member through sign-in, posting and reading an encrypted zone in a browser.

Kit PR #277, open on 2026-12-28, shifts the search-worker lines cited in KF-81 and KF-82 and adds a zero `RELAY_DB`
binding to that template; whichever of the two changes merges second re-derives those two rows.

Two of the confirmed claims add to each other. With ADR-2040 inactive a removed member keeps the zone keys they were
granted, and with KF-16 open a purge leaves what their device keys signed.

The remedies in the rows this record points to are suggestions by the recorder. None is a decision, and this record
changes no code, configuration or test. Source traces do not certify a deployment: what any deployment sets for
`ADMIN_PUBKEYS`, `RELAY_URL`, `ZONE_ROTATION_ENABLED` or `KANBAN_APPROVAL_GATE` was not read.
