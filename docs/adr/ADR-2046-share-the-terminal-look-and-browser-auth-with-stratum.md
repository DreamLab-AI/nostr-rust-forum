---
id: ADR-2046
title: Gated cross-federation Stratum BBS terminal, client-side voice, and graphical telemetry in the forum PWA
date: 2026-12-19
decision_status: accepted
implementation_status: complete
activation_status: staged
supersedes: []
superseded_by: []
verified_commit: "3537801d (worktree HEAD on fix/estate-audit-2026-12-20, three commits past 9b551c1d; read from source on 20 December 2026, nothing built or run). 3f3441ae was the base of the original verification"
owner: jjohare
review_trigger: any change to Stratum node.session_browser_origins, OSC 7701 verbs, or client-core stratum auth/session transport
repo: nostr-rust-forum
domain: BASELINE-architecture.md
evidence_class: source+test
acceptance_boundary: Native unit and integration tests across nostr-bbs-config, nostr-bbs-client-core, nostr-bbs-forum-client (including the delegated native panel's access and D30 window-strip state machines) and nostr-bbs-bbs-client establish config validation, forum-env projection, delegation gating (default_delegated_pubkeys, stratum-mesh cohort, revocation, and the global toggle in the browser that holds it), VT100/Braille/OSC 7701 parsing in the BBS, voice draft sanitisation and confirmation, route round-trips and the D30 window_list and window_switch client transitions against a synthetic socket; wasm32 builds establish both browser clients compile against stratum-node-core and stratum-animation 0.1.0-alpha.30. They do not establish live end-to-end WebSocket attach against upgraded physical Stratum hosts, any D30 runner or controller answering window_list (alpha.30 nodes ignore it), real-device iOS/Android Web Speech behaviour, or that the master toggle reaches members other than the admin's own browser; activation_status stays staged until physical Stratum nodes run alpha.30 with node.session_browser_origins enabled and a live mobile session is verified.
---

# ADR-2046 — Gated cross-federation Stratum BBS terminal, client-side voice, and graphical telemetry in the forum PWA

## Context

Stratum D28 defines browser-origin interactive workspace sessions (`node.session_browser_origins`, CORS on `POST /api/v1/sessions/attach`, and single-use origin-bound WebSocket tickets via `Sec-WebSocket-Protocol: stratum.attach.v1, stratum.ticket.<64-hex>`), client-side speech across the federated mesh, and untrusted display-only `OSC 7701` events (`pose`, `say`, `telemetry`). The forum PWA (`nostr-bbs-forum-client`) and retro BBS PWA (`nostr-bbs-bbs-client`) already hold member WebAuthn PRF / NIP-07 / NIP-98 signing and Stratum gate transport (`nostr-bbs-client-core::stratum`).

## Decision

1. **20 December amendment · Separate web and BBS surfaces.** Mount `StratumMeshWorkspace` at `#/stratum` in the retro BBS. The main forum mounts its own [native panel](../stratum-web-design.md) at `/stratum` for delegated members with explicit session targets. Its desktop and mobile links use the shared authorization decision. No extra launch flag is required. The web panel renders selectable text and drops OSC events. Voice, telemetry and canvas terminal decisions below apply to BBS only. Keep private storage, invitations and delegation administration there. Use the BBS palette, open on text, and leave telemetry empty until live data arrives. Check the current account against the latest successful whitelist lookup on both direct and menu navigation. Changing identity must tear down the session.
2. **Admin checkbox delegation with owner pubkeys enabled by default.** Admins control access via a per-user **Stratum Mesh** checkbox in Admin → Users (toggling the `stratum-mesh` whitelist cohort via the existing `POST /api/whitelist/update-cohorts` API, with `stratum-mesh:revoked` allowing explicit revocation of default-delegated accounts) and a **Cross-Federation Stratum Interface** preference (`stratum_federation_enabled`) in Admin → Settings. Operator pubkeys listed in `[stratum].default_delegated_pubkeys` are enabled by default and projected via `forum-env` into `STRATUM_DELEGATED_PUBKEYS`.
3. **Direct-to-node cross-federation mesh switcher.** `[stratum]` accepts `[[stratum.mesh_nodes]]` (projected via `forum-env` into `STRATUM_MESH_NODES`). Every attach request and WebSocket stream connects directly from the browser to the chosen Stratum node's gate; no forum worker proxies PTY bytes or transcripts. Switching nodes closes any open stream and clears unsent voice drafts.
4. **Pure-Rust `<canvas>` terminal with geometric Braille + `stratum-animation`.** `nostr-bbs-client-core::stratum::terminal` implements a pure-Rust VT/ANSI/CSI/OSC/DCS parser, cell grid, tmux passthrough unwrapper, `OSC 7701` extractor, and geometric 2×4 Braille dot renderer on `<canvas>`, paired with `stratum-animation` (`Scene::Voice`, `Scene::Federation`, `Scene::Terrain`) compiled directly to `wasm32-unknown-unknown`. Zero `inner_html`, zero inline scripts, no `xterm.js`.
5. **Browser voice with explicit confirmation.** Speech recognition and synthesis run on the client device behind explicit vendor-privacy opt-in, editable sanitised drafts (control chars and line breaks stripped), and separate Send and Enter actions. The BBS offers typed fallback. There is no working server speech adapter in this client.

## Consequences

- The BBS reads the settings preference from local storage. Do not rely on it for cross-device revocation. A Stratum node independently checks the signed request, origin, membership and slot assignment. A current browser session requires separate node-side withdrawal.
- The [web design review](../stratum-web-design.md) covers the future modern interface. Run `python3 scripts/tests/test_stratum_surfaces.py` alongside the Rust tests.

- Every Stratum node in the federated mesh (including slim VPS nodes without GPU speech sidecars) becomes voice-controllable and inspectable from one mobile PWA once the operator lists the forum origin in `node.session_browser_origins`.
- Pod-only `node.browser_origins` and FT78 stay intact on Stratum nodes that do not opt into browser sessions.
- No D1 migration or relay-worker redeploy is required for per-user admin checkbox delegation.

## Amendment, 20 December 2026

Dated note; the decision text above is unchanged except for the two in-place edits of 20 December that its commits
`8abebb11` and `d9587397` made to Decisions 1, 2 and 5, and which are recorded here rather than rewritten. The record is
read against `3537801d` (three commits past `9b551c1d`); nothing was built or run for this note. `decision_status`,
`implementation_status` and `activation_status` are unchanged.

- **The design is no longer one shared workspace in both clients.** The title ("... in the forum PWA") and the Context
  describe the original design. Decision 1 now says the canvas terminal, voice and telemetry are BBS-only
  (`StratumMeshWorkspace` at `#/stratum`, `crates/nostr-bbs-bbs-client/src/app.rs:395`), and that the main forum mounts its
  own native panel at `/stratum` (`crates/nostr-bbs-forum-client/src/app.rs:1113`, `workspace_panel/mod.rs`,
  `workspace_panel/browser.rs`). The panel renders selectable text and drops OSC events (`docs/stratum-web-design.md`).
  The `title` header field was not renamed, because record ids and titles stay; a reader should take it as the original
  scope.
- **Forum navigation.** The desktop and mobile links show only when the member is delegated and at least one mesh node is
  configured (`app.rs:1228-1235`; links at `:1361` and `:1492`). Delegation is decided in one place,
  `crates/nostr-bbs-client-core/src/stores/zone_access.rs:185-196`.
- **D30 window snapshots (`daff226c`).** After a session opens, the forum panel sends one `window_list` control and shows
  a window strip only from an authoritative non-empty reply; a switch asks for confirmation, freezes input, sends
  `window_switch` and waits for the matching `window_switched` marker before resuming
  (`workspace_panel/windows.rs`, wired in `workspace_panel/browser.rs:414-480`; design in `docs/stratum-web-design.md`,
  "Optional D30 window strip"). A legacy node that ignores the probe leaves the panel without tabs. The BBS has no window
  strip. Live acceptance needs a Stratum runner and controller that implement D30, which this repository does not show.
- **Corrected header fields.** `verified_commit` and `acceptance_boundary` now describe the delegated panel and the D30
  strip and name what the evidence still leaves out. `evidence_class` is unchanged.
- **Known limit, from the audit of 20 December.** The master toggle `stratum_federation_enabled` defaults to `true` and is
  read from `localStorage` (`zone_access.rs:221-235`); it is fetched from `/api/settings` only on the admin Settings page
  (`crates/nostr-bbs-forum-client/src/admin/settings.rs:268-285`). Switching it off therefore does not hide the
  interface from other members. Authority is not breached, because each node checks the signed request, origin and
  membership. The Consequences already say not to rely on the preference for revocation.
