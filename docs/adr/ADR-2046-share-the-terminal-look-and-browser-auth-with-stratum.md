---
id: ADR-2046
title: Gated cross-federation Stratum BBS terminal, client-side voice, and graphical telemetry in the forum PWA
date: 2026-12-19
decision_status: accepted
implementation_status: complete
activation_status: staged
supersedes: []
superseded_by: []
verified_commit: "3f3441ae (origin/main base)"
owner: jjohare
review_trigger: any change to Stratum node.session_browser_origins, OSC 7701 verbs, or client-core stratum auth/session transport
repo: nostr-rust-forum
domain: BASELINE-architecture.md
evidence_class: source+test
acceptance_boundary: Native unit and integration tests across nostr-bbs-config, nostr-bbs-client-core, nostr-bbs-forum-client, and nostr-bbs-bbs-client establish config validation, forum-env projection, delegation gating (default_delegated_pubkeys, stratum-mesh cohort, revocation, and global toggle), VT100/Braille/OSC 7701 parsing, voice draft sanitisation and confirmation, and route round-trips; wasm32 builds establish both browser clients compile against stratum-node-core and stratum-animation 0.1.0-alpha.30. They do not establish live end-to-end WebSocket attach against upgraded physical Stratum hosts or real-device iOS/Android Web Speech behaviour; activation_status stays staged until physical Stratum nodes run alpha.30 with node.session_browser_origins enabled and a live mobile session is verified.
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
