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
acceptance_boundary: Local Rust tests and isolated Chromium fixtures cover the two web clients. Activation requires the deployed session gate, approved speech providers, member authorization and physical mobile acceptance.
---

# ADR-2046 — Gated cross-federation Stratum BBS terminal, client-side voice, and graphical telemetry in the forum PWA

## Context

Stratum D28 defines browser-origin interactive workspace sessions (`node.session_browser_origins`, CORS on `POST /api/v1/sessions/attach`, and single-use origin-bound WebSocket tickets via `Sec-WebSocket-Protocol: stratum.attach.v1, stratum.ticket.<64-hex>`), client-side speech across the federated mesh, and untrusted display-only `OSC 7701` events (`pose`, `say`, `telemetry`). The forum PWA (`nostr-bbs-forum-client`) and retro BBS PWA (`nostr-bbs-bbs-client`) already hold member WebAuthn PRF / NIP-07 / NIP-98 signing and Stratum gate transport (`nostr-bbs-client-core::stratum`).

## Decision

1. **20 December amendment · Separate web and BBS surfaces.** Mount `StratumMeshWorkspace` at `#/stratum` in the retro BBS. The main forum mounts its own [native panel](../stratum-web-design.md) at `/stratum` for delegated members with explicit session targets. Its desktop and mobile links use the shared authorization decision. No extra launch flag is required. The web panel renders selectable text and drops OSC events. Telemetry and the canvas terminal apply to BBS only. Both clients share the optional speech adapter. Keep private storage, invitations and delegation administration there. Use the BBS palette, open on text, and leave telemetry empty until live data arrives. Check the current account against the latest successful whitelist lookup on both direct and menu navigation. Changing identity must tear down the session.
2. **Admin checkbox delegation with owner pubkeys enabled by default.** Admins control access via a per-user **Stratum Mesh** checkbox in Admin → Users (toggling the `stratum-mesh` whitelist cohort via the existing `POST /api/whitelist/update-cohorts` API, with `stratum-mesh:revoked` allowing explicit revocation of default-delegated accounts) and a **Cross-Federation Stratum Interface** preference (`stratum_federation_enabled`) in Admin → Settings. Operator pubkeys listed in `[stratum].default_delegated_pubkeys` are enabled by default and projected via `forum-env` into `STRATUM_DELEGATED_PUBKEYS`.
3. **Direct-to-node cross-federation mesh switcher.** `[stratum]` accepts `[[stratum.mesh_nodes]]` (projected via `forum-env` into `STRATUM_MESH_NODES`). Every attach request and WebSocket stream connects directly from the browser to the chosen Stratum node's gate; no forum worker proxies PTY bytes or transcripts. Switching nodes closes any open stream and clears unsent voice drafts.
4. **Pure-Rust `<canvas>` terminal with geometric Braille + `stratum-animation`.** `nostr-bbs-client-core::stratum::terminal` implements a pure-Rust VT/ANSI/CSI/OSC/DCS parser, cell grid, tmux passthrough unwrapper, `OSC 7701` extractor, and geometric 2×4 Braille dot renderer on `<canvas>`, paired with `stratum-animation` (`Scene::Voice`, `Scene::Federation`, `Scene::Terrain`) compiled directly to `wasm32-unknown-unknown`. Zero `inner_html`, zero inline scripts, no `xterm.js`.
5. **20 December amendment · Signed speech on the selected node.** For private speech, both shells consume an optional `voice: true` attachment hint and require a verified D30 private window before accepting speech gestures. A member must separately request recording, transcription and insertion. Each speech request uses the signed session origin. Selected output requires confirmation for Jarvis playback. Neither shell plays unsolicited speech or substitutes another provider. The main panel has no browser voice mode. The [interaction and release checks](../stratum-web-design.md#optional-session-voice) define the boundary.

6. **BBS browser voice remains a separate opt-in.** The BBS Voice tab remains usable on attached legacy and private nodes. It explains that browser vendors may process microphone audio and selected text. Consent is scoped to this view and attachment. Enabling browser voice cancels private work and exposes push-to-talk, an editable draft, explicit text insertion and initially muted read-aloud. Only an explicit selection and confirmation can invoke playback. A shared session may change windows externally, so the confirmation identifies that limitation. Private speech still requires its own verified D30 window. Neither failure nor OSC events activate another provider.

## Consequences

- The BBS reads the settings preference from local storage. Do not rely on it for cross-device revocation. A Stratum node independently checks the signed request, origin, membership and slot assignment. A current browser session requires separate node-side withdrawal.
- The [web design review](../stratum-web-design.md) covers the native forum interface. Run `python3 scripts/tests/test_stratum_surfaces.py` alongside the Rust tests.

- Listing the forum origin permits the browser handshake only. A deployment can provide text without private speech. Private speech additionally needs provider configuration, active member grants, consent and authorization on each request. A withdrawn grant can reject a call even after an attachment advertised voice.
- Pod-only `node.browser_origins` and FT78 stay intact on Stratum nodes that do not opt into browser sessions.
- No D1 migration or relay-worker redeploy is required for per-user admin checkbox delegation.
