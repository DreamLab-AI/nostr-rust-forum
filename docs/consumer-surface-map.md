# NRF → solid-pod-rs Consumer Surface Map

> **Dated banner, 20 December 2026.** Only the pin and the `git_panel.rs` row below were re-checked against
> the code on this date (worktree HEAD `3537801d`). The rest of the narrative dates from kit 1.0.0-beta.5
> (2026-07-18) and has not been re-verified. The native pod tier it mentions was removed by
> [ADR-2045](adr/ADR-2045-stratum-node-replaces-native-pod-tier.md); private member storage is now a Stratum node
> reached from the browser, which is not a `solid-pod-rs` consumer in this repository.

**Generated:** 2026-05-17 (1.0.0-beta.2 / git control panel + JSS #464 + native pod tier, since removed); pins refreshed 2026-07-18 for kit 1.0.0-beta.5; pin re-checked 2026-12-20
**Pin:** `solid-pod-rs` `0.5.0-alpha.27` from crates.io, a caret range rather than an exact pin (`Cargo.toml:211`, `default-features = false, features = ["core"]`; `Cargo.lock` resolves `0.5.0-alpha.27`). Superseded: `=0.5.0-alpha.4` (2026-07), git revs `4ac7670` alpha.14 / `8668792`
**Purpose:** Track every NRF call into `solid_pod_rs::*` so upstream Solid/JSS
parity bumps can be audited at a glance. Re-export shims are surfaces NRF
re-publishes verbatim per the ADR-076/078 absorption; internal uses are call
sites the kit consumes but does not re-export.

## Current consumer surface

| NRF file (crate / path) | solid-pod-rs symbol | Role |
| --- | --- | --- |
| `nostr-bbs-pod-worker/src/acl.rs:22` | `solid_pod_rs::wac::{method_to_mode, wac_allow_header, AccessMode, AclDocument}` | Re-export shim (public API). The kit-local `find_effective_acl` resolver (ADR-096) now probes the per-container sidecar `<dir>/.acl` at every walk-up level and sets `AclDocument::inherited` per level; `build_delegation_acl` emits a canonical owner-Control + agent-minus-Control merged doc that round-trips through this parser. |
| `nostr-bbs-pod-worker/src/acl.rs:45` | `solid_pod_rs::wac::evaluate_access` | Internal use (delegated call) |
| `nostr-bbs-pod-worker/src/acl.rs:181` (test) | `solid_pod_rs::wac::{mode_name, AclAuthorization, IdOrIds, IdRef}` | Internal use (unit tests only) |
| `nostr-bbs-pod-worker/src/webid.rs:12` | `solid_pod_rs::webid::{generate_webid_html, generate_webid_jsonld_string, validate_webid_jsonld}` | Re-export shim (public API). The legacy card is `generate_webid_html`; a new pod's card is `generate_webid_jsonld_string` |
| `nostr-bbs-core/src/pod_layout.rs` | `solid_pod_rs::webid::{Layout, webid_url_for, webid_jsonld_document_url, webid_legacy_document_url}` | The recorded per-pod WebID layout (`quota_usage.profile_layout`), shared by the pod and auth workers |
| `nostr-bbs-pod-worker/src/payments.rs:31` | `solid_pod_rs::payments::{balance_response, parse_txo_uri, pay_info, payment_required_body, pubkey_to_did, webledgers_discovery, ChainConfig, PayConfig, PaymentError, PaymentStore, TokenConfig, WebLedger}` | Re-export shim (public API) |
| `nostr-bbs-core/src/did.rs:13` | `solid_pod_rs::did_nostr_types` (aliased `upstream`) | Internal wrapper (kit adds adapters on top) |
| `nostr-bbs-forum-client/src/pages/{signup,pod_browser,settings}.rs` | `solid_pod_rs::webid::{webid_jsonld_url, webid_url_for, pod_git_clone_url}` | Internal URL builder use; avoids hand-rolled pod/WebID/git URL strings in user-facing WASM. The WebID shown is the one the pod worker reports for the pod's recorded layout |
| `nostr-bbs-forum-client/src/components/git_panel.rs` | `/_git/{pk}/*` REST API (solid-pod-rs-server, feature `git`) + `/.well-known/apps` (JSS #464) | Forum git control panel calls server-side endpoints; no direct `solid_pod_rs::` import (REST boundary). The pod browser mounts it only when its git probe (`pages/pod_browser.rs:577-607`, a GET of `<pod base>/HEAD`) answers `Available`; the pod base is the Workers pod (`:513`), which cannot run git (ADR-089) and answers 404 or 501, so the panel does not appear on a kit deployment. The native server tier that could serve `/_git/` was removed (ADR-2045); a Stratum node's gate takes no POST on pod routes |
| `nostr-bbs-pod-worker/src/provision.rs` (docs only) | mirrors `solid_pod_rs::provision::*` constants/paths | Documentation reference (no `use` line — kit re-implements equivalents) |

## Worker-local mirrors

The Cloudflare Worker target cannot link the native actix/tokio server surfaces,
so these routes intentionally mirror the upstream behavior with Worker-native
storage and response types:

| NRF surface | Upstream reference | Worker disposition |
| --- | --- | --- |
| `nostr-bbs-core::POD_CORS_HEADERS` | `solid-pod-rs-server` JSS-compatible CORS middleware | Mirrors method/header/expose envelope, including `DPoP`, `Updates-Via`, WAC, and payment headers |
| `nostr-bbs-pod-worker::json_error(401)` | JSS-compatible Solid auth challenge | Emits `WWW-Authenticate: DPoP realm="Solid", Bearer realm="Solid"` |
| `POST /.pods` | `solid-pod-rs-server` pod creation route | Authenticated alias that provisions `/pods/{pubkey}/` and returns `{ name, webId, podUri }` |
| LDP response headers | `Updates-Via: .../.notifications` | Emits resource sidecar notification discovery (`{resource}.notifications`) for the Worker webhook implementation |

## Staged Phase 1 consumer surface

The following stub module is wired in `nostr-bbs-pod-worker/src/lib.rs` behind
the `solid-pod-rs-phase1` cargo feature. It remains a Worker-portability marker
because the native upstream implementation is not directly linkable in
`wasm32-unknown-unknown`.

| NRF stub file | Anticipated solid-pod-rs symbol | Role on activation |
| --- | --- | --- |
| `nostr-bbs-pod-worker/src/export.rs` | `solid_pod_rs::export::PodExportBundle` (+ helpers) | Re-export shim (public API) for the time-chain JSON-LD export bundle |

> Note 2026-11-23: this table also listed `src/key_provisioning.rs` and `src/nip05_endpoint.rs`. Both shims were removed
> at closeout (2026-07-03): CF-native code already serves those paths (`provision.rs` and the pod worker's
> `/.well-known/nostr.json` handler), per the comment at `nostr-bbs-pod-worker/src/lib.rs:37-40`.

## Notes

- The `core` feature is the only feature enabled today; Phase 1 introduces three
  additional default-off features upstream (`provision-keys`, `nip05-endpoint`,
  `export-jsonld`). The kit groups them under one NRF-facing alias,
  `solid-pod-rs-phase1`, defined in `nostr-bbs-pod-worker/Cargo.toml`.
- No call sites in `nostr-bbs-auth-worker` use `solid_pod_rs::*` today. The NIP-05
  federation path lands there post-Phase-1 (see ADR-086).
