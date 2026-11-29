# Architecture Overview

nostr-rust-forum deploys as a set of Cloudflare Workers backed by D1, KV, R2,
and Durable Objects, with a Leptos WASM client served as static assets.

## Request Lifecycle

```mermaid
sequenceDiagram
    participant B as Browser (WASM)
    participant A as auth-worker
    participant R as relay-worker
    participant P as pod-worker
    participant S as search-worker
    participant PV as preview-worker
    participant AG as Agent

    B->>A: WebAuthn register/login
    A-->>B: Session token + NIP-98 bearer
    B->>R: WebSocket (NIP-01 REQ/EVENT, NIP-45 COUNT, SECTION-STATS, TOPIC-PAGE)
    R-->>B: Subscribed events, counts, section stats, topic pages
    B->>P: PUT/GET pod resources
    P-->>B: LDP containers / ACL
    B->>S: Search query
    S-->>B: Ranked results
    B->>PV: Link URL
    PV-->>B: OG metadata / oEmbed

    Note over AG,R: Agent Control Surface Protocol
    AG->>R: kind 31400 PanelDefinition
    AG->>R: kind 31402 ActionRequest
    R-->>B: governance subscription push
    B->>R: kind 31403 ActionResponse (human-signed)
    R-->>AG: subscription on kind 31403
```

## Worker Responsibilities

| Worker | Bindings | Responsibilities |
|--------|----------|-----------------|
| `nostr-bbs-auth-worker` | D1, KV (SESSIONS, POD_META, ADMIN_KV), R2 | WebAuthn passkey registration and authentication, PRF-based Nostr key derivation, NIP-98 token issuance and verification, first-user-is-admin flow, pod provisioning, governance REST API (agent registry, broker cases/decisions, role management), rate limiting |
| `nostr-bbs-relay-worker` | D1, Durable Objects | NIP-01 WebSocket relay, event persistence, subscription management, hibernation-safe sessions, NIP-42 AUTH gate, whitelist/cohort enforcement, NIP-29 group access, Agent Control Surface event routing (kinds 31400-31405), agent registry gate, action request projection to broker_cases |
| `nostr-bbs-pod-worker` | KV (POD_META), R2 | Solid pod CRUD, LDP container management, WAC access control, JSON Patch, conditional requests (ETag/If-Match), per-user quotas, WebID profiles, HTTP 402 micropayments |
| `nostr-bbs-search-worker` | R2, KV (SEARCH_CONFIG) | Vector indexing in RVF binary format, in-memory cosine k-NN search, NIP-50 search protocol, rate limiting |
| `nostr-bbs-preview-worker` | KV (RATE_LIMIT) | URL metadata extraction, Open Graph and oEmbed parsing, SSRF protection (private IP rejection, redirect limits), response caching |

## Pod Storage Tiers

NRF operates two independent pod storage tiers. Users are assigned to one tier
at provisioning time; the pod browser auto-discovers which tiers are available
on mount.

```
Browser (WASM)
    │
    ├─── NIP-98 signed ──► CF Workers tier (pods.example.com)
    │                        nostr-bbs-pod-worker
    │                        Storage: R2 + KV
    │                        Git: No (returns 501 on /_git/*)
    │                        Provisioned: automatically at registration
    │
    └─── NIP-98 signed ──► Native tier (pods-native.example.com)
                             solid-pod-rs-server --features git
                             Storage: host filesystem
                             Git: Yes (/_git/<pubkey>/ smart HTTP)
                             /.well-known/apps: Yes (JSS #464)
                             Provisioned: admin action via auth-worker PSK
                             Transport: Cloudflare Tunnel (zero-config TLS)
```

### Trust bridge

Both tiers verify requests using NIP-98 Schnorr signatures over the user's
secp256k1 pubkey. The signature is self-contained — it covers the URL, HTTP
method, and optional body hash — so each tier verifies independently from the
same pubkey. No token exchange and no cross-tier session sharing is required.

### WebID-based tier routing

Each user's WebID document includes a `pod_base_url` field that encodes which
tier they are on:

| Tier | WebID URL | `pod_base_url` value |
|------|-----------|---------------------|
| CF Workers | `https://pods.example.com/{pubkey}/profile/card#me` | `https://pods.example.com` |
| Native | `https://pods-native.example.com/{pubkey}/profile/card#me` | `https://pods-native.example.com` |

Consumers that need to resolve a user's pod storage root (e.g. link-preview
worker, external Solid clients) dereference the WebID and read `pod_base_url`
rather than assuming a fixed hostname.

### Pod browser auto-probe

`pages/pod_browser.rs` mounts two independent `Effect::new` probes on
component load:

1. **CF probe** — always runs; calls `{CF_POD_URL}/{pubkey}/` and renders the
   standard pod card (LDP container listing, quota, WAC ACL editor).
2. **Native probe** — runs only when the `NATIVE_POD_URL` build-time env var
   is set and the authenticated user's cohort is in `[native_pod].allowlist_cohorts`;
   calls `{NATIVE_POD_URL}/{pubkey}/` and renders a second pod card with a git
   badge, `git clone` URL, and `AppManifestPanel` (JSS #464 app index).

Each probe fails independently; a network error or 404 on one does not suppress
the other. On CF-only deployments where `NATIVE_POD_URL` is unset, the native
probe is never scheduled.

### Cloudflare Tunnel

The native `solid-pod-rs-server` instance runs on a host you control and is
exposed via a Cloudflare Tunnel at `pods-native.example.com`. The tunnel
terminates TLS at the Cloudflare edge and forwards plaintext to the container on
an internal port — no public inbound port is opened on the host, and no TLS
certificate management is required on the operator side.

### Admin provisioning

Native pods are provisioned on demand by an administrator. The provisioning
path is:

```
Admin UI  →  POST /api/native-pod/provision  →  auth-worker
                                                  │ X-Pod-Admin-Key (PSK)
                                                  ↓
                                         POST /_admin/provision/{pubkey}
                                              (native server)
                                                  │
                                         mkdir + .acl + git init -b main
```

The pre-shared key (`X-Pod-Admin-Key`) is stored in `ADMIN_KV` and never
returned to clients. See ADR-093 for the full decision record and PSK
rotation procedure.

## Data Flow

```mermaid
graph TD
    subgraph "Cloudflare Edge"
        AW["auth-worker"]
        RW["relay-worker"]
        PW["pod-worker"]
        SW["search-worker"]
        PRW["preview-worker"]
    end

    subgraph "Storage"
        D1A["D1: auth<br/>(webauthn_credentials,<br/>challenges,<br/>agent_registry,<br/>broker_cases,<br/>broker_decisions,<br/>broker_roles)"]
        D1R["D1: relay<br/>(events, whitelist,<br/>agent_registry,<br/>broker_cases,<br/>broker_decisions,<br/>broker_roles)"]
        KV["KV: sessions,<br/>pod_meta, rate_limit,<br/>search_config,<br/>admin_kv"]
        R2P["R2: pods"]
        R2V["R2: vectors"]
        DO["Durable Objects:<br/>relay sessions"]
    end

    AW --> D1A
    AW --> KV
    AW --> R2P
    RW --> D1R
    RW --> DO
    PW --> KV
    PW --> R2P
    SW --> R2V
    SW --> KV
    PRW --> KV

    CLIENT["WASM Client"] --> AW
    CLIENT --> RW
    CLIENT --> PW
    CLIENT --> SW
    CLIENT --> PRW
    AGENT["External Agent"] -->|"kind 31400-31405<br/>(NIP-98 signed)"| RW
    RW -->|"kind 31403<br/>responses"| AGENT
```

## Library Crates

| Crate | Purpose |
|-------|---------|
| `nostr-bbs-core` | Nostr protocol primitives shared by all workers and the client. Event creation, signing, validation, filter matching, NIP-44 encryption, NIP-98 HTTP auth, bech32 encoding, WASM bridge. **Includes `governance` module**: Agent Control Surface types (kinds 31400-31405), `BrokerCase` aggregate root with `DecisionOrchestrator`, `RegisteredAgent`, tag-extraction helpers. |
| `nostr-bbs-config` | Operator configuration schema. Zone definitions, deployment topology, branding overlay points. Consumed by `forum-config/` packages. |
| `nostr-bbs-mesh` | **Scaffold only** (ADR-073 — upstream/historical kit record, not filed in `docs/adr/`; deferred). Defines the `MeshTransport` trait and `PeerSession` state for a future NIP-42-gated relay federation. No concrete transport, peer discovery, or IS-Envelope routing exists in code, and the crate is **not** a dependency of `nostr-bbs-relay-worker`. Standalone is the supported deployment mode. |
| `nostr-bbs-setup-skill` | Provider-abstracted AI configurator. Guides operators through initial deployment setup with LLM backend independence. |
| `nostr-bbs-rate-limit` | Shared application-layer rate limiting via Cloudflare KV, consumed by all workers. |

## NIP Coverage by Worker

| NIP | auth | relay | pod | search | preview | core | client |
|-----|------|-------|-----|--------|---------|------|--------|
| 01  |      | X     |     |        |         | X    | X      |
| 07  |      |       |     |        |         |      | X      |
| 09  |      | X     |     |        |         | X    | X      |
| 11  |      | X     |     |        |         |      |        |
| 16  |      | X     |     |        |         |      |        |
| 29  |      | X     |     |        |         | X    |        |
| 33  |      | X     |     |        |         | X    |        |
| 40  |      | X     |     |        |         | X    |        |
| 42  |      | X     |     |        |         |      | X      |
| 44  |      |       |     |        |         | X    |        |
| 45  |      | X     |     |        |         |      |        |
| 50  |      |       |     | X      |         |      |        |
| 52  |      |       |     |        |         | X    |        |
| 56  |      | X     |     |        |         |      |        |
| 59  |      | X     |     |        |         | X    |        |
| 65  |      | X     |     |        |         |      |        |
| 98  | X    | X     | X   | X      |         | X    |        |
| app:31400-31405 | X | X |  |     |         | X    | X      |

**Note:** Kinds 31400-31405 (Agent Control Surface Protocol) are application-specific
parameterized replaceable events. The auth-worker exposes REST endpoints for the
governance tables; the relay-worker validates agent events at ingress and projects
action requests to D1; the core crate defines the domain model; the client renders
panels and signs action responses.

**Note (NIP-56/65/90):** NIP-56 reports (kind-1984) are relay-enforced: below TL1
the relay refuses them, and an accepted report is projected into the `reports`
table for the moderation queue and auto-hide (`relay_do/nip_handlers.rs`,
`moderation.rs`). NIP-65 relay lists (kind-10002) are stored as replaceable events
with no NIP-65-specific validation. NIP-90 (data vending machines) is not
implemented: the `nip90` module was removed in the R4 sweep, no DVM kind gets
special handling (such events meet the same write gates as any other kind), and
neither NIP-11 nor `/health` advertises 90 (`relay-worker/src/nip11.rs:209-211`,
`lib.rs:299-301`; corrected 2026-11-23, this note previously said all three were
validated at ingress). **NIP-59 gift wrap (kind-1059)** carries the only direct-message
transport: the relay-worker enforces a recipient-whitelist admission gate on
kind-1059 events (see `relay-worker/src/relay_do/nip_handlers.rs`). There is no
NIP-17 kind-14 inbox routing — only the NIP-59 gift-wrap envelope.

## Authentication Flow

1. Client initiates WebAuthn registration with `auth-worker`
2. `auth-worker` stores credentials in D1, derives Nostr keypair via PRF
3. Client receives session token (KV-backed) and NIP-98 bearer
4. All subsequent worker requests include the NIP-98 bearer for verification
5. `relay-worker` forwards the WebSocket upgrade to its Durable Object without authenticating it (`relay-worker/src/lib.rs:231`);
   the socket is authenticated afterwards by NIP-42: the DO issues a challenge and verifies the client's kind-22242 AUTH event
   (`relay_do/nip42.rs:179`, `nip_handlers.rs:2124`). NIP-98 is used on the HTTP admin routes
6. `pod-worker` validates NIP-98 on every LDP request, enforces WAC ACL

## Zone Enforcement

The relay worker enforces the config-driven zone access model (deny-by-default):

1. Zone definitions are read from the `ZONE_CONFIG` env var — a JSON array of
   `nostr_bbs_config::schema::Zone` (`relay_do/zone_config.rs`)
2. The user's `whitelist.cohorts` JSON array determines which zones they can read
   (`required_cohorts`) and write (`write_cohorts ?? required_cohorts`); admins bypass
3. REQ results are zone-filtered per event: kind-40 definitions are withheld for
   `hidden` zones, kind-42 content is withheld from non-members of `locked`/`hidden` zones
4. EVENT submissions are rejected if the user lacks write access to the target zone
5. Unauthenticated readers are limited to `public` zones
6. A REQ that began before the socket's AUTH was accepted is answered with the anonymous view and still ends in an EOSE; the
   forum client therefore treats an EOSE as an authenticated answer only after the relay's `OK true` for its AUTH (ADR-2034).
   Each socket may hold 20 subscriptions; a REQ reusing a held id replaces it and is not counted (`relay_do/nip_handlers.rs:52`).

## Deletion (NIP-09)

A kind-5 is stored, broadcast and then processed (`relay_do/nip_handlers.rs:3510`). Below TL3 it is accepted only if every `e`
target is the signer's own stored event, a gift wrap addressed to one of their recipient keys, or an id they already deleted;
admins and TL3+ may delete anyone's events, and their kind-5 naming a sealed original also deletes the envelope. The relay
records tombstones in D1 (`deleted_events`, `deleted_addresses`) so a deleted event cannot be published again, from a kind-5 and
from the report-delete, ADR-2017 purge and user-purge routes; they are never served to clients. Clients fold every `e` tag of a kind-5
they receive into per-deleter tombstones and fetch kind-5s incrementally from a stored marker. Decision and gaps: ADR-2033;
operator note: `runbooks/relay-deletion-and-tombstones.md`.

## Section topic list loading

A section page (forum `pages/section.rs`, BBS `views/thread.rs`, shared logic in client-core `topics::board`,
`topics::section_stats` and `stores::channels`) asks for three things together and freezes its order once
([ADR-2038](adr/ADR-2038-one-request-returns-a-section-s-topic-stats.md); requirements in
[`prd/prd-section-topic-lists.md`](prd/prd-section-topic-lists.md)).

```mermaid
sequenceDiagram
    participant C as Client (forum or BBS)
    participant N as relay-worker NIP-11 (HTTP)
    participant R as relay-worker DO
    participant D as D1 (events, event_tags)

    C->>N: GET / (Accept: application/nostr+json), once per session
    N-->>C: nostr_bbs.section_stats {verb, version 1}
    Note over C,R: in a gated zone the three go out after AUTH OK
    C->>R: REQ history window (e-tag channel, limit 100)
    C->>R: REQ root list (t-tag topic, e-tag channel)
    C->>R: SECTION-STATS {channel}
    R->>R: admission = channel_read_decision_for(42) on cached_channel_zone (pin first)
    alt refused, or no such section
        R-->>C: CLOSED auth-required / restricted (never an empty list)
    else admitted, memo older than 30 s, no computation running for this section
        R->>D: roots (index idx_events_topic_root_channel, migration 0017)
        R->>D: one statement per 100 topics: activity and counts, every walk capped by rows visited
        D-->>R: rows
        R-->>C: SECTION-STATS {topics in board order, truncated}
    else admitted, the same section being computed
        R-->>C: SECTION-STATS (the one computation's answer, shared)
    else admitted, memo fresh
        R-->>C: SECTION-STATS (memoised payload)
    end
    R-->>C: EOSE window, EOSE root list
    Note over C: paint when all three settle, or 1.5 s
    Note over C: fold stats with max, freeze when all three settle, or 20 s
    C->>R: per-topic REQ + COUNT only for figures the answer lacks
    Note over C: frozen: rows never move, "↻ N updated" offers a re-sort
```

Against a relay without the NIP-11 block, or on any refusal, `NOTICE` or 8 s timeout, the section stats count as failed
and the page freezes on the window and the root list, with the per-topic pump filling every figure (the PR #130 behaviour).

`TOPIC-PAGE` in the request lifecycle above is answered the same way for one topic's page; see the next section.

## Thread pages

Built and on main (`f732599`, with the client-core retirement at `47dd6b2`), not deployed and not yet observed in a browser ([ADR-2039](adr/ADR-2039-a-thread-opens-on-numbered-pages-addressed-by-the-relay.md), including its Departures from the design; requirements and test pointers in [`prd/prd-thread-pages.md`](prd/prd-thread-pages.md)). A thread page (forum `pages/thread.rs`, BBS `views/thread.rs`) shows one numbered page of 25 posts, the topic root being post #1. The relay says which posts are on the page; the shared client-core logic (`topics::pages`, `stores::channels::topic_pages`, `stores::topic_read`) fetches them with one REQ and paints once. The relay side is `relay_do/topic_page.rs`, with the tag readers in `post_rules.rs` and the single flight in `single_flight.rs`, both shared with SECTION-STATS.

```mermaid
sequenceDiagram
    participant C as Client (forum or BBS)
    participant N as relay-worker NIP-11 (HTTP)
    participant R as relay-worker DO
    participant D as D1 (events, event_tags)

    C->>N: GET / (Accept: application/nostr+json), once per session
    N-->>C: nostr_bbs.topic_page {verb, version 1, per_page 25, walk_cap 30000, memo_secs 30}
    Note over C: selector = focus link, else page in the address, else read mark, else last page
    Note over C,R: in a gated zone the request goes out after AUTH OK
    C->>R: TOPIC-PAGE {channel, root, one selector}
    R->>R: admission = channel_read_decision_for(42) on cached_channel_zone (pin first)
    alt refused, no such channel, or root not in this channel
        R-->>C: CLOSED auth-required / restricted (one text per reader, never an empty page)
    else admitted, topic index memoised (30 s, kept current by writes)
        R-->>C: TOPIC-PAGE {posts, edits, total, pages, page, focus, first_unread, last}
    else admitted, no memo
        R->>D: resolve root and its keys (stored id, sealed original, envelope)
        R->>D: per key, probe then walk the e-tag index for kind 42 rows naming the channel (tags up to 16 KiB per row)
        D-->>R: id, created_at, pubkey, tags; the counting rule is applied in Rust
        alt over 30,000 posts, 120,000 index rows visited, or 12 MiB of tags
            R-->>C: CLOSED too-large
        else within the bounds
            R-->>C: TOPIC-PAGE {posts, edits, total, pages, page, focus, first_unread, last}
        end
    end
    C->>R: REQ page body (ids of posts, edits, quotes; kinds 5, 7, 42, 1111 by e-tag of page ids and sealed originals)
    R-->>C: EVENT for each (gated per event as any REQ), then EOSE
    Note over C: decrypt, fold edits, reactions and deletions
    Note over C: paint once when all of it is in, then scroll once to the linked post or the first unread one
    Note over C: mark read up to the newest post on this page
    Note over C: no frame, a stale NOTICE, too-large or 8 s without an answer: newest 25 posts as one page, no pager
```

A page holds posts by one rule on both sides: the topic root is post #1, then the kind-42 events filed in the topic's channel whose first `reply`-marked `e` tag names the root (or a sealed root's other id), excluding edits and expired events, ordered by `(created_at, id)`. A deletion moves later posts up by one; links by post id are resolved on every request. The root is not a card: the view renders it and the page lists the other posts, so page 1 has up to 24 cards. On the last page with room a live reply is appended; elsewhere an "N new replies" marker counts it. Addresses are `?page=N`, `?focus=<id>` and `#post-<id>` in the forum and `…/t/<root>?page=N` and `…/t/<root>/p/<post>` in the BBS hash. Pictures, link previews, deleted and locked cards have fixed heights so that the page does not change height after paint; that is a design property and has been measured only in a static harness for the forum's pictures and previews (#144), not in the compiled app or a phone. In the forum, on touch screens, a swipe on a post copies its link (right) or toggles the topic subscription (left). The old landing and whole-thread loading code is gone from the views and from client-core (#153); `THREAD_WINDOW` remains in `stores/channels.rs`.

## Agent Control Surface Protocol

The forum acts as a universal human-in-the-loop (HITL) control plane. Agents
publish interactive panels via nostr events; humans respond with signed decisions.

### Governance Event Flow

```mermaid
sequenceDiagram
    participant Agent
    participant Relay as relay-worker DO
    participant D1 as D1 (governance tables)
    participant Client as forum-client
    participant Human

    Agent->>Relay: EVENT kind 31400 (PanelDefinition)
    Relay->>Relay: validate agent in agent_registry
    Relay->>D1: store event
    Relay-->>Client: subscription push
    Client->>Client: PanelRegistry.ingest_event()

    Agent->>Relay: EVENT kind 31402 (ActionRequest)
    Relay->>Relay: validate agent in agent_registry
    Relay->>D1: store event + project to broker_cases
    Relay-->>Client: subscription push
    Client->>Client: PanelRegistry adds ActionEntry
    Client-->>Human: render decision UI (approve/reject)

    Human->>Client: clicks Approve
    Client->>Client: sign kind 31403 ActionResponse
    Client->>Relay: EVENT kind 31403
    Relay->>Relay: admin-only gate (governance_response_blocked)
    Relay->>D1: store event + project to broker_decisions,<br/>update broker_cases state
    Relay-->>Agent: subscription push on kind 31403
```

### D1 Governance Schema

```mermaid
erDiagram
    agent_registry {
        TEXT pubkey PK
        TEXT name
        TEXT description
        TEXT registered_by
        INTEGER registered_at
        INTEGER rate_limit_per_min
        INTEGER active
    }

    broker_cases {
        TEXT id PK
        TEXT category
        TEXT subject_kind
        TEXT subject_id
        TEXT title
        TEXT summary
        TEXT state
        INTEGER priority
        TEXT from_share_state
        TEXT to_share_state
        TEXT created_by
        TEXT assigned_to
        TEXT nostr_event_id
        INTEGER created_at
        INTEGER updated_at
    }

    broker_decisions {
        TEXT decision_id PK
        TEXT case_id FK
        TEXT outcome
        TEXT outcome_detail
        TEXT broker_pubkey
        TEXT reasoning
        TEXT prior_decision_id
        INTEGER decided_at
    }

    broker_roles {
        TEXT pubkey PK
        TEXT role PK
        TEXT granted_by
        INTEGER granted_at
    }

    broker_cases ||--o{ broker_decisions : "has decisions"
    broker_roles }o--|| broker_cases : "brokers act on"
    agent_registry ||--o{ broker_cases : "agents create"
```

### Broker Case Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Open: case created
    Open --> UnderReview: broker claims
    UnderReview --> Open: broker releases
    UnderReview --> Decided: approve / reject / amend
    UnderReview --> Delegated: delegate to another broker
    UnderReview --> Promoted: promote to pattern
    UnderReview --> Precedent: establish precedent
    Open --> Closed: admin closes
    UnderReview --> Closed: admin closes
    Decided --> [*]
    Delegated --> [*]
    Promoted --> [*]
    Precedent --> [*]
    Closed --> [*]
```

### Trust & Gating

| Actor | Permissions | Gate |
|-------|------------|------|
| Agent (registered) | Publish PanelDefinition, PanelState, ActionRequest, PanelUpdate, PanelRetired | `agent_registry` D1 table (admin-approved) |
| Agent (unregistered) | None | Rejected at relay ingress |
| Human (admin) | Publish kind-31403 ActionResponses | `governance_response_blocked` admin-only gate at relay ingress |
| Human (broker role) | Read cases/roles via the governance REST API | `broker_roles` D1 table (REST surface only — not consulted at relay ingress) |
| Human (member) | View panels | Standard forum membership |
| Admin | Register/deregister agents, grant broker roles | `whitelist.is_admin` |

### Forum Client Components

The governance dashboard at `/governance` uses these components:

| Component | Source | Purpose |
|-----------|--------|---------|
| `GovernancePage` | `pages/governance.rs` | Top-level dashboard: stats, pending actions, panel grid |
| `PanelCard` | `pages/governance.rs` | Renders a panel definition: title, schema badge, fields, action buttons |
| `ActionRow` | `pages/governance.rs` | Renders an action request: priority badge, reasoning, approve/reject buttons |
| `PanelRegistry` | `stores/panel_registry.rs` | Reactive store: ingests panel kinds 31400/31401/31402/31404/31405, maintains panel + action state |

### Governance REST API (auth-worker)

Nine NIP-98-gated endpoints for programmatic access to governance data:

| Method | Path | Gate | Purpose |
|--------|------|------|---------|
| GET | `/api/governance/agents` | any authenticated | List registered agents |
| POST | `/api/governance/agents/provision` | admin | Atomic `whitelist` + `agent_registry` provisioning in one D1 `batch()` (ADR-097) |
| POST | `/api/governance/agents/register` | admin | Register an agent pubkey |
| POST | `/api/governance/agents/revoke` | admin | Deactivate an agent |
| GET | `/api/governance/cases` | any authenticated | List broker cases (optional `?state=` filter) |
| GET | `/api/governance/cases/:id` | any authenticated | Get a single broker case with details |
| POST | `/api/governance/roles/grant` | admin | Grant a broker role to a pubkey |
| POST | `/api/governance/roles/revoke` | admin | Revoke a broker role from a pubkey |
| GET | `/api/governance/roles` | any authenticated | List all broker role assignments |

All endpoints validate the `Authorization: Nostr <base64>` header via
`nostr_bbs_core::nip98` with D1-backed replay protection.

## Upstream Kit Surfaces (2026-06-11)

Four cross-stack surfaces landed in the June 2026 upstream-kit wave. Each is
consumed downstream by the operator overlay and any embedding agent platform.

### Atomic agent provisioning (ADR-097)

`POST /api/governance/agents/provision` (auth-worker, NIP-98 admin) replaces the
prior four-call seed sequence (key gen → `/api/whitelist/add` → `/register` →
client publishes kind-0/NIP-65) with a single admin operation that performs the
two **admin-side** writes atomically:

```
POST /api/governance/agents/provision        (NIP-98 admin)
{ "pubkey": "<64-hex>", "name": "scribe-bot",
  "cohorts": ["ai-agents","members"], "rate_limit_per_min": 60 }
→ 200 { "pubkey": "<64-hex>", "cohorts": [...], "registered": true }
```

Because `whitelist` and `agent_registry` co-reside in the `nostr-bbs-relay` D1
(reached via the auth-worker's `RELAY_DB` binding), the two upserts issue as one
`db.batch(...)` — all-or-nothing, idempotent on `pubkey`. Key material (often an
ADR-094 subkey) and the agent's own signed kind-0/NIP-65 stay client-side.

### Per-container ACL delegation (ADR-096)

The pod-worker resolver `find_effective_acl` now probes the per-container sidecar
`<dir>/.acl` at every walk-up level (own resource sidecar `inherited=false`,
every ancestor `inherited=true`), fixing the previously-unreachable container ACL
and closing a latent `accessTo`-leak. Delegation is a first-class PUT:

```
PUT /pods/<owner>/<container>/.acl        (NIP-98; acl:Control on parent required)
Content-Type: application/json
{ "@delegation": { "agent": "did:nostr:<hex>",
                   "modes": ["acl:Read", "acl:Write"] } }
```

`build_delegation_acl` emits the canonical merged doc: the `#owner` grant always
re-asserts `Read+Write+Control` (the owner can never be locked out, even for an
empty `modes`), and the `#delegate` grant is the requested modes **minus
`acl:Control`** (delegation never confers Control). Non-`@delegation` bodies fall
through to the existing raw-JSON-LD PUT path. The flat-sidecar workaround is
retired; both forms remain reachable so migration is non-breaking.

### Deterministic subkey derivation (ADR-094)

`nostr-bbs-core` exposes `derive_subkey(root: &SecretKey, tag: &str) ->
Result<SecretKey, KeyError>` = HMAC-SHA-256(`root.secret_bytes_32`, utf8(`tag`))
mapped through the validating secp256k1 scalar constructor, with a wasm bridge
(`derive_subkey_js`). It is byte-for-byte identical to agentbox's JS mirror
derivation, pinned by a known-answer vector (root `0x01`×32 + tag
`agentbox-mirror-v1` → `2d07f2ce93d0361687fdd81d2690082b5d6c35b93e3ece2d44bcf115ef8f695d`).
Rotation is by tag suffix. It provides domain separation, **not** compromise
isolation (subkeys are recoverable from the root) — for revocable delegation use
NIP-26. This is distinct from `derive_from_prf` (HKDF, WebAuthn-PRF path), which
is kept separate.

### Recovery & device-onboarding sheet (ADR-095)

The forum-client `RecoverySheet` Leptos component renders a 100% client-side,
print-optimised one-page sheet at signup: nsec/npub/relay QR codes (generated
in-WASM via a pure-Rust QR crate, bech32 via the existing NIP-19 path), metadata,
restore steps, and an optional relay "sweep" block. Save-as-PDF via
`window.print()`. The nsec never leaves WASM or touches the network. It is
additive to `NsecBackup` and gated by an insist-with-override exit control. The
target mobile client is 0xchat (NIP-17 DMs, NIP-28 channels, NIP-42 AUTH);
ncryptsec/NIP-49 is deferred until core exposes a NIP-49 surface.

### Magic-link onboarding, gated device keys, NIP-59 admission (ADR-098/099)

**ADR-098 — `/connect` magic-link onboarding** (`forum-client/src/pages/connect.rs`):
an operator-issued single-use link lands a new member on the `/connect` route,
which performs client-side key generation and first-publish without exposing the
admin seed sequence to the invitee. The nsec is minted in-WASM and never leaves
the browser.

**ADR-099 — gated revocable device keys** (`auth-worker/src/devices.rs`): a
member may tear off per-device subkeys (ADR-094 derivation) so a lost device can
be revoked without rotating the root identity. The feature is gated behind
`DEVICE_KEYS_ENABLED` (exact string `"true"`, default off) and must be set on the
auth-worker, the relay-worker, and the client's `window.__ENV__` together;
phase-2 multi-device DMs are deferred.

**NIP-59 recipient-admission rule** (`relay-worker/src/relay_do/nip_handlers.rs`):
the relay admits a kind-1059 gift wrap only when its `#p` recipient tag resolves
to a whitelisted member, so DM transport cannot be used as an unsolicited-mail
vector. This is the gift-wrap envelope only — there is no NIP-17 kind-14 inbox
routing.
