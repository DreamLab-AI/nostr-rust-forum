<div align="center">

# nostr-rust-forum

### A Rust community kit for Nostr messaging, access control and agent governance

[Start](#quick-start) · [Architecture](#architecture) · [Governance](#signed-governance) · [Interop](#interoperability-and-deployment-profiles) · [Status](#working-status) · [Setup](SETUP.md)

</div>

**Build a community where people and agents publish signed events under explicit access rules.** The kit supplies forum and retro browser clients, a relay, auth/pod/search/preview workers, shared libraries and operator tools. Branding, zones and deployment values belong in an operator configuration rather than a fork of the protocol implementation.

Use it for a layered community, team discussion, private messaging or a review surface for agent proposals. A signature identifies a key; roles and policy decide what that key may do. It does not by itself prove a human participated or that an approved action happened.

- **Keep discussions together.** Suggest related titles as people post, merge topics within a section and read replies in time order. Moderators can reverse a merge.
- **Pick up where you left off.** Per-reader markers highlight unseen threads in both the forum and retro BBS.
- **Connect a Stratum workspace.** Operators can enable BBS text sessions, voice with an animated capybara, node telemetry and delegated administration.

## Follow a case across services

A reviewer receives a request to remove a mistaken parent link in a knowledge graph. Open the case, check the exact proposal and sign the decision with an authorised key. Keep the case identifier. The relay can confirm receipt while the page still contains the old link. Look for the application record from [VisionClaw](https://github.com/DreamLab-AI/VisionClaw) before telling the author the edit landed.

**Upgrading to [beta.29](CHANGELOG.md).** The relay, auth and pod workers share the rules for suspended and silenced administrators. Deploy the three together and [check the relay indexes](docs/runbooks/applying-pending-relay-schema-changes.md). The four library crates move together too. An operator who only rebuilds the browser client leaves the worker rules unchanged.

## Quick start

Copy the example configuration and read the setup path before provisioning infrastructure:

```sh
git clone https://github.com/DreamLab-AI/nostr-rust-forum.git
cd nostr-rust-forum
cp forum.example.toml forum.toml
```

[`forum.example.toml`](forum.example.toml) describes the configuration sections. Choose the implemented `forum` deployment profile, then configure hostname, zones, cohorts and the relevant services. The `room` profile is a roadmap option, not a working alternative today.

For source development, install the Rust/WASM toolchain and Trunk, then build the client:

```sh
rustup target add wasm32-unknown-unknown
cargo install trunk
cd crates/nostr-bbs-forum-client
trunk serve
```

A local client still needs configured worker/relay endpoints for account and messaging operations. [SETUP.md](SETUP.md) covers Cloudflare resources, secrets, bindings, migrations, client builds and DNS. The workspace declares Rust 1.89, the highest minimum that a locked dependency declares; `nostr-bbs-ascii`, `nostr-bbs-poker` and `nostr-bbs-emoji-gen` need 1.85. CI checks that the locked tree builds with those versions, and does everything else with the current stable Rust (`rust-toolchain.toml`), so use that and the lock file when reproducing a release.

```sh
# From the repository root, with the required native dependencies available:
cargo build --workspace --locked
cargo test --workspace --locked
```

The standalone community is the first deployment path. Cross-repository runtime integration needs additional configuration and acceptance evidence.

## Architecture

```mermaid
flowchart TB
    CONFIG["Operator TOML and deployment bindings"] --> CLIENTS["Forum and retro browser clients"]
    CONFIG --> RELAY["Relay worker: admission, events, zones"]
    CLIENTS -->|"Nostr WebSocket and AUTH"| RELAY
    CLIENTS --> AUTH["Auth worker: identity, membership, governance REST"]
    CLIENTS --> POD["Pod worker: LDP and WAC"]
    CLIENTS --> SEARCH["Search worker"]
    CLIENTS --> PREVIEW["Preview worker"]
    RELAY --> CORE["Core protocol and governance types"]
    AUTH --> CORE
    POD --> CORE
    RELAY -.-> MESH["Mesh transport: configured peer routing"]
    RELAY --> DB["Durable Objects and D1"]
    POD --> R2["Worker-native pod storage"]
    CLIENTS -.->|"member-signed requests, when configured"| STRATUM["Stratum node: private member storage"]
```

Source ownership is divided across the [workspace manifests](Cargo.toml), [architecture guide](docs/architecture.md) and [baseline](docs/BASELINE-architecture.md). The core, configuration, mesh and operator tools are distinct from deployed clients/workers. A package release is not a complete community deployment.

### Zones and identity

See [member access and private sign-in](docs/forum-access.md) for invite delivery, grouped keys and recovery links.

Zones group channels by cohort policy. `public`, `locked` and `hidden` visibility control listing and reading; write permissions are configured separately. The relay enforces access, while clients render the corresponding tiles. TOML, worker bindings and injected browser configuration must agree; duplicated projections are a contract to check, not an automatic guarantee of consistency.

Passkeys, extension signers and configured keys offer different custody paths. NIP-42 authenticates a relay connection and NIP-98 binds an HTTP request. DID document helpers and pod integration have their own feature/licence boundaries. A portable public key does not grant cross-service permissions.

<details>
<summary><strong>Community capabilities and operator responsibilities</strong></summary>

- Forum topics, nested replies, chat, profiles, direct messages and a retro client share the event substrate.
- Zones and cohorts separate openly readable areas from restricted groups. Encryption and key distribution add a separate boundary to relay access control.
- Calendar projection can return full event detail, free/busy information or omission for a viewer. A projected/redacted representation is not the original signed event.
- Pod routes expose a Worker-compatible Solid tier. Private member storage is a Stratum node that the browser reaches directly with member-signed requests, when the operator sets `[stratum]` ([ADR-2045](docs/adr/ADR-2045-stratum-node-replaces-native-pod-tier.md), proposed, built). The former native pod tier was removed. The Worker cannot run git, and the pod browser's git panel stays hidden.
- Encrypted zones are searched on the member's device from sealed indexes ([ADR-2047](docs/adr/ADR-2047-sealed-per-zone-search-replaces-server-search-on-encrypted-zones.md)); the search worker answers admins only, and plaintext zones use relay NIP-50 text search. Preview fetching has its own network and SSRF policy.
- Optional poker, sidestr and governance tools need their corresponding services and configuration; compiling the workspace does not activate every feature.

Read [architecture](docs/architecture.md), [consumer surfaces](docs/consumer-surface-map.md), [security policy](SECURITY.md) and the operator setup before enabling a surface.

</details>

## Signed governance

An agent publishes a panel and request. A permitted reviewer inspects the case and signs a response. The mutation owner later reports whether the approved action was applied. These are distinct stages; a relay acknowledgement is not an application receipt.

```mermaid
sequenceDiagram
    participant A as Registered agent
    participant R as Relay and case projection
    participant C as Review client
    participant H as Authorised reviewer
    participant O as Mutation owner
    A->>R: 31400 panel and 31402 request
    R-->>C: Pending case and effective policy tier
    C-->>H: Context and decision surface
    H->>C: Review and sign response
    C->>R: 31403 signed response
    R-->>O: Accepted decision
    O->>O: Apply or refuse the requested change
    O->>R: Application receipt
```

| Kind | Name | Publisher | Purpose |
|------|------|-----------|---------|
| 31400 | PanelDefinition | Agent | Declare a control panel (schema, fields, actions) |
| 31401 | PanelState | Agent | Publish a current panel data snapshot |
| 31402 | ActionRequest | Agent | Request a human decision |
| 31403 | ActionResponse | Human | The signed decision (admin key, or a reviewer for a case delegated to them) |
| 31404 | PanelUpdate | Agent | Incremental state diff |
| 31405 | PanelRetired | Agent | Retire a control panel |

The operator's task-property declaration sets the escalation boundary; a request can tighten it. Role and delegation policy govern admission of a response. High/critical cases require the configured human-response path. A cryptographic event alone cannot establish who physically controlled a signing key.

See [ADR-2011](docs/adr/ADR-2011-operator-task-properties-set-the-escalation-boundary.md) and the governance flow diagrams in VisionFlow's estate corpus ([NF-06](https://github.com/DreamLab-AI/VisionFlow/blob/main/docs/diagrams/nostr-rust-forum/06-agent-control-surface-31400-31405.md); this repository's diagrams live there, see [`docs/diagrams/`](docs/diagrams/README.md)). The documented estate consumer is VisionClaw's ontology-review workflow; universal production use is not established. Application receipts belong to the system that performs the mutation.

## Interoperability and deployment profiles

**The NIP-17 and NIP-171 work, and the key rotation owed on removal, are on main, switched off.** The upgrade branch `feat/upgrade-phase-0-1` merged into main at `a80c572` (2026-11-16). Its NIP-17 overlay and inbox keys ship dormant behind `RECIPIENT_KEYS_ENABLED`, its NIP-171 zone key plane dormant behind `ZONE_GROUPS_ENABLED`, and the rotation debt of [ADR-2040](docs/adr/ADR-2040-removal-from-an-encrypted-zone-owes-a-key-rotation.md) dormant behind `ZONE_ROTATION_ENABLED` (`"false"` in the relay and auth worker templates). All three are off unless an operator sets them to `"true"`.

Standard event formats do not guarantee that any client can join every restricted community. Admission, channel dialect, encryption, key delivery and relay discovery must agree.

| Layer | Source position | Activation boundary |
|---|---|---|
| NIP-42 relay admission | Implemented; example worker selects `AUTH_MODE=nip42` | Configure the relay's own URL/aliases and membership policy |
| Mesh transport | Concrete transport and delegation validation exist | Peer configuration and a live cross-node run are separate evidence |
| NIP-17 overlay | Implemented on main under [ADR-2027](docs/adr/ADR-2027-nip17-overlay-for-nostr-chat-interop.md), flagged off | `RECIPIENT_KEYS_ENABLED` is off by default |
| NIP-171 zone key plane | Partly implemented on main behind a flag; design remains proposed in [ADR-2028](docs/adr/ADR-2028-zones-adopt-nip171-key-plane.md) | `ZONE_GROUPS_ENABLED` is off; pre-activation blockers remain |
| Zone key rotation on removal | Partly implemented on main under [ADR-2040](docs/adr/ADR-2040-removal-from-an-encrypted-zone-owes-a-key-rotation.md) (proposed); migration 0018 | `ZONE_ROTATION_ENABLED` is off; enable the relay worker, the auth worker and the client flag together |
| `room` profile | Configuration and roadmap described by [ADR-2029](docs/adr/ADR-2029-room-profile-deployment-type.md) | Channel-dialect implementation is not built |

The implemented `forum` profile uses the existing channel dialect. Consult [deployment profiles](docs/deployment-profiles.md) and [interop assessments](docs/interop/) for the transition and recovery constraints. A proposed interoperability layer is not a claim of a completed acceptance session with another app.

## Working status

**Checked 23 November 2026 against main `4a73a7a`; library versions updated 27 December 2026 for 1.0.0-beta.29; the private-storage, search and dormant-flag statements above were re-checked on 20 December 2026 against the worktree HEAD `3537801d` (not a full re-check of this page).** The
four published library crates (`nostr-bbs-core`, `-config`, `-mesh`, `-rate-limit`) are at **1.0.0-beta.29** on
crates.io, released together on 27 December. The newest kit tag is `v1.0.0-beta.29`; the workers and the
forum and BBS clients are not published and are built from source at a kit commit, and the other crates keep their own
manifest versions. The upgrade branch `feat/upgrade-phase-0-1` merged at `a80c572` (16 November); its NIP-17 overlay and
NIP-171 zone key plane ship switched off (see below).

Between 1.0.0-beta.20 and 1.0.0-beta.23, main added relay NIP-09 tombstones and a member deletion gate, incremental
deleter-scoped deletion sync in the client, per-identity zone keys, drafts and bookmarks, cold deep links that
report "not found" only after an authenticated relay answer and, in an encrypted zone, after the zone keys arrive, and
the gated cross-federation Stratum BBS text, capybara voice and graphical telemetry workspace (ADR-2046). The
[changelog](CHANGELOG.md) `[1.0.0-beta.21]` through `[1.0.0-beta.23]` sections list them with the rest of those releases, `[1.0.0-beta.24]`
lists breaking library changes, and `[1.0.0-beta.29]` the current release; open follow-ups are in
[known findings](docs/security/known-findings.md). The operator has exercised the encrypted-zone cold link live on a
deployment of `fd31193`; the rest of that work has not been re-verified live for this page. The [decision
ledger](docs/adr/README.md) records decisions, implementation and activation on independent axes.

## Where it sits in VisionFlow

[VisionFlow](https://github.com/DreamLab-AI/VisionFlow) owns the estate architecture. This kit owns communication and review surfaces; [DreamLab's website](https://github.com/DreamLab-AI/dreamlab-ai-website) consumes selected revisions and supplies its operator overlay. [Stratum](https://github.com/DreamLab-AI/stratum) runs agent workspaces; [VisionClaw](https://github.com/DreamLab-AI/VisionClaw) owns knowledge application and mutation paths. [solid-pod-rs](https://github.com/DreamLab-AI/solid-pod-rs) supplies foundation functionality with tier-specific consumption.

An event signed here does not establish every other service's state. The estate's compatibility and acceptance records describe those seams.

## Documentation, credit and licence

[Setup](SETUP.md) · [Architecture](docs/architecture.md) · [Decision ledger](docs/adr/README.md) · [Bulk import](docs/bulk-import/README.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

Application/worker code follows **AGPL-3.0-only**. `nostr-bbs-core` declares **MIT OR Apache-2.0** from its beta.18 relicense; its default-off `did` feature adds the Solid dependency and changes the combined dependency obligations. Inspect the actual feature graph and individual manifests rather than applying a blanket licence to every build. [LICENSE](LICENSE), [core documentation](crates/nostr-bbs-core/README.md) and [MAINTAINERS.md](MAINTAINERS.md) carry terms and attribution, including the Solid/JSS lineage of Melvin Carvalho's work.
