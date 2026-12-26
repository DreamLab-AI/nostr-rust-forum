# Setup Guide

This guide walks through deploying nostr-rust-forum on Cloudflare Workers with a static Leptos WASM frontend.

## Prerequisites

1. **Rust** (stable) with `wasm32-unknown-unknown` target:
   ```bash
   rustup target add wasm32-unknown-unknown
   ```

2. **Trunk** (for building the Leptos WASM client):
   ```bash
   cargo install trunk
   ```

3. **wrangler** (Cloudflare Workers CLI):
   ```bash
   npm i -g wrangler
   wrangler login
   ```

4. **worker-build** (for Rust Workers). Pin 0.8.4: 0.8.5 passes
   `--force-enable-abort-handler` to wasm-bindgen and fails with
   `error: failed to generate catch wrappers` against these worker crates
   (abort-recovery is a tracked follow-up; 0.8.4 is the last release without
   the abort-handler codegen):
   ```bash
   cargo install worker-build --version 0.8.4 --locked
   ```

## 0. Choose a deployment profile (proposed, ADR-2029)

Before creating any Cloudflare resource, decide which of the two profiles this
deployment is. The choice cannot be changed after the first post, because the
channel kind is inside every signed event id.

| | `forum` (default) | `room` |
|---|---|---|
| Channels | NIP-28, nested threads, encrypted zones | Anagram rooms (kind 34550 + kind 9), flat chat with quotes, world-readable, mirrored by nostr.chat to public relays |
| Readable from nostr.chat / Anagram / Iris | No | Yes |
| Private spaces | Encrypted zones (ADR-2016) | NIP-171 epoch groups (ADR-2028) |
| DMs | NIP-17 on this relay | NIP-17 with the ADR-2027 overlay |

Set it once in `forum.toml`:

```toml
[deployment]
profile = "forum"   # or "room"
```

Read [docs/deployment-profiles.md](docs/deployment-profiles.md) for the full
comparison, the three diagrams and the decision tree. The profile is projected
to the relay as `CHANNEL_DIALECT`; the relay publishes it in its NIP-11
document and pins it in its database on first write, and the single client
build reads it from the relay at runtime. Until ADR-2029 is accepted and
implemented, only `forum` deploys; `room` is documented ahead of the code so
that the decision can be judged by what an operator would read.

## 1. Cloudflare Account Setup

Create the following resources in your Cloudflare account:

### D1 Databases

```bash
wrangler d1 create nostr-bbs-auth
wrangler d1 create nostr-bbs-relay
```

Initialize the auth database schema:

```sql
-- Run via: wrangler d1 execute nostr-bbs-auth --command "..."
CREATE TABLE IF NOT EXISTS webauthn_credentials (
    pubkey TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    public_key TEXT NOT NULL,
    counter INTEGER DEFAULT 0,
    prf_salt TEXT,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (pubkey)
);

CREATE TABLE IF NOT EXISTS challenges (
    pubkey TEXT NOT NULL,
    challenge TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_challenges_created ON challenges(created_at);
```

Initialize the relay database schema:

The relay database schema is checked in as a migration. The relay worker also
creates these tables, and adds any missing column, at startup, but the tag table
below needs `events` first:

```bash
wrangler d1 execute nostr-bbs-relay --file crates/nostr-bbs-relay-worker/migrations/0009_events.sql
```

`events` needs the `d_tag` and `received_at` columns: the relay inserts both on
every save. A table created from an older version of this guide has only the
first seven columns; add the rest with the two `ALTER TABLE` statements in the
migration's header.

The worker does not create the tag table or its first two indexes. Without them
tag filters, replies and reactions do not work. Create them after `0009` above
(which this file needs) and before the relay's first request:

```bash
wrangler d1 execute nostr-bbs-relay --file crates/nostr-bbs-relay-worker/migrations/0004_event_tags.sql
```

Add `--remote` to every `wrangler d1 execute` in this guide when you set up the
deployed database: without it wrangler works on a local copy.

Run it on a new database only. On a relay in use it resets the time of every
stored tag and brings back an old trigger. If only an index is missing there,
see `docs/runbooks/applying-pending-relay-schema-changes.md`, section 4.

Do not run `ANALYZE` or `PRAGMA optimize` on the empty or nearly empty relay
database, although Cloudflare suggests the second after creating an index
(`docs/runbooks/applying-pending-relay-schema-changes.md`, section 4, says why).

The membership table `whitelist` is checked in as a migration (ADR-2014
phase 1). The relay worker also creates it, and adds any missing column, at
startup, so this step only matters if you want the table before the first
request:

```bash
wrangler d1 execute nostr-bbs-relay --file crates/nostr-bbs-relay-worker/migrations/0008_whitelist.sql
```

Apply the governance migration (Agent Control Surface Protocol):

```bash
wrangler d1 execute nostr-bbs-relay --file crates/nostr-bbs-relay-worker/migrations/0002_governance.sql
```

This creates four tables: `agent_registry`, `broker_cases`, `broker_decisions`,
`broker_roles`. The migration is idempotent (uses `IF NOT EXISTS`). The same
tables are also created inline by the auth-worker on startup.

### KV Namespaces

```bash
wrangler kv namespace create SESSIONS
wrangler kv namespace create POD_META
wrangler kv namespace create RATE_LIMIT
wrangler kv namespace create SEARCH_CONFIG
```

### R2 Buckets

```bash
wrangler r2 bucket create nostr-bbs-pods
wrangler r2 bucket create nostr-bbs-vectors
```

## 2. Configure wrangler.toml Files

Update each worker's `wrangler.toml` with the resource IDs from step 1:

- `crates/nostr-bbs-auth-worker/wrangler.toml` -- D1 ID, KV IDs (SESSIONS, POD_META), R2 bucket, RP_ID, RP_NAME, EXPECTED_ORIGIN, POD_BASE_URL, WELCOME_MASTER_KEY (secret), DEVICE_KEYS_ENABLED
- `crates/nostr-bbs-pod-worker/wrangler.toml` -- KV ID (POD_META), EXPECTED_ORIGIN
- `crates/nostr-bbs-preview-worker/wrangler.toml` -- KV ID (RATE_LIMIT), ALLOWED_ORIGIN, PREVIEW_ALLOWED_HOSTS (required: unset or blank fails closed and link previews answer 503; set it from `forum.toml` `[preview].allowed_hosts`, comma-separated)
- `crates/nostr-bbs-relay-worker/wrangler.toml` -- D1 ID, RELAY_NAME, ALLOWED_ORIGIN(S), ZONE_CONFIG, DEVICE_KEYS_ENABLED, MESH_MODE, MESH_PEER_RELAYS, MESH_FEDERATED_KINDS, MESH_ALLOWED_REMOTE_DIDS
- `crates/nostr-bbs-search-worker/wrangler.toml` -- R2 bucket, KV ID (SEARCH_CONFIG), ALLOWED_ORIGIN(S)

Set your domain in all `RP_ID`, `EXPECTED_ORIGIN`, `ALLOWED_ORIGIN`, and `ALLOWED_ORIGINS` vars.

Set the secret `WELCOME_MASTER_KEY` with `wrangler secret put` -- never
commit it to `wrangler.toml`.

**`RELAY_URL` (relay-worker, REQUIRED in `nip42` mode).** The shipped
`wrangler.toml` leaves it blank, and the relay fails closed on a blank value: it
refuses every NIP-42 AUTH with `invalid: relay url unconfigured` (it never
derives its own URL from the request), so no client can authenticate, and in
`nip42` mode every write and every protected-kind read is refused. Set it to
the relay's public `wss://` URL, the exact one clients connect to, before the
relay takes traffic; add `RELAY_URL_ALIASES` (comma-separated) if it answers at
more than one hostname. While `AUTH_MODE` is `nip42` and no URL is configured
the relay logs a console error on every AUTH. See also
[`docs/runbooks/deploy-phase-0-4.md`](docs/runbooks/deploy-phase-0-4.md).

**`CALIBRATION_SELECTION_KEY` (relay-worker secret).** Set it with
`wrangler secret put CALIBRATION_SELECTION_KEY`. Unset, calibration sampling
falls back to an empty HMAC key, so a requesting agent can predict which
requests are sampled; the relay logs a warning on every projection. Set it
before relying on any calibration or probe-catch figure.

**On/off variables** of the auth, pod, relay and search workers take `true`, `1`,
`yes`, `on` or `enabled`, and `false`, `0`, `no`, `off`, `disabled` or empty, in
any case. A Worker cannot refuse to start, so any other value logs
`unclear_setting` with the variable's name and takes the reading that stores,
publishes or admits less (`nostr_bbs_core::switches` lists them). Write the value
in quotes. Without them, `true`, `false` and a number read the same, and anything
else that is set but is not text logs `unclear_setting`. Prefer
`"true"` and `"false"`: the clients' `window.__ENV__` takes only exactly
`"true"` for the switches it shares with the workers.

**`ENCRYPTION_ENABLED`** is on in the relay and pod workers unless it is clearly
off: unset and empty count as on, and empty logs `unclear_setting`. The clients treat unset as off. If any zone is flagged
`encrypted`, set it in all of them, or nobody can post in that zone.

**`DEVICE_KEYS_ENABLED` (ADR-099)** defaults to `false`. Only the exact string
`"true"` enables revocable device keys, and it must be set in all three places
together -- the auth-worker, the relay-worker, and the client's
`window.__ENV__` -- or the feature stays dormant.

## 3. Deploy Workers

```bash
cd crates/nostr-bbs-auth-worker && wrangler deploy
cd crates/nostr-bbs-pod-worker && wrangler deploy
cd crates/nostr-bbs-preview-worker && wrangler deploy
cd crates/nostr-bbs-relay-worker && wrangler deploy
cd crates/nostr-bbs-search-worker && wrangler deploy
```

After every deploy of the pod worker, upload a small EPUB on a zone board and
check that it still downloads **two hours later**. If confirming an upload
failed, the hourly sweep would remove every new EPUB.

Cached responses: purge any cache in front of the pod worker after each deploy
of it.

## 4. Configure DNS

Add CNAME or Workers Routes for your subdomains:

| Subdomain | Worker |
|-----------|--------|
| `api.your-domain.com` | nostr-bbs-auth-worker + nostr-bbs-relay-worker |
| `pods.your-domain.com` | nostr-bbs-pod-worker |
| `search.your-domain.com` | nostr-bbs-search-worker |
| `preview.your-domain.com` | nostr-bbs-preview-worker |

## 5. Update Forum Client URLs

Edit the following files to point to your deployed worker URLs:

- `crates/nostr-bbs-forum-client/src/relay.rs` -- `DEFAULT_RELAY_URL`
- `crates/nostr-bbs-forum-client/src/utils/relay_url.rs` -- relay HTTP/WS URLs
- `crates/nostr-bbs-forum-client/src/utils/pod_client.rs` -- pod API URL
- `crates/nostr-bbs-forum-client/src/components/link_preview.rs` -- preview API URL

The **search** worker URL is no longer edited in source. Both the global-search
overlay and `utils/search_client.rs` resolve it through the single resolver
`utils::search_client::search_api_base()`, which prefers a runtime value.

Alternatively, set environment variables at compile time:
- `RELAY_URL` -- WebSocket relay URL
- `RELAY_HTTP_URL` -- HTTP relay URL
- `POD_API_URL` -- Pod worker URL
- `SEARCH_API_URL` (or `VITE_SEARCH_API_URL`) -- Search worker URL. **Both names
  are accepted**; they are equivalent, with `VITE_SEARCH_API_URL` taking
  precedence if you somehow set both.
- `PREVIEW_API_URL` -- Preview worker URL

### Search worker URL at runtime (preferred)

A compile-time URL bakes one endpoint into the artefact. Prefer injecting it into
`window.__ENV__` from the served `index.html`, so one build can be repointed
without a rebuild:

```html
<script>
window.__ENV__ = { SEARCH_API: "https://your-search-worker.workers.dev" };
</script>
```

Any of `SEARCH_API`, `SEARCH_URL`, `SEARCH_BASE_URL`, `SEARCH_API_URL` or
`VITE_SEARCH_API_URL` is read, in that order (the first three match the names the
retro BBS client's `config.rs` already reads, so one injection serves both
clients). A runtime value beats the compile-time one; if neither is set the
client falls back to the kit's deployed search worker. A trailing slash is
stripped, and a blank value is treated as absent.

### Stratum node at runtime (optional, ADR-2045)

When `forum.toml` has a `[stratum]` section, the forum client needs its two
values in `window.__ENV__`. Do not type them a second time: let the deploy
step print them from the validated file and inject the result into the served
`index.html`, **after** your own `window.__ENV__` script (it merges into it):

```sh
cargo run -p nostr-bbs-config --bin forum-env -- forum.toml --script
# <script>window.__ENV__=Object.assign(window.__ENV__||{},{"STRATUM_NODE":"did:nostr:…","STRATUM_ORIGIN":"https://stratum.example"});</script>
```

Without `--script` it prints the JSON object only. It exits 1 and prints
nothing if `forum.toml` does not validate, and prints `{}` (or a script that
adds nothing) when there is no `[stratum]`. The values are public.

The client re-checks both with the same rules
(`nostr_bbs_client_core::stratum::configured_node`): an unset pair means no
private storage, and a malformed or half-set pair turns the feature off with a
console warning. No Worker takes part: the browser calls the node directly with
requests signed by the member's own key, so the node must list the forum's
origin in its browser origins (CORS). Never put a node credential in
`__ENV__`, a Worker or a secret.

### Removing the old native pod tier (ADR-2045)

Deleting the binding from `wrangler.toml` does not delete a secret already set.
If your deployment ever used the native pod tier:

1. Delete the shared admin key from the auth worker:
   `wrangler secret delete NATIVE_POD_ADMIN_KEY --name <your auth worker>`
   (and `NATIVE_POD_URL`, if you set it as a secret).
2. Revoke or rotate that admin key on every native pod server it was accepted
   by (`/_admin/provision`), or decommission the server.
3. Remove the `NATIVE_POD_URL` variable or secret from your CI and build
   environment: the old client read it at build time.

### Search visibility: messages must be ingested as `public`

The search worker fails **closed**. A vector ingested with `public: false` is
recorded outside the worker's `publicLabels` set and is filtered out of every
`/search` response, so it is indexed but permanently unfindable. Callers indexing
a message posted to an openly readable channel must pass `public: true`;
`public: false` is correct only for private/gated channels.

To make that failure loud rather than silent, `POST /ingest` now **rejects with
400** a batch in which *no* entry is public. A deliberate private-only ingest (or
a retraction that re-ingests known ids as private) opts in explicitly:

```json
{ "entries": [ ... ], "allowPrivate": true }
```

The `/ingest` success response also reports `"public": N` alongside `accepted` /
`rejected`, so you can see how many of your entries are actually reachable.

### Search request fields

`POST /search` reads exactly `embedding` / `query` / `k` / `minScore` / `model`.
The result count field is **`k`** -- serde silently discards any other key, so a
plausible-looking `"limit"` is ignored and the worker's default of 10 applies.
There is **no `channel` filter**: the index stores only `(label, vector)` with no
per-vector channel metadata, so a `"channel"` key in the request body is
discarded. Filter by channel after hydrating the returned event ids from the
relay.

## 6. Build and Deploy Forum Client

```bash
cd crates/nostr-bbs-forum-client

# Local development
trunk serve

# Production build (for deployment at /community/ path)
FORUM_BASE=/community trunk build --release --public-url /community/

# Or root deployment
trunk build --release
```

The built files are in `crates/nostr-bbs-forum-client/dist/`. Deploy to any static hosting (GitHub Pages, Cloudflare Pages, Netlify, etc.).

## 7. First-User-Is-Admin Flow

1. Open the deployed forum in a browser
2. Click "Sign Up" and complete the passkey registration
3. The first user to register automatically becomes admin with all-zone access
4. Navigate to `/admin` to manage users, zones, and settings
5. Use the admin panel to:
   - Approve/promote other users
   - Assign zone access (public/members/private)
   - Create channels and categories
   - Configure community settings

## 8. Agent Control Surface (Governance)

The forum provides an Agent Control Surface Protocol for human-in-the-loop
governance. Agents publish interactive control panels via nostr events (kinds
31400-31405); humans respond with signed decisions.

### Registering an Agent

Agents must be registered by an admin before they can publish governance events:

```bash
# Register an agent pubkey via the governance REST API
curl -X POST https://api.your-domain.com/api/governance/agents/register \
  -H "Authorization: Nostr <base64-nip98-token>" \
  -H "Content-Type: application/json" \
  -d '{"pubkey": "<agent_64hex_pubkey>", "name": "My Agent", "description": "Enrichment queue agent", "rate_limit_per_min": 60}'
```

### Granting Broker Roles

Broker roles control which humans can act on governance cases:

```bash
# Grant the broker role to a human pubkey
curl -X POST https://api.your-domain.com/api/governance/roles/grant \
  -H "Authorization: Nostr <base64-nip98-token>" \
  -H "Content-Type: application/json" \
  -d '{"pubkey": "<human_64hex_pubkey>", "role": "broker"}'
```

Available roles: `contributor`, `auditor`, `broker`, `admin`.

### Governance Dashboard

Once agents are registered and publishing events, the governance dashboard is
available at `/governance` in the forum client. It shows:

- **Active Panels** -- agent-published PanelDefinitions with schema, fields, and actions
- **Pending Actions** -- action requests awaiting human review with approve/reject buttons
- **Registered Agents** -- count of active agents publishing to the relay

### Governance D1 Migration

The governance tables are created by `0002_governance.sql` in
`crates/nostr-bbs-relay-worker/migrations/`. Apply with:

```bash
wrangler d1 execute nostr-bbs-relay --file crates/nostr-bbs-relay-worker/migrations/0002_governance.sql
```

The auth-worker also creates these tables inline via `schema.rs` on first request.

## 9. Zone Configuration

The 3-zone model is configurable:

| Zone | Default ID | Default Cohorts |
|------|-----------|----------------|
| Public | `home` | home, lobby, approved, cross-access |
| Members | `members` | members, business, trainers, trainees, cross-access |
| Private | `private` | private, private-only, cross-access |

To customize zones, provide a `BbsConfig` in your Leptos app before calling `provide_zone_access()`:

```rust
use crate::stores::zone_access::BbsConfig;

let config = BbsConfig {
    zone_public_name: "Lobby".into(),
    zone_members_name: "Team".into(),
    zone_private_name: "VIP".into(),
    ..Default::default()
};
provide_context(config);
provide_zone_access();
```

## 10. Web Push alerts (optional, ADR-2023)

Replies, direct messages and new topics/posts can wake an installed PWA (desktop,
Android, and iOS 16.4+ once added to the Home Screen) even when the app is
closed. The push is content-free: the push service (Google, Apple, Mozilla)
only ever sees an empty, signed wake-up; the app then fetches generic counters
from your relay over HTTPS.

1. Generate a VAPID key pair:

   ```bash
   cargo run -p nostr-bbs-relay-worker --example vapid_keygen
   ```

2. In the relay worker's `wrangler.toml` set `PUSH_ENABLED = "true"`,
   `VAPID_PUBLIC_KEY` to the printed public key and `VAPID_SUBJECT` to a
   `mailto:` or `https:` contact for your operator.
3. Store the private key as a secret (never in `wrangler.toml`):

   ```bash
   wrangler secret put VAPID_PRIVATE_KEY
   ```

   Optionally set `PUSH_DM_HOURLY_BUDGET` (default `30`): the most DM wake-ups
   one device receives per rolling hour. Gift-wrap senders are not allowlisted,
   so the budget stops a stranger buzzing a member's phone; over-budget DMs still
   count in the app, they just do not wake it.
4. Deploy the relay worker. The D1 tables are created automatically (they are
   also in `migrations/0010_push.sql`). Members then see **Settings > Push
   notifications** in the forum client.

Check `GET <relay>/api/push/config`: `{"enabled":true,"public_key":"..."}`
means the key pair is consistent. If the configured public key does not match
the private key the relay logs `VAPID_PUBLIC_KEY does not match` and stays off.

## Troubleshooting

- **Passkey registration fails**: Verify `RP_ID` matches your domain exactly (no `https://` prefix)
- **CORS errors**: Ensure `EXPECTED_ORIGIN` / `ALLOWED_ORIGINS` include your frontend URL
- **Relay not connecting**: Check `DEFAULT_RELAY_URL` points to your deployed relay-worker
- **Zone access empty**: The relay's `/api/check-whitelist` endpoint must return `access` object with zone flags
- **First user not admin**: Check relay D1 `whitelist` table -- the `is_admin` column should be 1
- **Agent events rejected by relay**: The agent pubkey must be registered in `agent_registry` with `active = 1`. Use `GET /api/governance/agents` to verify registration status
- **Governance page empty**: The relay subscription for kinds 31400-31405 requires the WebSocket connection to be established. Check browser console for relay connection status
- **Action response signing fails**: The user must be authenticated via passkey or NIP-07 before signing action responses. Check `auth.is_authenticated()` state
- **Governance migration not applied**: Run `wrangler d1 execute nostr-bbs-relay --file crates/nostr-bbs-relay-worker/migrations/0002_governance.sql` to create governance tables

## Running Tests

```bash
# All workspace tests (native)
cargo test --workspace

# nostr-bbs-core only
cargo test -p nostr-bbs-core

# WASM target check (no native tests)
cargo check --target wasm32-unknown-unknown -p nostr-bbs-forum-client

# Anti-drift lint (rejects stale identifiers and branding leaks)
scripts/anti-drift-lint.sh

# Sync cross-substrate test fixtures from VisionClaw
scripts/sync-fixtures.sh

# CI gate: verify fixtures are up to date
scripts/sync-fixtures.sh --verify
```
