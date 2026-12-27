---
id: ADR-2016
title: A zone can be end-to-end encrypted with per-epoch zone keys granted by gift wrap, behind a deployment gate
date: 2026-09-26
decision_status: accepted
implementation_status: complete
activation_status: live
supersedes: []
superseded_by: []
verified_commit: a7e89dd
verified_paths: [crates/nostr-bbs-client-core/src/zone_crypto/mod.rs, crates/nostr-bbs-relay-worker/src/zone_config.rs, crates/nostr-bbs-client-core/src/stores/zones.rs]
owner: jjohare
review_trigger: the first member removal that needs a rotation; an operator setting agent_keys = true; NIP-EE / MLS reaching a stable Nostr mapping
repo: nostr-rust-forum
domain: BASELINE-architecture.md
---

# ADR-2016 — A zone can be end-to-end encrypted with per-epoch zone keys granted by gift wrap, behind a deployment gate

> **Note 2026-12-21.** Two statements below need correcting. The retro BBS client does hold zone keys: since ADR-2036 it reads
> and posts in encrypted zones through the shared `ZoneKeyStore`, so it shows no placeholder for want of keys. And the
> relay's ciphertext rule applies only to a channel bound to a zone; a plaintext post in an unbound channel is accepted as in
> any unscoped channel.

## External review qualification — 2026-11-02

The [dated source reconciliation](../audit/external-review-2026-11-02.md) records the current
implementation evidence, open acceptance gaps and limits of the external review.
It supplements this decision without changing its adoption or activation status.

## Context

`nostr_bbs_config::Zone.encrypted` existed and operators set it (the dreamlab
family zone), but nothing acted on it: channel messages were signed plaintext
in D1, in backups, and to any Nostr client the relay would serve. Zone
membership is access control only — it protects against other users while the
relay is configured correctly, and not at all against the relay, the host or a
leaked backup. Only NIP-17 DMs were encrypted. The kit already ships NIP-44 v2
(`nostr_bbs_core::nip44`, rust-nostr, upstream-vector tested) and NIP-59 gift
wraps (`nostr_bbs_core::gift_wrap`).

## Decision

**Gate.** Zone encryption is dormant unless the operator enables it. Operator
config `[encryption] enabled` (default `false`) projects to the plain string
env var `ENCRYPTION_ENABLED` in the relay worker's `[vars]` and in the forum
client's `window.__ENV__`; only the exact string `"true"` is on. A zone is
encrypted only when the gate is on AND the zone sets `encrypted = true`.

**Public zones cannot be encrypted.** `encrypted = true` on a
`visibility = "public"` zone is a configuration error: anonymous readers can
never hold a key. The relay never enforces encryption on a public zone either.

**Keys.** Each `(zone, epoch)` has its own random secp256k1 keypair; epochs
increase from 1. An admin grants the epoch secret to each member as a NIP-59
gift wrap whose rumor is kind 21453 with content
`{"zone","epoch","secret","pubkey","created_at"}`. A client accepts a grant only
when the seal's verified author is a relay admin and the secret derives to the
stated pubkey. The rumor kind and content are a project-private construction:
they live in the unpublished `nostr-bbs-forum-client`, never in the published
`nostr-bbs-core`.

**Messages.** A kind-42 (edits included) in an encrypted zone's channel has
`content = nip44_encrypt(author_sk, zone_epoch_pk, plaintext)` and the tag
`["zk", <zone id>, <epoch>, <zone epoch pubkey hex>]`; every other tag is
unchanged. Any holder of the zone secret decrypts with the event's author
pubkey (`ECDH(zone_sk, author_pk)`), and the author's signature still proves
authorship. The relay refuses a kind-42 into such a channel without a
well-formed `zk` tag and NIP-44 v2-shaped content ("blocked: encrypted zone
requires zone-key ciphertext"), for every author including admins and agents.

**Client behaviour.** Every kind-42 publish path encrypts to the newest held
key, or refuses with the draft kept — never a plaintext fallback. Decryption
happens once, as events enter the channel store; a missing key renders a
placeholder. Encrypted text is never sent to the search index, and link
previews are off for encrypted posts (a preview would send the URL to the
preview worker). With the gate off nothing is encrypted on write and the admin
Encryption tab is hidden, but `zk` messages still decrypt with any held key, so
turning the gate off never makes history unreadable. The retro BBS client holds
no keys: it shows a placeholder and, with the gate on, offers no composer on
encrypted boards.

**Agents.** Grant targeting excludes every member with the `agent` cohort —
an agent admin included — unless the zone sets `agent_keys = true`.

**Membership changes.** Removing a member means rotating to a new epoch and
granting it to everyone who remains (admin > Encryption > Rotate key).
> Note 2026-11-30: [ADR-2040](ADR-2040-removal-from-an-encrypted-zone-owes-a-key-rotation.md)
> (proposed, implemented behind `ZONE_ROTATION_ENABLED`, off) makes a removal owe this
> rotation and has an admin browser discharge it. With the flag off this paragraph stands.
A grant carries one epoch, so a member added after a rotation would read only
from the newest epoch on. "Grant to members missing it" therefore also sends
the earlier epochs the admin holds (skipping recipients already recorded for
each), behind an on-by-default "Also send earlier keys" option that the admin
can clear to give a newcomer the current key only (`zone_crypto::grant_plan`).
"Recorded" means the relay accepted that member's grant, kept per device in
IndexedDB; the relay cannot say who holds a key. A batch's acks arrive
together, so the record is an in-memory set persisted by whole-set rewrites
(`zone_crypto::grant_ledger`), never a per-ack read-modify-write, which lost a
random subset of accepted grants and showed those members as missing.

> Note 2026-12-22: rows written before owners existed are no longer shown to every identity; see
> [the dated section below](#2026-12-22--stored-keys-without-an-owner). The rest of this paragraph stands.

**Accounts sharing a browser.** Cached zone keys belong to the identity that
received or created them (`zone_crypto::key_owner`): each IndexedDB row carries
its owner in its `owner` field and in its id (`"<owner>/<store id>"`), so an
identity sees only its own rows and two identities can never overwrite each
other's. Signing out drops every key from memory and turns decrypted messages
back into placeholders; the next sign-in, with or without a reload, loads that
identity's keys before the Encryption card offers Create or Rotate, and a key
is never minted at an epoch another account on the browser holds. Rows written
before owners existed are not attributable to anyone, so they stay as a
read-only layer every signed-in identity sees (as before) and none sees while
signed out; they are never deleted, because a device can hold the only copy of
an undelivered key. This is isolation between accounts in the UI, not access
control: same-origin storage is readable by anyone with the device.

**History.** Existing plaintext messages are left as they are. Re-publishing
them as encrypted "sealed originals" (the full signed original event inside a
zone-encrypted envelope, so ids, authorship and reply threading survive) is a
separate decision, taken in
[ADR-2017](ADR-2017-sealed-original-history-migration.md).

### What it protects

| Protected | Not protected |
|---|---|
| Message text against the relay, Cloudflare, D1 backups and any non-member Nostr client | Metadata: tags, authors, timestamps, channel ids, the reply graph, `p` mentions |
| Messages posted after a member's removal (after a rotation) | Messages a removed member already read or could read with keys they hold |
| | Reactions (kind 7), which stay plaintext |
| | Forward secrecy within an epoch: a leaked epoch secret reads that whole epoch |
| | A key at rest on a member's device (IndexedDB, unencrypted) |
| | One account's keys against another account, script or person using the same browser profile (per-identity scoping is UI isolation only; keys stored before it are shared by every account there) |

### `agent_keys` trade-off

With `agent_keys = true`, an agent holding the zone key means the zone's
plaintext reaches the agent stack and whatever model the agent calls. That
may be acceptable for a work zone and is not for a family zone, so it is a
per-zone choice, off by default.

### Alternative: MLS (NIP-EE / Marmot)

MLS gives forward secrecy, post-compromise security and efficient removal. It
is deferred: its Nostr mapping is still a draft, it needs `openmls` in the
browser, and it replaces the channel model rather than extending it. For small
zones epoch keys on NIP-44 + NIP-59 deliver the core property — the relay and
host cannot read message text — at a fraction of the risk, and the `zk` tag
leaves room to migrate.

## Consequences

- An operator can turn encryption on per deployment and per zone without code
  changes; the relay and every client agree on one gate value.
- Server-side search, link previews and relay-side moderation by content no
  longer work for encrypted zones.
- An admin must create the first key and grant it; a member without a grant
  can read nothing new and cannot post. Grants are per member key, so a new
  member needs a grant on approval. Since the auto-grant follow-on
  (`zone_crypto/auto_grant.rs`) that grant is sent without the Encryption
  tab, still from an admin's browser: on allocation (Members table cohort
  edit, section-request approval, registration approval) to that member, and
  once per page load at an admin's sign-in to every eligible member the
  device's ledger has no record of. An admin signed in through a NIP-07
  extension is told how many grants are waiting rather than sent a sweep,
  since an extension may prompt for each encryption and signature. Counting
  them takes signatures too, so it is done only with automatic opening on
  ("What starts it, with an extension" below); without it, Admin →
  Encryption shows them. No server
  or agent holds a key to grant on anyone's behalf.
- Which members hold a key is known only for grants sent from the granting
  admin's device.
- Follow-on: sealed-original history migration (ADR-2017); encrypting reactions if
  wanted; key backup/recovery for a member who loses every device.

## Verification

At `cb86790`: `cargo test` in `nostr-bbs-forum-client` (497 passed, including
zone_crypto round-trips in both ECDH directions, NIP-44 v2 shape the relay
accepts, zk tag parsing, grant validation incl. secret/pubkey mismatch and
non-admin sealer, gift-wrap grant round-trip through core, agent exclusion and
`agent_keys` inclusion, the gate's exact-"true" rule, write refusal without a
key, read placeholders, legacy plaintext untouched), `nostr-bbs-bbs-client`
(164 passed: masking, gated board detection), `nostr-bbs-config` (47 passed:
encrypted public zone rejected, locked/hidden accepted, gate defaults off);
`cargo clippy --workspace --all-targets --all-features -- -D warnings` clean;
`cargo fmt --all -- --check` clean; `cargo check --target wasm32-unknown-unknown`
for both client crates. Not yet exercised in a live browser.

## Close-out 2026-10-30

`activation_status` staged → live. The gate this record defines is on in production, and the code behind it is deployed.

- Live endpoint: `curl -sL https://dreamlab-ai.com/community/` at 2026-10-30T19:30Z serves `window.__ENV__` with `ENCRYPTION_ENABLED:"true"`, the exact string `zone_crypto::GATE_ENV_KEY` (`crates/nostr-bbs-forum-client/src/zone_crypto/mod.rs:91`) treats as on.
- Deployed config: dreamlab-ai-website `f653f58` `forum-config/dreamlab.toml` sets `[encryption] enabled = true` and `encrypted = true` on `zone2` (minimoonoir), `zone3` (family) and `zone4` (dreamlab); "Deploy Cloudflare Workers" run `41028875471` on `f653f58` succeeded (2026-10-30T08:47:55Z) with the kit pinned to forum `9c36b60`.
- Ancestry: `git merge-base --is-ancestor cb86790 9c36b60` exits 0.

- Relay side: the same run's "Deploy Rust Workers (nostr-bbs-relay-worker, relay-worker, dreamlab-nostr-relay)" step logs the binding `ENCRYPTION_ENABLED: "true"` (`gh run view 41028875471 -R DreamLab-AI/dreamlab-ai-website --log`, 08:50:46Z), and the pre-deploy gate reports `encryption-enabled 3 site(s) in sync` (dreamlab.toml, deploy.yml, `forum-config/deploy/relay-worker.wrangler.toml`).

Not established from here: a member removal that forces an epoch rotation. The earlier verification line "not yet exercised in a live browser" still describes the test record; the review trigger already covers the first rotation.

## Per-identity browser state — 2026-11-22

Extends the "Accounts sharing a browser" paragraph above (PR #92); that paragraph is unchanged and still the statement of
how zone keys are keyed. This section adds what the paragraph does not say. `implementation_status` and
`activation_status` above are not re-verified here; this section is verified at `3c48e26` only.

- **Create and Rotate plan above every epoch on the device.** `plan_mint` takes the epochs any row on this browser holds
  for the zone, whatever account owns it, and mints above them, because another account's key may be pending delivery and
  so be in no post yet. An epoch more than `MAX_EPOCH_SKIP` (8) beyond what this identity can vouch for is reported and
  ignored, not obeyed. An identity that holds no key for the zone, with only far-ahead epochs in sight (in posts or in
  another account's rows), is `Blocked` with an explanation, because epoch 1 could clash with the zone's real one. When
  posts name an epoch above the one to be minted, `mint_confirmation` asks the admin to confirm, since members who send
  under the higher epoch keep doing so and the rotation does not take effect for them
  (`zone_crypto/keyset.rs:169`, `:220-226`, `:271`; `zone_crypto/key_owner.rs:131`).
- **Unsent text and previews never cross accounts.** Drafts are stored as `draft:v2:<pubkey>:<channel>`
  (`components/draft_indicator.rs:49`); nothing is loaded or saved while signed out or locked; drafts saved before the
  change cannot be attributed and are all deleted once at start-up (`drop_legacy_drafts`, `:84`, called at `app.rs:329`).
  Bookmarks are stored per identity under `nostrbbs_bookmarks:v2:<pubkey>` (`anon` when signed out); a bookmark of a
  message from an encrypted zone keeps no text; bookmarks saved before the change stay visible to every account, with
  their previews erased (`bookmarks_modal.rs:38`, `:57`). A notification for a post in an encrypted zone reads "New
  encrypted message in <channel>" with no text and no author; one saved before the change has its body replaced when the
  list loads (`stores/notifications.rs:106`, `:1340`).
- **Costs.** An unsent draft from before the change is lost once. Bookmarks and zone keys written before the change
  remain visible to every account on the browser; nothing on the device records which account received them. Keys load
  after sign-in, not at boot, so the first encrypted messages of a cold load can show placeholders briefly.

Verification at `3c48e26`, by reading code; no cargo test or build was run. Commands run from the repository root:
`grep -n "pub fn plan_mint\|pub fn mint_confirmation\|MintPlan::Blocked(format" crates/nostr-bbs-forum-client/src/zone_crypto/keyset.rs` returned `:169`,
`:220`, `:226`, `:271`; `grep -n "pub fn mint_decision" crates/nostr-bbs-forum-client/src/zone_crypto/key_owner.rs` returned `:131`;
`grep -n "pub fn draft_key\|pub fn drop_legacy_drafts" crates/nostr-bbs-forum-client/src/components/draft_indicator.rs` returned `:49`, `:84`, and
`grep -n "drop_legacy_drafts" crates/nostr-bbs-forum-client/src/app.rs` returned `:329`; `grep -n "fn bookmarks_key\|fn redact_legacy" crates/nostr-bbs-forum-client/src/components/bookmarks_modal.rs`
returned `:38`, `:57`; `grep -n "fn post_body\|fn redact_legacy_preview\|const LEGACY_POST_BODY" crates/nostr-bbs-forum-client/src/stores/notifications.rs`
returned `:100`, `:106`, `:1340`. CI run 45056144222 on that commit concluded `success` (its test step is
`.github/workflows/ci.yml:113`). Not exercised in a browser: the thread of PR 92 records that the live test follows the repin.

## Link cards for allow-listed sites — 2026-11-30

**Decision (operator).** An encrypted post now gets a link card when its link's site is on the preview allow-list (the
operator's `[preview].allowed_hosts`, the same list the preview worker enforces as `PREVIEW_ALLOWED_HOSTS`). This replaces
"previews are off for encrypted posts" in the Decision section, for listed sites only. Members asked for cards in an
encrypted zone, and the operator accepted the exposure below for sites they had already chosen to list.

**What leaves the zone, and what does not.**
- The worker learns the URL of a listed link and the time it was asked for.
- A link to an unlisted site is never sent. The client checks the list before any request (`card_link` in
  `components/link_preview.rs`), with the worker's matching rules: an entry matches the host itself or a subdomain of it.
- A URL with credentials, a port or an IP literal never passes the check.
- A deployment that does not give the client the list (`window.__ENV__.PREVIEW_ALLOWED_HOSTS` unset) shows no cards in
  encrypted zones at all: the check fails closed.

**Card images are a new, wider exposure.** A card's image is loaded from the third-party site in each viewer's browser, so
that site sees the viewer's address, as it already does for YouTube and Vimeo players embedded in encrypted posts. The
earlier reasoning covered only the worker.

**YouTube.** A YouTube video page cannot be read by the worker (a consent or bot-check redirect that the SSRF guard
refuses), so a video link (`watch`, `shorts`, `live`, `youtu.be`) gets its card from YouTube's oEmbed answer:
`oembed::fetch_youtube_card` in the preview worker. `watch` and `youtu.be` links still show as an embedded player, as
before. The new card serves `shorts`, `live` and other links that fall through to a card.

**Both render paths use the gate, judged by the zone.** A post is gated when its zone is encrypted
(`pages/thread.rs` `PostBody` by the route's `:category`, `components/message_bubble.rs` by the channel's section) or
when the post itself was sealed (`zk` tag, `encrypted_ids`). With encryption on, an unknown zone counts as encrypted. The
retro BBS client draws no link cards.

**This closes an earlier leak.** Before this change the gate looked only at the post. A plaintext post in an encrypted zone,
such as one imported before the zone was sealed, therefore had its link sent to the worker whatever its site: a member's
console on 2026-11-30 shows a theverge.com request from Minimoonoir. A staged run of the post-only gate reproduced it.

### 2026-12-14 — Issuer approval through zone invites

For new redemptions the issuing admin may also recognise a first recipient
through the auth worker's signed-request endpoint `GET /api/invites/receipts`.
The response contains only completed, unrevoked zone and recipient pairs for
that issuer. This trusts the configured auth service for the binding between
the issuer's invitation and its redeemer. A relay roster entry alone remains
insufficient. Receipt checks fail closed and do not modify the device's
approval list. Accepted deliveries enter the existing grant ledger. See
[member access](../forum-access.md) for operation and recovery.

## Path re-check, 2026-12-21

ADR-2036 moved part of the forum client into `nostr-bbs-client-core` on 2026-11-26. `verified_paths` named files that
no longer exist; it now names the same files at their new place. Read the older paths in the text the same way
(`crates/nostr-bbs-forum-client/src/` is now `crates/nostr-bbs-client-core/src/`). Only that the files exist was checked.

### 2026-12-22 — Attachments

This record covers message text only. [ADR-2052](ADR-2052-attachments-in-encrypted-zones-are-age-files-keyed-by-the-message.md)
(proposed) covers attached files: each is encrypted on the author's device under its own key, and that key travels inside
the encrypted message, so files follow the membership rules above. Files attached before it are stored unencrypted.

### 2026-12-22 — Stored keys without an owner

Zone keys stored before 22 November carry no owner. Until now every account that signed in on the same browser saw them,
so on a shared browser the next account could read the first account's encrypted posts if the relay served it those posts.

**What changes.** A stored key without an owner is shown to no one. It passes to an account, and gains that owner, when

- a grant addressed to that account carries the same key (same zone, epoch, secret and public key), or
- the row names that account as its granter. Whoever created or granted a key held it, so the row tells them nothing new.
  This field is local data. It is no boundary against someone who can edit the browser database, who could read the key
  there anyway.

**What stays, and why.** Nothing is deleted. The reason for the old rule holds: a device can have the only copy of a key
that was never delivered. A row nobody claims stays where it is, unused, and still stops a second key being created for
its epoch.

**Finding the grant.** The relay keeps grants without a time limit, but a device skips the ones it has already handled. So
where an unclaimed row covers a slot the account has no key for, every grant is looked at once more, and the device notes
when that is complete (an empty answer is not noted, so an account without grants asks again at its next sign-in). A key
held by the page does this unseen. A signing extension may ask about every message, twice each (the wrap and the seal inside
it), and a grant looks like any private message until it is opened. NIP-07 has no call that opens several at once. So an
extension is asked only when the member says so. Each message is opened once, one at a time, and what the extension returned
is kept in the page's memory, so the message list, the key sync, an epoch ticket's second look (ADR-2028) and the check at
sign-out share one opening. The run stops when the extension refuses or does not answer.

**What starts it, with an extension.** A post whose key is missing says that the key may be in a message not opened yet,
with the button "Check my keys" and the number of requests it may cost, in the post and at the top of the page. The message
pages have a button for messages. The choice "Open new messages automatically on this device", off by default, covers both:
with it on, a new message is opened as it arrives, for whoever wants it. It does not cover messages dealt with before and
looked at once more; those need the button. With it off, a member with an extension on a new browser reads encrypted zones
only after pressing the button once, and again after a key was replaced. A message that waits keeps the device's note of how
far it has read its grants from passing it, so it is offered again after a reload. A live poker table follows the same rule:
the house's moves arrive as messages, so it shows the same button and switch, and it says hello to the house once, since
each hello is two requests to the extension.

**The member's own synced copies.** Read marks and followed topics are kept on the relay, encrypted to the member. Reading
one costs an extension one request and writing one costs two, so they follow the same rule: with the choice on they sync by
themselves, and with it off they sync at the end of a run the member starts, whose number of requests includes them. Until
then they stay on the device.

**An administrator's member list, and a first profile.** The notice that somebody has joined needs a signed read of the
member list, so with an extension it follows the same rule: by itself with the choice on, one request of the run with it
off. A first profile is only ever signed in a run the member starts, after the relay has said that there is none.

**When a zone has a newer key.** The client learns of it from a post that names the key, or from the relay refusing a post
under the old one (ADR-2040). Either way "Check my keys" appears until a newer key is held. Before that nothing on the page
can tell: the grant looks like any other waiting message, and the relay tells members no key numbers.

**A message that cannot be opened.** What an extension says when it fails does not tell a refusal from a message it cannot
decrypt. After a failure it is therefore asked for one short text encrypted to the member on the spot. If that opens, the
message is set aside: it stops no run, leaves the choice to open new messages alone, and its id is remembered on the device
so that it is not asked about again unless the member presses "Try it again". If it does not open, that is a refusal, so a
locked extension is asked twice before the list stops. The text is sent through NIP-44 whatever the message was, because an
extension may refuse only the older NIP-04. An extension without NIP-44 gets it through NIP-04; gift wraps, which it cannot
open, are set aside until the page is reloaded and do not stop the rest.

**When the granter is no longer an admin.** A grant looked at again is checked like a new one, so it is refused unless its
sender is an admin now. For most accounts a key stored without an owner whose granter has since lost that role therefore
cannot be confirmed: it stays on the device, unused, and the posts it opened stay closed until a current admin sends the
member the key again. Two accounts can still claim it: the granter's own, because the row names that account, and that of a
member who also has a grant of the same key from someone who is an admin now.

**Grant ids.** Each stored key now records the id of the gift wrap that delivered it, so that one grant can be asked for later.

**What remains true.** Stored keys are not encrypted. While a member is signed in, or for any row still on the device after
they sign out, someone with the device and its browser profile can copy the keys with the developer tools. What signing out
removes is in the next section. This is a browser, not a vault.

### 2026-12-22 — Stored keys when signing out

Status of this section: accepted by the owner on 2026-12-22. Until now signing out left the account's zone keys, refused keys and inbox key on the device,
as plain values. They are bound to their owner, so another account is not shown them, but whoever has the device can read
them.

**Rule.** Signing out removes a key only when the relay has just served this account a grant that yields the same key: same
zone, epoch, group, secret and public key, from a current admin. It is asked at that moment. A grant id or a note from an
earlier sign-in proves nothing, because the grant may have been deleted since. A key made on this device and not yet delivered
always stays. The inbox key goes only when its backup on the relay opens to the same key, and a grant sent to the inbox key
counts only then. Both count only while recipient keys are switched on: with the switch off a sign-in restores neither. A
missing, late or unreadable answer about who is an admin counts as no, so the key stays. Rows of other accounts, and rows
without an owner, are not touched.

A switch to another account on the `/connect` page signs the first account out, so the same rule applies. There is no dialog
(changed on 2026-12-27): whoever holds the sign-in code need not be the member who is signed in, so the page says nothing about
that member's keys. Those the relay has just given back are removed. The others stay on the device under their owner, and a
signing extension is asked nothing. Over an account that is only locked, every zone key stays, as at any other sign-in.

**What goes with a key.** In one transaction, each row is compared with the key that was confirmed and removed only if it
still holds it. The grant is taken off the device's list of wraps already dealt with, and the account's notes on how far it
has read its grants are removed. That list is shared by all accounts on the device, so without this the next sign-in would
skip the grant and the key would not come back. A tab still open from before the sign-out can write that list back whole, so
the sign-out also leaves a note of the grants (message ids only). The account's next sign-in takes them off the list once
more and asks for them by id, however old they are. Each stays noted until it is dealt with, so a locked extension does not
lose it, but for at most 30 days: while one is noted, each sign-in reads the whole backlog again. A record of refused keys that cannot be read is never taken for an empty one: nothing is removed then, and the
member is told.

**Storage never holds a sign-out up.** Another tab can keep the browser's database from opening. Reading and removing each
have five seconds. When one fails or takes longer, the member is signed out at once, nothing is removed, and the next page
says that the keys are still on the device. A removal given up half-way is undone.

**What the member sees.**

| Session | What happens |
|---|---|
| Key held by the page, everything confirmed | Checked without asking, removed, signed out |
| Key held by the page, something not confirmed or the time limit reached | A dialog says how many keys may be the only copy. Choices: stay signed in, or sign out and keep those keys here |
| Signing extension | The dialog comes first: "Checking N keys may ask your extension up to M times". Choices: check and remove, sign out and keep the keys on this device, stay signed in. The first refusal ends the check, and what was not confirmed stays |
| The keys cannot be read or removed | Signed out at once; the next page says that the keys are still on this device |
| Expired or cleared session | No signer is left to confirm with, so nothing is removed and there is no dialog |

An admin with undelivered keys is told so separately, with the way to the page that delivers them.
The dialog says that keys left on the device are not encrypted and that someone with the device could read them, and what
brings removed keys back. Once keys are being removed the sign-out can no longer be stopped.

**Asking the relay.** When every key has its grant id, only those wraps are asked for, by id, with two requests to the
extension for each. Keys stored before ids were recorded need every wrap addressed to the account; the dialog's count then
includes the member's private messages.

**Not encrypted, and why.** Encrypting the kept keys needs a secret that survives signing out and that the next person at the
browser cannot use. A key kept on this device is removed at sign-out. A passkey or an extension could unlock such a secret
for some members, but only by asking again, and not for the rest. So the kept rows rely on the binding to their owner, and
the dialog says so.

**A removed key is only as safe as its grant.** Removal relies on a current admin's grant still being served at the next
sign-in. If the granter stops being an admin after the sign-out, or the grant is deleted, the key does not come back by
itself, although the stored key would have gone on working: an admin then has to send it again. Checking at sign-out cannot
rule this out, only keeping the key could. The dialog says so.

**What remains true.** Someone who has the device and its browser profile while a member is signed in can copy the keys, and so
can someone who reads rows kept by choice with the developer tools. Removing a row does not promise that the browser has
erased it from disk. This is a browser, not a vault.

### Amendment 2026-12-22 — The relay's gate is given up only by saying so

The Decision says only the exact string `"true"` turns `ENCRYPTION_ENABLED` on. For the relay worker this
amendment replaces that rule: the ciphertext rule is given up only by saying so, because a readable post stored in an
encrypted zone cannot be taken back.

- The relay reads the variable with the parser every worker shares (`nostr_bbs_core::switches`). `true`, `1`, `yes`, `on`
  and `enabled` are on; `false`, `0`, `no`, `off` and `disabled` are off, in any case.
- Unset is **on**. Any other value, empty included, is on too, and logs `unclear_setting`. The pod worker does the same
  (ADR-2052).
- The gate does nothing for a zone that is not flagged `encrypted`.
- The clients are unchanged: only exactly `"true"` in `window.__ENV__` is on, and unset is off. In a
  deployment that flags a zone `encrypted` but sets the gate nowhere, the relay refuses readable posts there and the clients
  do not encrypt, so nobody can post in that zone until the gate is set: `"true"` on both sides, or `"false"` on the relay.

This changes what a missing or unusual value means, not the encryption.
[The deploy runbook](../runbooks/deploy-phase-0-4.md#onoff-variables-check-before-deploying) lists every variable and how it reads.
