---
id: ADR-2052
title: Attachments in encrypted zones are age files whose key travels inside the encrypted message
date: 2026-12-22
decision_status: accepted
implementation_status: complete
activation_status: staged
supersedes: []
superseded_by: []
verified_commit: 0956cb99 (branch feat/encrypted-attachments-2026-12-22, built on main 050d8179)
owner: jjohare
review_trigger: the owner ratifying or reversing this record; a change to how zone messages are encrypted (ADR-2016, ADR-2028); the pod worker being given a way to refuse unencrypted files in an encrypted zone; an age format v2
repo: nostr-rust-forum
evidence_class: source+test+deployment
acceptance_boundary: Established at 66c4e0a2 by native unit and integration tests, clippy -D warnings and a wasm32 workspace check - the age round trip, that the stored bytes and the published event hold neither the file nor its key, refusal with another file key or the zone key, refusal of changed, cut and substituted bytes, the type check after decrypting, the size classes and expiry in the pod worker rules, refusal without the zone key, refusal of a link in an unencrypted publish, and native memory use for 40 MiB. Not established - any browser run (upload, playback, saving, iPhone Safari, memory in wasm), and behaviour against deployed R2 and D1. Both web clients built from 5351e7d9, v1.0.0-beta.31, were deployed on 31 December 2026 (dreamlab-ai-website run 52952374621); no upload and opening of an encrypted attachment by a member is recorded here, so activation is staged.
---

# ADR-2052 — Attachments in encrypted zones are age files whose key travels inside the encrypted message

> Owner decision, 2 January 2027: accepted as built.

## Context

ADR-2016 keeps the text of an encrypted zone from the relay, the host and its backups, and says nothing about files.
Pictures attached there are stored as they are: the pod worker admits only zone members (`zone_media::decide`), but
whoever runs the server can read them. Videos and EPUB books are therefore refused there, which leaves members of
encrypted zones without what they asked for. A member's client already holds the zone's epoch secret (kind-21453
grant, ADR-2016) and opens every message with it, so a secret placed in a message's text reaches exactly the people
who can read that message. Sealed search (ADR-2047) already stores `age` files on the pod and opens them in the browser.

## Decision

1. **Format.** A file attached in an encrypted zone is encrypted on the author's device as a standard
   [age v1](https://age-encryption.org/v1) file, with the `age` crate, to one X25519 identity generated for that file and
   used for nothing else. No construction of our own is added.
2. **Key delivery.** The link in the message carries the key in its URL fragment:
   `<object URL>#age=<AGE-SECRET-KEY-1…>&sha256=<of the stored bytes>&name=<file name>`. The message text is encrypted to
   the zone key before it is published, and a browser never sends a fragment to a server. The digest binds the
   author's signature on the message to these exact bytes. Whoever can open the message can open the file; no key is
   derived from the zone key, stored elsewhere or sent to anyone separately.
3. **What the pod worker sees.** An object named `<ms>-<nonce>-keep.age` or `<ms>-<nonce>-temp.age`, type
   `application/octet-stream`, always served as a download. It still decides membership, quota, size and expiry: `temp`
   objects take the video limit and are removed after 14 days, `keep` objects take the EPUB limit. It can only check that
   the body has the outer form of an age file (see "What the worker cannot prove"). The type check moves to the clients: the author's before encrypting, and the
   reader's after decrypting, before anything is shown or saved.
4. **Nothing is shown early.** The digest, the age authentication of every chunk and the type are all checked before
   the reader's client hands out any of the file.
5. **Pictures too.** New pictures in an encrypted zone are encrypted the same way, without a separate thumbnail object.
   Pictures already stored unencrypted stay where they are and are marked as not end-to-end encrypted.
6. **Never a plaintext fallback.** When the client holds no key for the zone, or the server does not take encrypted
   files, the attachment is refused with the reason. Unencrypted zones are unchanged.
7. **Keys stay out of clear text.** A message going to an unencrypted channel is refused if it contains such a link, and
   the relay connection drops any event, of any kind, that shows one in its content or a tag. Outside the encrypted
   message a link is replaced by the file's name (see "Where the key can go").
8. **The worker refuses unencrypted files too.** A new upload to a zone flagged `encrypted` in `ZONE_CONFIG` must be an
   encrypted file: anything else, pictures included, gets 415 `encryption_required`. Without this, any client that does
   not encrypt would downgrade the zone silently. The rule follows `ENCRYPTION_ENABLED` alone; a pod worker without that
   variable counts it as on, so an omission refuses rather than admits. The kill switch `ZONE_MEDIA_VIDEO_EPUB` does not
   touch it.
   Files already stored are still served and can be deleted.

### Threat model

| Protected | Not protected |
|---|---|
| The file's contents, name and type, against the pod, its host, storage and backups | What the server still learns: the uploader, the zone, the time, the size (age added 217 to 324 bytes to files of up to 64 KiB, which does not hide it), who fetches it and when, and whether it expires, which in practice means a video |
| Substitution or truncation of the stored bytes: the digest is under the author's signature | Deletion: the server can withhold or remove a file |
| Someone with access to the pod but not the message | A member's own device, and anything a member passes on, as for messages |

**A removed member** loses access to the stored objects at once (the pod checks live membership). They keep what they
saved, and the keys in messages they could already read, which would open old files only if someone handed them the stored
bytes. After the rotation that a removal owes (ADR-2040) they cannot read new messages, so they never get new files'
keys. **A new member** can open the files of exactly the messages whose epoch keys they were granted.

### What the worker cannot prove

The worker holds no key, so it cannot prove that a file is encrypted. It checks the name, the type, the size and the outer
form: the age header line by line, an X25519 recipient, and a payload of a length age writes. That turns away a file
which was never encrypted, by mistake or by a client that does not know how, and one with only the first line of an age
file in front. A member who sets out to lie can still dress up readable bytes to pass.

**What the liar gains:** a file of their own on the server that its operator can read, within their quota, which nobody
moderates by type. They could publish the same file anywhere else. Other members' clients refuse to open it, the worker
serves it as a download with `nosniff` and a sandbox policy, and nobody else's file or key is affected.

### Where the key can go

The key sits only in the URL fragment (`#age=…`) of the link in the message text. One piece of code reads such a fragment
(`SealedFragment::parse`), and it accepts none that the guard (`carries_key`) would miss: the guard looks for an age secret
key in any letter case, wherever it stands, and the reader asks it. So the order of the fields, unknown fields and a
lower-case key change nothing in the table below. A fragment is not part of an HTTP
request or a `Referer`, and the pages send no `Referer` at all. The client splits the link before using it: requests,
NIP-98 tokens, deletions and every `href` get the object's URL alone, and an opened picture or video is a `blob:` URL.

| Path | What it gets |
|---|---|
| Sealed search index | The index is built from the file's name. (It holds vectors and ids, not text, and is itself encrypted.) |
| Public search, AI triage | Unencrypted posts only, which cannot carry a key (decision 7) |
| Search queries and recent searches | A pasted link becomes the name first |
| Link cards | A link with a key is never sent to the preview worker, in any zone |
| Notification list | No text at all from an encrypted zone; a name otherwise |
| Push | No content: a push only wakes the client, and the relay holds only ciphertext |
| Quotes, topic titles, pins, bookmarks, previews, direct-message lists | The name |
| Rendered text, in the forum and the BBS | The name; never a link that could be clicked into the browser history |
| Reports, pins, calendar entries, any other event | Dropped before sending if a key is in it |
| Drafts in local storage | The name. A draft restored after a reload has lost the attachment |
| Exports | The name |
| Logs | The link's debug form omits the key; the workers never receive it |
| Analytics | There are none |

**Inherent, not closed:**

- The key and the opened file are in the memory of a page that shows the message, as the message's own text is.
- A reader who gets the raw link, from an edit box or an older client, can paste it anywhere. Opened in an address bar it
  stays in that browser's history, and in any history sync, and the server still sees only the object's URL.
- A client from before this change shows the raw link as a clickable link, with the same effect on that reader's device.
- Other software that holds the zone key (an agent, another Nostr client) sees the message text whole.
- A file saved to disk, or shared from there, is an ordinary unencrypted file.

As with ADR-2016 there is no forward secrecy within an epoch: a leaked epoch secret opens that epoch's messages, and
through them its files.

## Consequences

- The worker can no longer refuse a mislabelled or unwanted file in an encrypted zone; moderation is by removal.
- A video must be downloaded and decrypted whole before it plays; the short-lived playback tickets do not apply to it.
- The kill switch `ZONE_MEDIA_VIDEO_EPUB=off` stops every encrypted upload, pictures included, because the worker
  cannot tell them apart. Unencrypted files stay refused, so with the switch off nothing can be attached in an encrypted
  zone.
- Deploying it takes several steps with waits between them; see "Deploy order".
- The BBS cannot encrypt a file. It takes no attachment in an encrypted zone and points to the forum.
- The object of an encrypted upload that never completes is swept after an hour, and deleting one returns its bytes once,
  as for every zone video and EPUB.
- The deployment must give the pod worker the same `ENCRYPTION_ENABLED` as the relay worker. A deployment whose gate is
  off but whose zones are flagged `encrypted` must set it to `"false"`, or pictures there are refused.
- Decision 8 covers zone containers. A client that sends a board's pictures to `media/public` is refused there once the
  pod worker's `MEDIA_PUBLIC_REQUIRE_FOR` is on, because it does not say what the file is for; one that lies about it
  publishes its author's own file. Until then such writes are stored and counted in the log.
- **Memory.** Wasm holds about 2 MiB of a file at a time, but the browser holds both copies whole, encrypted and decrypted,
  while a file is sent or opened: allow 80 MB or more for a 40 MB video. A desktop browser can keep such blobs on
  disk. A phone has less room: it may reload the page, which loses the upload or the playback and leaves the draft's
  text. Playback does not start until the whole file is there. None of this has been measured on a device.
- A client from before this change shows the link as text and cannot open the file.
- Not decided here: encrypting the pictures already stored, and padding to hide sizes.
- Alternatives not taken: encrypting files to the zone key directly (every file would share the epoch secret, and the
  stored object would have to name the epoch); NIP-17 kind-15 file messages (AES-GCM over a whole file in memory, and
  tags that channel messages publish in clear); chunked AES through WebCrypto (an envelope of our own).

## Deploy order

The procedure, with its checks, is `docs/runbooks/encrypted-attachments-rollout.md`. In short:

1. The sealed-search index builder, built from this change, which is what keeps keys out of the index; then the website
   with zone attachments but without this change. Wait a few days for open pages to be reloaded; nothing reloads them.
2. This change's pod worker, with `ENCRYPTION_ENABLED = "false"` on the pod worker only. It takes encrypted files and
   still takes unencrypted pictures from older clients.
3. This change's website. Wait again.
4. `ENCRYPTION_ENABLED = "true"` on the pod worker, as on the relay worker.

Between steps 2 and 4 the worker does not refuse unencrypted videos and EPUB files in encrypted zones. The clients do.
Keep that time short.

**Going back.** An earlier pod worker does not know that encrypted files have a row, and refunds a deleted temporary one
twice: at the DELETE, and when the sweep reaches the row. The runbook gives the step that prevents it.

## Verification

At the commit in `verified_commit`:

- `crates/nostr-bbs-client-core/src/utils/sealed_attachment.rs` (tests beside it in `sealed_attachment_tests.rs`):
  `what_the_pod_stores_does_not_hold_the_file_or_its_key`, `without_the_message_there_is_no_key`,
  `the_key_is_only_ever_inside_the_encrypted_message`, `changed_cut_or_swapped_bytes_are_refused`,
  `an_opened_file_must_be_what_its_name_says`.
- `crates/nostr-bbs-pod-worker/src/media_types.rs`:
  `encrypted_files_are_taken_unseen_by_size_class_and_kept_or_expired`.
- `crates/nostr-bbs-client-core/src/utils/attachment.rs`: `the_place_follows_the_zone_flag_and_the_deployment_gate`,
  `without_the_zones_key_every_file_is_refused_and_says_why`.
- The tests were written with the code, not run before it. They were then checked by breaking the code: leaking
  plaintext into the output, and removing the digest check, the type check, the unencrypted-publish guard, the key test
  in `Place::of` and the worker's age-header check. At least one test failed for each.
- The worker's refusal: `an_encrypted_zone_takes_no_unencrypted_file` and `the_deployments_settings_reach_the_rules`
  (`media_types.rs`), and `a_zone_requires_encryption_by_its_flag_and_the_gate` (`zone_media.rs`). The form of an age file:
  `the_pods_form_check_knows_age_files_from_others`, against files the `age` crate writes.
- Upload, DELETE and sweep: `zone_files.rs`, with `a_kept_encrypted_file_survives_every_sweep`; from the request to the
  sweeps, `a_book_from_the_request_to_the_sweeps_after_it` (`zone_gate.rs`). They run the worker's own functions on SQLite.
  The request handler and the calls to R2 and D1 themselves run only in a Worker: `tests/zone_files_e2e.mjs` sends signed
  requests to the built worker on a local R2 and D1. It passed when written, and is not part of CI.
- The on/off variables: `settings.rs`. An unclear `ENCRYPTION_ENABLED` counts as on.
- The guard against the reader: `nothing_the_reader_accepts_gets_past_the_guard`, a property test, and
  `every_spelling_of_a_link_opens_and_is_guarded`. The tests of the single paths below run on every spelling too.
- Where the key can go: `a_key_never_survives_in_text` (core), `an_attachments_key_never_reaches_the_index`
  (search-build), `an_attachment_key_never_becomes_a_link`, `no_event_of_any_kind_takes_an_attachments_key_out_in_clear`
  and `text_views_show_the_name_and_never_the_key` (client-core), `a_link_with_an_attachment_key_never_gets_a_card`,
  `a_stored_draft_holds_no_attachment_key`, `a_pinned_preview_shows_no_attachment_key`,
  `an_export_holds_no_attachment_key`, `an_encrypted_file_gets_the_embed_its_name_says_and_only_its_object_is_requested`
  (forum) and `no_bbs_text_shows_or_stores_an_attachment_key` (BBS). Push, triage and analytics were checked by reading.
- Memory: `crates/nostr-bbs-client-core/tests/sealed_attachment_memory.rs` counts allocations for a 40 MiB file. The
  peak was 5.4 MB while encrypting and 2.3 MB while decrypting, in a native debug build. The stored and the opened file
  are held by the browser as Blobs, outside wasm memory.
