---
id: ADR-2052
title: Attachments in encrypted zones are age files whose key travels inside the encrypted message
date: 2026-12-22
decision_status: proposed
implementation_status: complete
activation_status: inactive
supersedes: []
superseded_by: []
verified_commit: 0b027c38 (branch feat/encrypted-attachments-2026-12-22, built on feat/uploads-client-2026-12-21 b77b4c6b)
owner: jjohare
review_trigger: the owner ratifying or reversing this record; a change to how zone messages are encrypted (ADR-2016, ADR-2028); the pod worker being given a way to refuse unencrypted files in an encrypted zone; an age format v2
repo: nostr-rust-forum
evidence_class: source+test
acceptance_boundary: Established at 0b027c38 by native unit and integration tests, clippy -D warnings and a wasm32 workspace check - the age round trip, that the stored bytes and the published event hold neither the file nor its key, refusal with another file key or the zone key, refusal of changed, cut and substituted bytes, the type check after decrypting, the size classes and expiry in the pod worker rules, refusal without the zone key, refusal of a link in an unencrypted publish, and native memory use for 40 MiB. Not established - any browser run (upload, playback, saving, iPhone Safari, memory in wasm), and behaviour against deployed R2 and D1.
---

# ADR-2052 — Attachments in encrypted zones are age files whose key travels inside the encrypted message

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
   the body starts as an age file. The type check moves to the clients: the author's before encrypting, and the
   reader's after decrypting, before anything is shown or saved.
4. **Nothing is shown early.** The digest, the age authentication of every chunk and the type are all checked before
   the reader's client hands out any of the file.
5. **Pictures too.** New pictures in an encrypted zone are encrypted the same way, without a separate thumbnail object.
   Pictures already stored unencrypted stay where they are and are marked as not end-to-end encrypted.
6. **Never a plaintext fallback.** When the client holds no key for the zone, or the server does not take encrypted
   files, the attachment is refused with the reason. Unencrypted zones are unchanged.
7. **Keys stay out of clear text.** A message going to an unencrypted channel is refused if it contains such a link.

### Threat model

| Protected | Not protected |
|---|---|
| The file's contents, name and type, against the pod, its host, storage and backups | What the server still learns: the uploader, the zone, the time, the size (age adds a fixed amount and does not hide it), who fetches it and when, and whether it expires, which in practice means a video |
| Substitution or truncation of the stored bytes: the digest is under the author's signature | Deletion: the server can withhold or remove a file |
| Someone with access to the pod but not the message | A member's own device, and anything a member passes on, as for messages |

**A removed member** loses access to the stored objects at once (the pod checks live membership). They keep what they
saved, and the keys in messages they could already read, which would open old files only if someone handed them the stored
bytes. After the rotation that a removal owes (ADR-2040) they cannot read new messages, so they never get new files'
keys. **A new member** can open the files of exactly the messages whose epoch keys they were granted.

As with ADR-2016 there is no forward secrecy within an epoch: a leaked epoch secret opens that epoch's messages, and
through them its files.

## Consequences

- The worker can no longer refuse a mislabelled or unwanted file in an encrypted zone; moderation is by removal.
- A video must be downloaded and decrypted whole before it plays; the short-lived playback tickets do not apply to it.
- The kill switch `ZONE_MEDIA_VIDEO_EPUB=off` stops every encrypted upload, pictures included, because the worker
  cannot tell them apart.
- Deploy the pod worker before the client. In the other order uploads in encrypted zones are refused with a message.
- A client from before this change shows the link as text and cannot open the file.
- Not decided here: the worker refusing unencrypted files in an encrypted zone, encrypting the pictures already stored,
  and padding to hide sizes.
- Alternatives not taken: encrypting files to the zone key directly (every file would share the epoch secret, and the
  stored object would have to name the epoch); NIP-17 kind-15 file messages (AES-GCM over a whole file in memory, and
  tags that channel messages publish in clear); chunked AES through WebCrypto (an envelope of our own).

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
- Memory: `crates/nostr-bbs-client-core/tests/sealed_attachment_memory.rs` counts allocations for a 40 MiB file. The
  peak was 5.4 MB while encrypting and 2.3 MB while decrypting, in a native debug build. The stored and the opened file
  are held by the browser as Blobs, outside wasm memory.
