---
id: ADR-2052
title: Attachments in encrypted zones are age files whose key travels inside the encrypted message
date: 2026-12-22
decision_status: proposed
implementation_status: none
activation_status: inactive
supersedes: []
superseded_by: []
verified_commit:
owner: jjohare
review_trigger: the owner ratifying or reversing this record; a change to how zone messages are encrypted (ADR-2016, ADR-2028); the pod worker being given a way to refuse unencrypted files in an encrypted zone; an age format v2
repo: nostr-rust-forum
evidence_class:
acceptance_boundary:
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

Written before the implementation; to be completed with it.
