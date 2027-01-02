---
id: ADR-2053
title: A forum agent signs through a policy-enforcing remote signer
date: 2026-12-22
decision_status: accepted
implementation_status: complete
activation_status: inactive
supersedes: []
superseded_by: []
verified_commit: "182b89b76056a1c11e0185d186b7c9319ef4dfa4"
owner: jjohare
review_trigger: a request to sign a kind the default policy leaves out; a request for encryption or decryption with an agent's key; approval switched to automatic on a live forum; a change to NIP-46 or NIP-49; a second agent on one signer
repo: nostr-rust-forum
evidence_class: source+test
acceptance_boundary: The crate and its tests, run with generated keys against relays in the test process on loopback. It does not establish that any agent's real key is installed, that a signer runs anywhere, that a public relay carries its traffic, or that the live forum relay accepts a post made this way.
---

# ADR-2053 — A forum agent signs through a policy-enforcing remote signer

> Owner decision, 2 January 2027: accepted as built. It is not deployed.

## Context

The forum's support agent posts under its own key. The runtime that held that key as a plain environment variable is
retired, so the agent has drafted replies it cannot sign. Giving the key to the agents that draft would let any of them,
or any text that steers one, post anything as the agent: change its profile, send messages, answer governance cases.

What existed did not fit. The kit's `Signer` trait holds a key in the calling process. Stratum's `stratum-signer` keeps
keys apart, but by design it signs only fixed purposes, has no network and refuses arbitrary events. The upstream
`nostr-connect` signer speaks the protocol, but offers one yes-or-no hook: no queue, log, reasons or limits, a reusable
connection secret, and it stops serving when a message is not valid JSON.

## Decision

1. **A separate signer process holds the key and enforces a written policy.** It is the crate
   `crates/nostr-bbs-agent-signer`. The policy is an allow list; what it does not name is refused.
2. **The protocol is NIP-46**, over kind 24133 and NIP-44 version 2, with no extension. Messages use a second key that
   the signer makes, so the agent's key only signs.
3. **The key is stored as a NIP-49 `ncryptsec` file** in a directory only the signer's user can enter. `init` takes it
   from a person on a terminal. A passphrase needs 15 characters and is checked against a short list of known ones. No
   command, argument or environment variable takes a private key, and no method or
   command returns one. The passphrase is typed at start, or read from a private file a service manager provides.
4. **Defaults.** Kind 42, replies only, in named sections. Every post waits for the owner. 4,000 bytes, 2 mentions,
   3 posts a minute, 20 an hour, 60 a day. `created_at` within 5 minutes before and 1 minute after the signer's clock.
   Only `e` and `p` tags, holding an id and a marker and no other text. Kinds 1 and 7 are allowed
   where a section's entry names them.
5. **Kinds that govern or speak for the agent elsewhere** (profile, relay lists, deletion, messages, moderation, HTTP
   sign-in, and 31402 proposals) need an entry in `extra_kinds` and in the client's own grant, and always wait for the
   owner, whatever `approval` says. **31403 decisions are never signed**; a policy naming that kind does not load.
6. **Relay sign-in (22242)** is signed without waiting, only for relays named in `auth_relays`.
7. **No encryption or decryption with the agent's key**, and no setting for it. Decryption would let a client read every
   private message and zone key the agent has been sent. If a use appears it needs its own decision.
8. **Clients are listed by public key.** Each also proves a secret that works once, within an hour. A client can be limited to zones and
   kinds, can expire, and is refused from its next request once revoked. Its waiting requests are deleted then, and adding
   its key again does not bring them back.
9. **The signer computes the event id.** A client's id or author that disagrees is refused. The same draft within a day
   returns the same signed event, so a retry never posts twice.
10. **Each request and outcome is logged**, and the line for a signature is on disk before the signature is released. If
    the log cannot be written, nothing is signed. The log holds no content, secret or key. It rotates at 8 MiB, keeps
    seven older files, and never drops entries from the last day, because the rate limits are rebuilt from it.
11. **What the owner approves is what is signed.** `approve` shows the event with its final date and id, and the owner types
    the start of that id. The approval file, which must not exist before, holds the request id, the event id, the date and
    the time. The signer computes the event id again from its own stored copy and signs only on a match. An approval
    lapses after 15 minutes, and one found at start is discarded. A denial wins, and is remembered for a day. With
    `approve_with_passphrase` the approval also carries an event signed with the transport key, which only the passphrase
    unlocks. That is an extra step, off by default, and not a boundary.
12. **Text a person cannot see is refused**: control characters except line feed and tab always, and invisible, direction
    and private-use characters unless `allow_hidden_characters` is set. Whatever the program prints passes through one
    escaping module, so nothing in a post, tag, name or relay message can send a terminal a control sequence.
    Characters are judged by a crate with fixed Unicode data, so the answer does not change with the compiler.
    **Nor may it pass for the program's own lines, or scroll away.** Text stands behind a margin in rows of 76 columns at
    most. A narrower terminal would break those rows again, so `approve`, and `pending` on a terminal, refuse to show
    anything there or where the size is unknown. `approve` shows a page at a time, checks the size again for each page and
    before it accepts the answer, and asks its question only after the last page. The number of rows stands before and
    after the text. The program believes the size the terminal reports.
    **Only `approve` changes the terminal's mode**, and puts it back. It asks questions, and runs only with input, output
    and errors all on a terminal. `pending` asks nothing and never changes a mode, whatever its input or the controlling
    terminal are: with its output in a pager or a file, the terminal is another program's. On a terminal it ends each row
    with a carriage return instead.
    **A kanban request (kind 31402) is summed up beside the question**: card, board and target column, from the same tags
    that are hashed into the event id, with a warning for a tag that is repeated, has no value or is cut in the summary.
    The card and the board have two rows each, because a board's address does not fit one, so an ordinary request carries
    no warning. That sets the smallest window to 11 rows.
    `refuse_unclear_requests` refuses the first two. It is off by default and on in the runbook's example.
    **Relays cannot flood the owner's log or each other.** What one relay can make the signer print is cut to 300
    characters a line and ten lines a minute. That an answer was not delivered has ten lines of its own. Each
    relay has its own inbox, and they are read in turn. An inbox holds 256 messages of at most 136 KiB, so one relay can
    make the signer hold 34 MiB.
    **An event leaves only after its log line and the event itself are on disk.** If the signer is killed after that, it
    gives the kept event to the client when it runs again; `pending` and `approve` say it is already signed and offer no
    other. If it is killed between the log line and keeping the event, that event never left, and the request waits for
    the owner again. A kept event is used only if its id and signature are good and it is the agent's own.
    **The signer never posts.** It answers the client, and the client posts. If the client is gone, nothing reaches the
    forum until it asks again, so the owner looks there to know.
    **A denial wins.** The waiting request is cleared before its event leaves, under a lock that `deny` also takes. So a
    request that still waits has reached nobody: `deny` writes the denial, destroys the kept event and only then answers.
    Once the request is cleared the client may have the event, and `deny` refuses and says so.
13. **The operating system user is the boundary, and the program checks it.** It refuses to run as root, or if others can
    write the user's home, the policy, any state file or a directory above them. Links are refused.

**Where it lives.** This repository, because the policy is about this forum's kinds, tags and sections, and the event,
thread and encryption code it reuses (`nostr-bbs-core`) is here. Stratum already depends on `nostr-bbs-core` from
crates.io and can take this crate the same way if it is published. A private deployment repository would not fit: it holds no Rust.
Extending `stratum-signer` would have broken its central rule, that no method signs an arbitrary event.

## Threat model

| Threat | What stops it |
|---|---|
| A drafting agent, or text that steers it, tries to take the key | It never has it: another process and another user, and no export |
| It tries to post elsewhere, or as something other than a reply | Policy: kinds, sections, threads, tags |
| It floods the forum or notifies everyone | Rate, size and mention limits, which survive a restart |
| It hides text from the person approving | Decisions 11 and 12: refused by policy, and written out on the screen, behind a margin, page by page |
| It changes a request after approval, or repeats a denied one | The approval names one event id; denials are kept |
| Another user edits the policy, client list or queue | Owner, mode, link and directory checks before use |
| A stranger or a relay sends, replays or alters requests | Client list, signatures, a 5-minute window, each message read once |
| The relay reads requests | NIP-44. It still sees which two keys talk, when, and roughly how much |
| The key file is copied | scrypt and XChaCha20-Poly1305 under a passphrase of at least 15 characters |
| Another process of the same user reads memory | Core dumps and debugger access are switched off on Linux |

**What it cannot protect against.**

- **A compromised host.** Root, or anyone who can act as the signer's user and learn the passphrase, has the key. That
  user can also approve requests and rewrite the log: an approval file holds nothing secret. The program cannot see who may
  become that user.
- **An allowed client that posts bad content within policy.** With `automatic`, wrong or unkind text in an allowed
  section is signed. Manual approval is the only check on meaning.
- **Reading as the agent.** A client allowed to sign in to the forum relay can read what the relay shows that agent.
  Encrypted content stays unreadable without the keys. A session already open outlives the client's revocation; the runbook
  says how to end it.
- **A wrong section in a reply.** The signer does not fetch the post being answered, so it cannot confirm that it is in
  the named section. The relay checks that.
- **The key's past.** The key was used elsewhere before. Installing it here does not undo any earlier copy.

## Consequences

- An agent can post in named sections with a client key that is cheap to revoke. The owner reads each post first until
  they decide otherwise.
- Someone must run the signer, under its own user, and must type a passphrase after each restart or hand it to a service
  manager.
- A relay that accepts kind 24133 from unlisted keys must carry the requests. This kit's own relay does not.
- Encrypted zones are out of scope: the signer signs what it is given, and does not hold zone keys. The relay refuses
  plaintext there.
- The only packages new to the workspace are `rpassword` and its helper `rtoolbox`. NIP-44, NIP-46 messages and NIP-49 come
  from the workspace's own `nostr` 0.44. The relay connection is a small module over `tokio-tungstenite`, as in the kit's
  other native services, because the 0.44 relay crates are unmaintained and those of 0.45 bring in open advisories.
- A joined emoji (family, profession) holds a zero-width joiner, so the default policy refuses it.

## Verification

At `verified_commit`: `cargo test -p nostr-bbs-agent-signer`. The tests cover the policy as a table; every refused
method; the id, author, replay, rate, approval, revocation and log rules through encrypted messages; the published
BIP-340, NIP-44 and NIP-49 vectors and the NIP-46 example flow; the approval screen on terminals of 40 to 80 columns; and, over in-process relays, a NIP-46 client built only from the
`nostr` crate, a post published behind a relay sign-in, and a relay that restarts. A `wss://` address is shown to open a TLS
handshake; no TLS relay was used. No real key, live relay or live forum was used.
