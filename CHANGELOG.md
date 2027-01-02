# Changelog

All notable changes to this project will be documented in this file.

The format is loosely based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project tracks its architecture decisions in [`docs/adr/`](docs/adr/).

## [Unreleased]

**Changes**

- **A sanction covers what is public in a member's pod**, `nostr-bbs-pod-worker`, `nostr-bbs-rate-limit`,
  `nostr-bbs-relay-worker`, `nostr-bbs-client-core`. No schema change.
  - While a member is suspended, silenced, banned or muted, nothing public is added or changed in their pod, by them or by
    anybody they gave access to it: files that everyone or every signed-in agent may read, files in a zone, and access rules
    that make something public ([ADR-2059](docs/adr/ADR-2059-a-sanctioned-member-changes-nothing-public-in-a-pod.md)).
  - Reading, private storage, taking files away and access rules that make nothing public are as before.
  - Deleting an access rule is judged by everything it decided, and by the rules that hold for it afterwards.
  - A pod is made for them only when they never had one, nor stored anything; it leaves the name they chose off the public
    card. Whoever takes their pod away while under a sanction gets a new one when the sanction ends.
    Of several requests at once one makes it.
  - Everybody's new pod has its open access rules before anything else is stored in it, and one that its owner deletes is not
    put back by another request for the same pod.
  - The answer is `403` with the reason `account_sanctioned`, to somebody else `pod_restricted`, and for a pod that is not
    made again `pod_not_remade`. When a sanction cannot be
    looked up it is `503`. The forum tells the member that their account is restricted.
  - `nostr-bbs-rate-limit` has a new module, `ban_mute`, with the rule on bans and mutes that the relay had to itself.

## [1.0.0-beta.31] — 2026-12-31

**Changes**

- **Another account's stored key is removed from a device only after a question**, `nostr-bbs-client-core` (both clients). No
  relay or schema change.
  - Signing in with an extension, a passkey or a key, creating an account, a sign-in code and the installed app's own key all
    ask first when this browser holds a key of another account: "Another account is stored on this device". The question names
    nobody. It says that the key can be got back only with that account's recovery key or passkey. Cancel, the first choice,
    changes nothing.
  - An installed app's key that was stored without its account is matched to its account. One that cannot be matched counts as
    another account's. A key record that no valid boot profile names cannot be opened by any app: it is nobody's key for this
    rule, and is replaced without a question.
  - An installed app's key is written in one step with its boot profile, and only if the account is still the one signed in
    on this device and the app stored there is still the one that was there when the page asked.
  - The installed app asks before it opens as its own account in a browser where another account signed in last.
  - Logging out removes the stored keys of the account that logs out: in the browser, in the window and in the installed app.
    Another account's key stays where it is until a sign-in asks and the member goes on. Until then it signs nobody in but
    its own account, and no page says whose it is. A key whose account cannot be told counts as another account's.
  - A log-out waits up to half a second for the installed app's key to go. No app opens with that key from then on, and the
    next page opened in this browser removes one that takes longer. A page load removes no other key.
  - A key kept for one window only is seen by that window only, so the question about it is asked there. It goes when the
    window closes.
  - A page that loads with another account's key kept beside the saved session ends that session, says so and leaves the key.
  - The session is stored before the key, and the key only beside its own session. When the browser refuses to store them, the
    member is signed in until the page is closed.
- **A first profile is published only with a name**, both clients. When the member has typed no name in this session
  and their profile has none, nothing is published and the page asks for a name, with a link to Settings. A key pair made in
  the BBS without a name has none.
- **The BBS shows nothing of an account that is only stored on the device**, `nostr-bbs-bbs-client`. While nobody is signed in
  its header, Settings, notifications, bookmarks and wallet are a visitor's. Settings says that an account is stored on this
  device and offers every way to sign in.
- **A page's timer that fires after the page has been left does nothing**, both clients. This covers the login page, a note,
  the events list and two admin lists.
- **The relay socket always belongs to the account on the page**, `nostr-bbs-client-core` (both clients) and the forum's
  `/connect` page. No relay or schema change.
  - Switching account signs the first account out and opens a fresh page for the second
    (`zone_crypto::sign_out::SignOut::switch_to`). Zone keys of the first that the relay has just given back are removed and
    the others stay under its own key. The page says nothing about them. No other sign-in replaces an account that is signed in.
  - A sign-in over an account that is locked on the device signs that one out: its name, picture, alerts, notification list
    and last place are removed. Its drafts, read marks, followed topics, bookmarks, recent searches, mutes and zone keys stay
    under its own key until it returns.
  - A stored name and picture belong to one account and are never shown, kept or published for another. A page writes to the
    stored session of its own account only, and logging out there ends no other account's session. Names stored by earlier
    versions are read again from the member's profile.
  - Mutes, recent searches, the cached section list and an administrator's notices of new members are kept per account.
    Mutes made before this go to the account the browser holds. The muted list in Settings is the one that is applied.
  - The connection checks this itself: on a socket signed in as another account it sends and delivers nothing, closes it and
    signs in again (`RelayConnection::belong_to`). A signature by another account is not sent.
  - An extension is asked to sign in unprompted at most once per connection, and not on a new one while the last request
    made of it is unanswered. After a refusal, a return to the page
    asks again only when a minute has passed since the extension answered.
  - A signature more than 590 seconds old is not sent, because the relay takes none over ten minutes old. The extension is
    asked once more at that moment. If that does not sign in either, the page says so and only its button asks again.
  - An extension that writes its key, ids or signatures in capitals can be used, and so can a session stored with its public
    key in capitals. An answer that is not a valid signature has
    its own message (`relay::sign_in::SignIn::{SignerInvalid, SignerLate}`).
- **A new version of a board card carries every tag that no field of the card speaks for**, unchanged and in order,
  `nostr-bbs-core`, `nostr-bbs-client-core`, both clients. A tag that still says the same keeps its extra values, such as
  the relay named beside an assignee. Tags the fields speak for are written once, from the fields.
  - Breaking for Rust callers: `KanbanCard` and `CardInput` have a new field `tags`. Start a new version from
    `KanbanCard::to_input`; for a new card leave `tags` empty.
  - An edited card keeps its expiry, and the forum's edit form shows the date. A deletion carries no expiry over: it does not
    lapse and let an older version of the card show again.
- **On the BBS agents page a card is made once for each request and follows its case from there**, `nostr-bbs-bbs-client`. A
  rationale or delegate being typed stays when receipts, risk levels, other requests or decisions on other cases arrive. A
  decision on the same case takes the card and what was typed on it away. A newer version
  of a request is a new card, because the words were about the one shown. What is typed also stays when the member opens
  another tab of the page and comes back, and a case stays listed while something is typed for it, even when its risk level
  turns out to be a hidden one.
- **In the BBS, a post sent again after no answer goes to the same topic with the same quote**, `nostr-bbs-bbs-client`. A post
  with another quote is a new one.
- **In the BBS, the post a reply quotes is part of its draft**, `nostr-bbs-bbs-client`. It is there again with the text when
  the member comes back to the topic, also after a reload, and a quote the member has removed stays removed.
- **Only a private message that arrives after the member asked the poker house is taken for its answer**,
  `nostr-bbs-client-core`.
- **An answer is built only from events its reader may read**, `nostr-bbs-relay-worker`. No schema change.
  - Reports (kind 1984), channels and posts of a zone (40, 41, 42), private messages (4, 13, 14, 1059) and moderation events
    (30910 to 30916) do not count towards a limit or a count for anyone who may not read them, whatever the filter selects by
    and whether or not it names a kind. Who may read what is unchanged.
  - A `COUNT` of messages that sit in more than eight channels is of what its reader may read, up to 10,000; more are given as
    `approximate`.
  - `GET /api/profile-stats` takes the newest 5,000 posts that the reader may read.
- **Members and the services the operator has configured send private messages to members**, `nostr-bbs-relay-worker`. No
  schema change ([ADR-2058](docs/adr/ADR-2058-members-and-configured-services-send-private-messages.md)).
  - Whoever is signed in on the connection has to be a member, a device key of one, an admin or a key of the `[[ingress]]`
    list, for kinds 4, 13, 14 and 1059. Nothing changes for members.
  - A gift wrap for `[[ingress]]` recipients only, such as a website's form, is taken from anyone, as before.
  - With `AUTH_MODE=allowlist`, a connection signs in before it sends a private message to a member.
  - The signed-in key is read once for each event.
- **A refusal, a count and a section's figures are not built from what their reader may not read**, `nostr-bbs-relay-worker`. No
  schema change. Who may read, write and delete what is unchanged, except that nobody writes about a report.
  - A member's refused deletion has one answer, whatever it names: `restricted: members delete only their own events that this
    relay holds; ask a moderator for others`. It replaces three texts; a client that matched one of them needs the new one.
  - A reaction, comment or report that names a report is refused as one that names an unknown event, for everyone. A
    reaction or comment stored before is read by its writer only. The admins still read every report.
  - A `COUNT` of a channel's or a topic's messages looks at whether the channel is open to its reader before it counts.
  - The limits of `SECTION-STATS` count only messages of the section. Reactions no longer turn a topic's figures into
    unknown ([ADR-2038](docs/adr/ADR-2038-one-request-returns-a-section-s-topic-stats.md)).

## [1.0.0-beta.30] — 2026-12-30

`nostr-bbs-core`, `-config`, `-mesh` and `-rate-limit` are published at this version. `-core` gains
`nip98::create_token_with_nonce`; no public item is removed or changes its signature. The other three have no source change and
move to keep one version.

**Before deploying**

- The relay adds the table `topic_reply_counts` and two triggers on `events` on its first request (migration 0022). Nothing
  is applied by hand.
- **Bind the relay's database to the search worker** before deploying it: a `[[d1_databases]]` entry `RELAY_DB` with the relay's
  database, the same as the pod worker's. Without it `/search`, `/embed`, `/ingest` and `/admin/purge` answer 503, `/status` names
  it under `missingBindings`, and nothing else changes. Members' search does not use these routes. A deployment without a search
  worker has nothing to do.

**Changes**

- **A section's reply counts are kept, not counted again each time**, `nostr-bbs-relay-worker`. New table
  `topic_reply_counts` with two triggers on `events` (migration 0022); the relay creates them itself on its first request
  after a deploy.
  - Counting every topic's replies for each `SECTION-STATS` answer was three quarters of the relay's database time. The
    triggers now add and take away as posts are stored and removed, by whatever path ([ADR-2057](docs/adr/ADR-2057-the-database-keeps-each-topic-s-reply-count.md)).
  - A topic is counted once, when it is first listed. A topic with replies that expire, or with something dated ahead of the
    relay's clock, is still counted live.
  - A topic that passes 1,000 replies after it was first counted keeps an exact count instead of losing it.
- **Threads open without freezing the page or being turned away**, `nostr-bbs-client-core`, `nostr-bbs-forum-client`,
  `nostr-bbs-relay-worker`. No schema change.
  - The wallet validates its chains in slices of 8 ms and hands the page back between them (`wallet::chain::Replay`). Every
    post loads the chains for its tips, and validating one of 8.9 MB in one go froze the page for over half a minute.
  - A `TOPIC-PAGE` request that finds both walk slots taken waits for one, with at most 64 waiting, instead of being refused
    at once with "try again".
  - The client asks again after 0.7, 1.5 and 3 seconds when the relay answers `error` or `rate-limited`, and shows "This page
    could not be loaded" only after the last.
  - The service worker leaves requests it has no use for, such as the manifest, to the browser. A dropped one was an uncaught
    "Failed to fetch" in `sw.js`.
- **An admin's standing on the search worker**, `nostr-bbs-search-worker`. No schema change. Its four admin routes take an admin
  of `ADMIN_PUBKEYS` who is neither suspended nor silenced, by the rule of the other workers. The worker only reads the relay's
  database.
- **The owner of a pod puts right an access rule that cannot be read or is missing**, `nostr-bbs-pod-worker`. No schema change.
  - A stored rule that is broken, too large or refused by the parser lets nobody in. The pod's owner, by the key the pod is
    named for, may put a rule that can be read over it, at a folder, a file or the pod's root, and may delete one that is not
    the root's.
  - Where a pod has no rule at its root, or only one that cannot be read in the older key-value store, the owner may put one
    there. An older rule that can be read stays in force.
  - A pod's root and the rule there are not deleted, by anybody: `405`. Another rule is put over the old one. Both name the
    methods they take in `Allow`, and what they take in `Accept-Post` or `Accept-Put`.
  - Nobody else may do any of this, and until then every read and every other write is refused, the owner's too.
  - A rule that can be read stands, also one that leaves the owner out. The new rule must leave the owner in control, as always.
  - A repair goes over what it was let through for. If that has changed meanwhile the answer is `409`.
- **An admin's standing, further**, `nostr-bbs-relay-worker`, `nostr-bbs-auth-worker`, `nostr-bbs-pod-worker`. No schema
  change.
  - A report (kind 1984) is shown to its writer and to admins in good standing, whether it is asked for, counted or sent as
    it arrives.
  - Writing or deleting a zone's search files in a pod is refused to whoever is suspended or silenced, an archivist too.
  - What takes an admin is refused with "try again" when the relay cannot look up who is one: decisions, group actions,
    topic groups and encrypted originals.
  - A rationale check on a case that is kept from the caller, and on one that does not exist, have the same answer also while
    the admin lookup fails.
- **Each signed request has its own token**, `nostr-bbs-core`, `nostr-bbs-client-core`, `nostr-bbs-zone-migrate`,
  `nostr-bbs-search-build`. `nip98::create_token` and `sign_request_header` add a `nonce` tag, so the same request sent twice
  in one second has two tokens; `nip98::create_token_with_nonce` is new. `create_token_at` is unchanged.

## [1.0.0-beta.29] — 2026-12-27

`nostr-bbs-core`, `-config`, `-mesh` and `-rate-limit` are published at this version. `-core` and `-rate-limit` each gain a
module, `admin_standing`, and none of the four changes or removes a public item. The four move together, to keep one version.

**Before deploying**

- Deploy the relay, auth and pod workers of this version together: they share the rule on an admin's standing.
- Check that the relay's three lookup indexes exist (section 4 of
  `docs/runbooks/applying-pending-relay-schema-changes.md`).

**Changes**

- **`candle-core` and `candle-nn` 0.11.1, and `zip` 9.10.1**, `nostr-bbs-sealed-search`. Existing search indexes and the
  published model file stay valid (`docs/runbooks/sealed-search-incremental.md`). Building the index builder needs Rust 1.94;
  everything that ships builds with 1.89.
- **`stratum-node-core` and `stratum-animation` 0.1.0-alpha.31**.
- **`solid-pod-rs` 0.5.0-alpha.30**, still a caret requirement.
- **What a suspended or silenced admin cannot do**, `nostr-bbs-relay-worker`, `nostr-bbs-auth-worker`, `nostr-bbs-core`,
  `nostr-bbs-rate-limit`. No schema change.
  - On the relay, their requests to change these are refused, as their events are: who is a member or an admin, groups,
    suspending and silencing, notes, zone keys, topics, and what is shown.
  - The one exception: when no other admin is in good standing, an admin can lift their own suspension or silence. The admins
    of `ADMIN_PUBKEYS` count as admins here. So a relay always has an admin who can act.
  - These admin routes of `nostr-bbs-auth-worker` follow the same rule when they write: admins, members, moderation,
    registrations, groups, welcome, web of trust, governance and epoch keys. On a route that is open to others too, such an
    admin has only the rights everyone has. Lifting a state is done on the relay.
  - A key registered as a device key cannot be made an admin. One that is both answers for its owner, whether or not
    `DEVICE_KEYS_ENABLED` is on, `ADMIN_PUBKEYS` included.
  - A device key answers for its owner's suspension, silence, ban or mute after it is revoked too, and keeps a suspension or
    silence when its owner is deleted. Revoking stays open to a sanctioned member, for a lost device. A device key cannot
    register device keys.
  - The rule is in `nostr-bbs-core` (`admin_standing`), and what it reads in `nostr-bbs-rate-limit` (`admin_standing`).
  - When the relay cannot look up a suspension, a silence or the owner of a device key, it refuses with "try again", as it does
    for a ban. The admin routes then answer `503`.
- **The same rule for the pod worker, and for what is read about members**, `nostr-bbs-pod-worker`,
  `nostr-bbs-relay-worker`, `nostr-bbs-auth-worker`, `nostr-bbs-core`, `nostr-bbs-rate-limit`. No schema change.
  - A suspended or silenced admin sets no pod's storage limit, provisions or tears down no pod of another's, settles no
    payment reservations and deletes no file of another's in a zone. Their own pod stays theirs.
  - Notes on a member, the audit log, moderation actions, the lists of reports and registrations are read by an admin in
    good standing.
  - An admin's device key needs an owner who is a member, or an admin of `ADMIN_PUBKEYS`: without one it is no admin in
    good standing, and is refused as a suspended admin is.
  - An admin entry that is not a key in lower-case hex signs in nowhere and is not counted as an admin in good standing.
    If the only other admin has lost their key, the operator lists a new key in `ADMIN_PUBKEYS`.
  - When it cannot be looked up whether somebody is an admin, the answer is `503`, to try again.
  - In a pod's zone media, a revoked device key answers for its owner's suspension, and a device key that cannot be looked
    up is `503`.
- **Kanban: nobody decides on their own request with a device key**, revoked or not, `nostr-bbs-relay-worker`.
- **A member who has just been given a group is not told that a board is unknown**, `nostr-bbs-relay-worker`. Before that
  refusal the relay reads the member's groups again, once. Groups that cannot be read are "try again".
- **What names something the relay cannot place is its author's**, `nostr-bbs-relay-worker`. No schema change.
  - A reaction or comment on something this relay no longer holds is shown only to its writer, and so is one the relay cannot
    place for another reason. Admins do not see it. They still read every report.
  - So once a private message is deleted, what was said about it is shown only to whoever said it.
  - The lookups for one answer are ordered and bounded.
  - A card on a board that is not stored, or that its author may not read, is refused as "referenced event unknown", as a
    comment on that board is. So is an agent intent, approval request or calendar event about one. When the author may read
    the board, a wrong zone tag is refused as before.
- **Copy a post's text together with its link**, `nostr-bbs-forum-client`. On a touch screen, swiping right on a post still
  copies its link. Swiping further, past a stretch where the card resists the finger, copies the post's text as a Markdown
  quote with the link under it. With a mouse, hold the post's Link button until "Copy text and link" shows and let go; moving
  off the button first copies nothing. Holding the space bar on the focused button does the same. Topic rows and the BBS are
  unchanged.
- **A post or topic row can be swiped any number of times**, `nostr-bbs-forum-client`.

## [1.0.0-beta.28] — 2026-12-27

`nostr-bbs-core`, `-config`, `-mesh` and `-rate-limit` are published at this version. `-core` gains two public items,
`BANNED_OR_MUTED_REFUSAL` and `is_banned_or_muted_refusal`, and none of the four changes or removes any. The four move
together, to keep one version.

**Before deploying**

- Check that the relay's three lookup indexes exist (section 4 of
  `docs/runbooks/applying-pending-relay-schema-changes.md`).
- Set `AUTH_MODE = "nip42"` on the relay, as the templates do. The rule on sanctions assumes it (ADR-2055).

- **A sanction holds for a member's keys and connection, and a banned or muted member publishes only their own lists and
  settings**, `nostr-bbs-relay-worker`, `nostr-bbs-core`, clients. No schema change.
  - A suspension, silence, ban or mute holds for the event's author, the owner of a device key, and whoever is signed in on the
    connection, whoever signed the event. A sanctioned member can still read and sign in.
  - Suspended or silenced: every event is refused, an admin's too.
  - A device key answers for its owner from the moment it is registered.
  - Banned or muted: they can still save their contacts (kind 3), relay lists (10002), message relays (10050) and application
    data (30078), and use remote signing (24133). Every other kind is refused, profiles (0) and private messages (1059)
    included, and so is any kind the relay does not know. Admins are exempt.
  - A ban and a mute allow the same. A ban ends when it is lifted; a mute also ends at its end time, if it has one.
  - The refusal of a banned or muted member is final: "blocked: a banned or muted member cannot publish this". When the relay
    could not look a ban up, the refusal says "try again" instead.
  - The clients do not send a profile refused for a ban or mute again, and say only that a change was not saved.
- **New cards and events get random names**, `nostr-bbs-bbs-client`. The BBS client makes them with the shared builders, as the
  forum client does. Cards and events stored earlier keep their names and work as before. A new event also carries the tag
  `t` = `calendar-event`, as the forum client's events do.
- **A signing extension is asked for little that nobody pressed for**, `nostr-bbs-client-core`, the forum client and the BBS
  client. No relay or schema change.
  - Read marks and followed topics are read from the relay and written back at the end of a run the member starts ("Check
    my keys", or the button that opens messages), whose number of requests includes them. With "Open new messages
    automatically on this device" on, they sync by themselves. With neither, they stay on the device.
  - A failed read of the case list or of receipts, on the governance page and the BBS agents page, is made once and has a
    "Try again" button. An extension is asked for one case's receipts at a time.
  - With an extension, an administrator's member list is read by itself only when that choice is on. Otherwise one read is
    part of the run the member starts, counted on the button, and the bell gives its notices then. With neither there is no
    notice; the admin page shows new members and says how to turn notices on.
  - An extension signs a member's first profile only in a run they start, after the relay has said that there is none. It is
    not asked on a page load.
  - With an extension, the poker table asks the house for its tables when the member presses "Ask the house" (in the BBS,
    "Ping house"). Opening the table asks the extension for nothing.
- **A form can be left while the relay takes its time**, `nostr-bbs-client-core` (`relay::{not_done, unless_kept}`,
  `stores::unanswered::send_same`), the forum client and the BBS client. No relay or schema change.
  - A forum reply that is refused, or not answered, after the member has left the topic is kept as that topic's draft, and
    the message says so. The reply box keeps a draft on the device while it is written, as the section chat does.
  - A refused reply comes back above what was written since, also when the new text contains it.
  - The reload onto a new build of the forum waits while a reply is on its way, so that one that is refused is kept.
  - In the BBS, "Send" is off for a text that is on its way, also after the member has left and come back, and a box that
    still holds a post is cleared when the relay accepts it. When the relay does not answer, "Send" sends the same event
    again, of which the relay stores one. This holds until the page is reloaded.
  - An edit, an event or a forum topic that fails after its form has closed is not kept; the message says so.
  - When the relay does not answer, the message says that there was no answer, and to check before sending again.
  - The BBS says that a post was deleted only once the relay has accepted the deletion, and shows a refusal.
  - The message page can be left while it loads.
- **A member's profile and lists are read before they are replaced**, `nostr-bbs-client-core` (`replaceable`), the forum
  client and the BBS client. No relay or schema change.
  - The relay keeps one profile (kind 0), one relay list (10002) and one DM relay list (10050) per member. When it signs a
    member in, the forum publishes the first two only if the relay says that there is none, and leaves an existing one as
    it is. A read that fails counts as "not known", and nothing is written. An extension is not asked for a relay list.
  - The nickname page and the DM relay list change what is there and keep the rest. Settings does not save over a profile it
    cannot read, or on an answer from before the relay signed the member in.
  - The nickname page, Settings and the BBS profile page keep every tag of the profile they replace, known to them or not,
    and date the new one later than it. Settings and the BBS say that a profile is updated once the relay has accepted it.
  - The private copies (read marks, followed topics, inbox key, grant ledger) take "none" only from a signed-in answer.
- **DREAM on `sidestr:dream` beside testnet5: a third pinned wallet chain**
  ([ADR-2054](docs/adr/ADR-2054-dream-moves-to-sidestr-dream-beside-testnet5-as-a-third-pinned-chain.md)),
  `nostr-bbs-client-core`, both clients. DREAM is issued again on `sidestr:dream` (parent `tbtc5`, supply
  1,000,000,000, asset id `8580a27d…a97c`, addresses `dream1…`). The wallet pins it beside the two older chains, which
  are unchanged; nothing is offered until a deployment names it in `SIDESTR_CHAINS`, and absent that key the wallet is
  still `sidestr:dreamlab` alone. To move, list `sidestr:dream` and leave `sidestr:dreamlab` out; to go back, edit the
  list. DREAM held on the old chain is a different asset and does not move. New constants `TBTC5_*` and the pin
  `DREAM_TBTC5` in `wallet/chain.rs`; `CHAIN_ID`, `DREAM_ASSET_ID`, `DEFAULT_MIRROR` and `DREAMLAB` keep their
  meaning.
- **A chain without a faucet shows none.** `Pin` and `ChainProfile` gain `faucet: bool` (code that builds a `Pin` by hand
  must now set it): `true` for the two older chains, `false` for `sidestr:dream`. There the wallet page, the BBS
  wallet, the tip panel and the poker table offer no faucet and say that a member who holds the asset can send some,
  and `WalletStore::request_faucet` refuses without publishing. `sidestr:dream` has no poker house seat either:
  `nostr-bbs-poker-citizen` and `nostr-bbs-sidestr-admin` still pin the two older chains.
- **The explorer link is shown only for chains the explorer can show.** `Pin` and `ChainProfile` also gain
  `explorer: bool`: `true` for the two older chains, `false` for `sidestr:dream`, because sidestr.com/explorer has no
  testnet5 in its parent table and reports `unknown parent "tbtc5"` for it. There the wallet page's "How this works"
  links to the chain's document on its mirror instead. Set `DREAM_TBTC5.explorer` to `true` when the explorer knows
  testnet5.
- **A deployment that stops offering `sidestr:dreamlab`** no longer shows what was read from it: balances, DREAM tip
  totals on posts, wallet activity, pending transfers and unsettled hands there. The data stays on the old chain and
  in each browser, and returns if the chain is offered again.
- **`sidestr-core` 0.4.4, `sidestr-wallet` 0.5.4, `sidestr-agent` 0.6.1** are required by `nostr-bbs-client-core`,
  `nostr-bbs-forum-client`, `nostr-bbs-poker-citizen` and `nostr-bbs-sidestr-admin`: the first versions that read a
  chain beside `tbtc5`.
- **A reaction, comment or report belongs where everything it names belongs**, `nostr-bbs-relay-worker`. No schema change.
  - It names a thing by an `e`, `E`, `q`, `a` or `A` tag, holding an event id or an address, or by a board's address in a
    `board` tag. The author in an address may be in capitals; its last part is compared exactly. At most eight things may
    be named.
  - It is read by those who may read all it names, whenever it was stored. That holds for posts, boards, cards, calendar
    events and their answers, what quotes a board or card, private messages (their sender and recipients) and moderation
    events. Admins also read every report, so a recipient can report a message they received.
  - Writing one takes the same. Reacting to or commenting on a post, board, card or calendar event also takes write access to
    its zone. A calendar event must be shown in full, not as a busy time. An encrypted zone takes no readable comment.
  - What the writer may not read is refused in the same words as what the relay does not hold: "referenced event unknown".
    A card outside its board's zone is refused so too. A lookup that failed says "try again".
  - One answer to a read runs at most 50 lookups for this. What is not looked up by then is shown to its author and admins only.
  - For operators, before deploying: lookups by address need `idx_events_replaceable`. The check in section 4 of
    `docs/runbooks/applying-pending-relay-schema-changes.md` covers it, and the relay logs its repair when it is missing.
- **A reaction, comment or report is judged by every post it names, whoever writes it**, `nostr-bbs-relay-worker`. A readable
  comment is refused when any post it names is encrypted. All three are refused when any post named is not on the relay, or
  when more than eight are named. No schema change.
- **The encrypted-post lookups no longer depend on planner statistics**, `nostr-bbs-relay-worker`. Results are unchanged. No
  schema change.
  - Statistics taken on a nearly empty relay could make SQLite read every post to find one. Each lookup by an original id
    (a reply or reaction, a member's or moderator's deletion, a topic's root) now names its indexes and their order.
  - Behaviour change: when the relay cannot look a post up, nobody can act on it, and the refusal says "try again".
  - For operators, before deploying: these lookups need `idx_event_tags_lookup` and `idx_event_tags_event`. Section 4 of
    `docs/runbooks/applying-pending-relay-schema-changes.md` has a read-only check and the statement that puts each one back.
    The relay logs that statement when one is missing. Do not run migration `0004` on a relay in use.
  - The rule not to run `ANALYZE` or `PRAGMA optimize` on an empty or nearly empty relay database has no end: other reads
    still rely on the planner. The entry for 1.0.0-beta.27 said otherwise and is corrected.
- **Every kanban board has a Backlog column**, `nostr-bbs-client-core`, both clients. The clients show one, first, on a board
  that declares none, so boards that exist need no change; a Backlog the owner declared stays where it is. Boards made in
  the forum client declare it. A new card starts in the first column that is neither the Backlog nor approval-gated,
  usually To do; on a board that already declared a Backlog first, it started in the Backlog before. A client from before
  this change does not show the cards in the Backlog of a board that declares none.
- **The new-card and new-board forms open at the top of the board page** in the forum client, not below the columns.
- **The workspace command box in the BBS starts empty after a window key (`T0` to `T5`)**, `nostr-bbs-client-core`, as it does
  after a confirmed window switch. The other keys leave the line as it is.

## [1.0.0-beta.27] — 2026-12-23

`nostr-bbs-core`, `-config`, `-mesh` and `-rate-limit` are published at this version. `-core` changes behaviour as listed
below, and `-config` refuses a zone with an empty id. The four move together, to keep one version.

**Before deploying**

- `ENCRYPTION_ENABLED` is now on in the relay when it is unset. Compare your switches with
  `docs/runbooks/deploy-phase-0-4.md`.
- Coming from beta.25 or earlier, set `ENCRYPTION_ENABLED = "false"` on the pod worker for the rollout
  (`docs/runbooks/encrypted-attachments-rollout.md`).
- Count the boards and cards whose zone tag is empty, and settle them, before deploying the relay. It refuses new versions
  with an empty zone tag, and that rule has no switch (`docs/runbooks/kanban-card-zones.md`).
- Leave `KANBAN_APPROVAL_GATE` at `warn` until steps 1 to 6 of that runbook's deployment list are done.

- **New `check_request_form`**, `nostr-bbs-core`: whether a kanban approval request has the form an approver could sign
  for, judged from its tags alone. `card_to_approve` asks it first and accepts the same requests as before. A `board` that
  is no board's coordinate now reads `CardCheckRefusal::BadBoard`, where it read `NotForThisBoard`, and a request without
  `card_text` reads `TextNotNamed` before anything is said of its case, board or card. A `KanbanBoard` built by hand
  with a key that is not 64 lower-case hex digits is now `BadBoard` too.
  The relay asks `check_request_form`; a `board` that is not `30301:<64 lower-case hex>:<d>` is refused as
  `kanban_request_bad_board`.
- **A write the relay has not answered is no longer called a failure on the kanban boards**, `nostr-bbs-client-core`, both
  clients.
  - After 20 seconds without an answer the message says so, and to check whether the write went through before sending it
    again. A refusal still says that nothing was done, and why.
  - Trying again replaces what was sent, under the same `d`, so the relay stores one: an approval request for the same
    card, column and text, and in the BBS client a new card or a dispatch to an agent as well. The page keeps in memory
    what it sent, with its `d` (a request's is random), until the relay settles it.
  - An approval request is replaced only while no card can name it. Once the relay has stored it and the card is about to
    be marked, asking again makes a new request, so a card never waits for one that was replaced. An approval of a request
    that was replaced is refused, and a request that was already decided on is not replaced: the member is told, and asks
    anew.
  - The buttons for these are off while the relay's answer is awaited.
  - A card is marked as pending on its newest version, so an edit made while the request was waiting is kept. If its text,
    or its pending move, was changed meanwhile, the card is left alone and the member is told.
- **The kanban runbook counts boards and cards that name no zone before the relay is deployed**, and says how to settle one.
  No code change.
### Thread pages: a topic opens on numbered pages of 25 posts (record published; built 2026-11-29)

Decided and recorded in [ADR-2039](docs/adr/ADR-2039-a-thread-opens-on-numbered-pages-addressed-by-the-relay.md) (with its
Departures from the design); requirements and test pointers in [`docs/prd/prd-thread-pages.md`](docs/prd/prd-thread-pages.md);
merged PRs, commits and test counts in [`docs/gap-close-evidence/adr-2039/README.md`](docs/gap-close-evidence/adr-2039/README.md).
Merged as #144, #145, #146, #148, #150 and #151, with #147 as a dependency, and #153; the code has been in the kit since
1.0.0-beta.21. The entries below describe it as built on 2026-11-29. The unit tests passed as the PR bodies report (not
re-run since); no live verification is recorded. Later changes (merged topics, synchronised read progress, forum fixes) are
listed in ADR-2039, "Changes since the build". Deploy the relay before the clients.

- **Relay: `TOPIC-PAGE` verb (#146).** One request, `["TOPIC-PAGE", <id>, {"channel", "root", and one of "page",
  "at":"last", "focus", "after"}]`, is answered once with one page of a topic: up to 25 post ids in order, the topic's
  total and page count, the edits that apply to the page, and where a linked or first unread post lands. The topic root
  is post #1; edits never count; a deletion moves later posts up by one. Admission is the channel read rule REQ uses, and
  a refused reader, a missing channel and a root from another channel get the same `CLOSED` text for a given reader. It
  walks the existing tag index for the channel's kind-42 rows (no migration, no new index) and applies the counting rule
  in Rust, bounded by 30,000 posts, 120,000 index rows visited, 12 MiB of tags and 16 KiB per row; a topic past any bound
  is `too-large`. It keeps each topic's index in memory for 30 s, updated by writes before the writer's `OK`. Advertised in
  NIP-11 as `nostr_bbs.topic_page {verb, version: 1, per_page: 25, walk_cap: 30000, memo_secs: 30}`. Local D1 `rows_read`
  is 3,339 for a 500-post topic and 33,489 for 5,000 (miniflare; production not measured). The tag readers and single
  flight moved out of `section_stats.rs` into `post_rules.rs` and `single_flight.rs`; SECTION-STATS behaves as before.
- **Client core: page logic, store and read marks (#145, #148).** `topics::pages` (selector, counting rule, live
  placement, page cards, paint gate, pager model), `stores::channels::topic_pages` (one page open per topic, body fetch,
  an 8-page cache, live posts, own reply), per-topic read marks on the device (`nostrbbs:topic_read:v1:<pubkey>`, 500
  topics), and one map of one-shot verbs in `relay.rs` shared with SECTION-STATS.
- **BBS client: thread pages (#150).** A thread shows one page of 25 posts (the root plus 24 replies on page 1) with
  `[<<] [<] Page 3 of 9 [>] [>>]` at top and bottom and keys `n`, `p` (next, previous) and `N`, `P` (last, first). Routes
  `#/z/<zone>/b/<channel>/t/<root>?page=N` and `…/t/<root>/p/<post>`. A post's text-art picture sits in a fixed-height box.
- **Forum client: thread pages (#151).** `/:category/:section/:topic?page=N`, `?focus=<64-hex id>` and `#post-<id>`; a
  pager at top and bottom; the container carries `data-topic-page="pending|ready|failed"`, `data-page` and `data-pages`.
  A thread opens at the linked post, else the page in the address, else the first unread post, else its last page. A page
  is painted once; new posts append only to a last page with room and are otherwise announced as "N new replies"; a live
  edit folds in place. Against a relay without the verb, on `too-large`, or after 8 s, a thread shows its newest 25 posts
  as one page with a note and no pager.
- **Forum client: swipe on posts, and row swipe changed (#151).** On touch screens, a swipe right on a post copies a
  link to it and a swipe left subscribes or unsubscribes; a Link button on each post and a Subscribe button in the
  topic heading do the same without swiping. Topic rows in the forum now copy the topic link on a right swipe and toggle
  the subscription on a left swipe (before, either direction toggled; the 2026-11-28 entry below describes that earlier
  behaviour); a signed-out visitor gets no left swipe. Finger only, not while zoomed in. The BBS has no swipe on posts and
  its topic rows still toggle the subscription in both directions.
- **Forum client: fixed picture box (#144).** Images and videos sit in one box 300 px tall whatever their state, and a
  failed link preview keeps its 112 px frame. Measured in headless Chrome against a static harness, not the compiled app.
- **Removed: whole-thread loading and landing code (#150, #151, #153).** Both thread views no longer use the landing and
  re-pin code, the cursor paging or the window. #153 deleted client-core's `topics::landing` (`Landing`,
  `history_settled`, `landing_target`), `thread_events`, `thread_replies`, `ChannelStore::register_topic` and the old-way
  `route_to_list` branch, and moved `post_anchor_id` into `topics::pages`; no behaviour change (client-core is not
  published). `THREAD_WINDOW` and its `window.__ENV__` setting are still in `stores/channels.rs`.
- **Known limit.** A topic past the walk bounds is `too-large` to number, and readers get the newest 25 posts. A chunked
  walk is not built.

- **The admin message count leaves out expired posts before its row limit**, `nostr-bbs-relay-worker`. No schema change.
  - On a relay with more than 10,000 expiring posts, those already expired could take the place of ones that count, and
    the figure came out too low. Below that the count is as before.
  - When more than 10,000 unexpired ones remain, the answer carries NIP-45's optional `approximate` key; the count is
    then a lower bound, and the same each time.
  - For operators: do not run `ANALYZE` or `PRAGMA optimize` on an empty or nearly empty relay database. The schema runbook
    says why. (Corrected after the release: the rule has no end condition.)
- **With a signing extension, the zone-key sync asks for nothing by itself**, `nostr-bbs-client-core` (both clients). No relay
  or schema change; members whose key the page holds see no change.
  - A message is opened once for the message list, the key sync and the check at sign-out (`dm::opening`). Before, the sync
    asked twice for every new message, and once more on every reload while the extension was locked.
  - A new browser therefore shows encrypted posts closed until the member presses "Check my keys" once. Each closed post says
    why and has the button. "Open new messages automatically on this device" covers key grants too.
  - A live poker table opens messages under the same button and switch, which it now shows. Before, it opened every recent
    message by itself. It says hello to the house once, not every eight seconds, and says when a message is waiting or the
    house has not answered; the member can ask again. An older offer does not replace a newer one, whatever order the
    messages are opened in. Of two sent in the same second the later to arrive counts.
  - When the relay refuses a post because the zone has a newer key, "Check my keys" appears and both clients say what to do.
    The BBS showed the relay's own words.
  - A topic, reply, comment, edit, report or calendar event the relay refuses, or does not answer within 20 seconds,
    is not lost, and the reason is shown, in both clients (`RelayConnection::publish_and_wait`). The forum's composer is
    empty while it waits and then has the text again, above anything written since. A second press while a form waits
    sends nothing, and leaving the page meanwhile is safe. Before, the BBS dropped a refused reply and reported an edit as
    published without waiting for the relay, and both clients cleared a refused calendar event.
  - A message that could not be opened is set aside for the key sync too. Before, the sync asked about each one on every load.
  - Grants of keys removed at sign-out are fetched by id at the next sign-in, and stay noted until each is dealt with, for
    at most 30 days. Notes from earlier versions, which have no date, are read too.
  - No message is opened once a sign-out has begun, so the number in its dialog holds.
  - Signing out checks the keys with what was opened on the page, and asks only for the rest.
- **The encrypted-post lookups and the admin message count use the intended indexes**, `nostr-bbs-relay-worker`. Results
  are unchanged. No schema change.
  - Finding the stored post behind an original id, for a reaction, a reply or a moderator's deletion, now checks that
    post's own tags; it could walk every encrypted post's. The count opens only the posts that expire.
  - A test names the index each statement must use, with and without planner statistics, and compares the answers with
    the earlier wording's over generated databases.
- **Kanban approval requests are checked for their form when they are written, once `KANBAN_APPROVAL_GATE` is `enforce`**,
  `nostr-bbs-relay-worker`, `nostr-bbs-client-core`, both clients. No schema change.
  - The relay refuses a request no approver could sign for, by the approver's own rule (`card_to_approve`): a tag said
    twice, blank or missing, a claim to another case or panel, or a board that is none. The builders' requests, and an
    agent's with its result, are stored as before. Whether the card exists and what it says is still the approver's check.
  - While the gate is `warn`, the default, such a request is logged and stored: clients from before the `card_text` tag
    still send them. The runbook gives the order of deployment.
  - The relay refuses a board or card whose zone tag names no zone (`kanban_zone_empty`), admins included. A zone with an
    empty id fails config validation, and the relay leaves it out. `scripts/sql/kanban-empty-zones.sql` counts what was
    stored before; nothing is deleted.
  - Whoever approves a card move is also shown the board's title, in a box of its own.
  - When the relay refuses or ends the subscription for changes, the governance pages say that cards have stopped
    updating, with a button that loads them again.
  - Asking for a card to be moved into an approval column marks it as pending only once the relay has stored the request.
    The BBS client's board waits for the relay's answer before it says that something was done.
  - After a break in the connection the governance pages load every card again.
  - Behaviour change, in force since the approver was first shown the card (KF-80, below): a kanban request has no Amend
    or Delegate button. It is approved as shown, or rejected.
- **The kanban approval gate's log gives reasons only**, `nostr-bbs-relay-worker` (the owner's ruling of 23 December). What
  the gate admits or refuses is unchanged.
  - In both modes its lines name no event, author, board, card or content. A move is now logged as
    `kanban approval gate (warn): would refuse: <reason>`; a log filter that expects an event id before the reason needs
    changing.
  - Two read-only queries find what the lines are about: `scripts/sql/kanban-requests-without-card-text.sql` and
    `scripts/sql/kanban-moves-without-approval.sql`. The runbook says how to read them.
- **`gloo` 0.11 to 0.13**, `nostr-bbs-client-core`, the forum client and the BBS client. No change to our code.
  - The unmaintained `bincode` leaves the lock file, and its advisory exception ends (RUSTSEC-2025-0141).
  - No message format changes. `bincode` came in through `gloo-worker`, which no code here uses; the search worker and its
    page exchange plain JavaScript objects, and the worker does not depend on `gloo`.
  - Only the parts in use are built (`events`, `net`, `storage`, `timers`, `utils`), so `gloo-worker` and its `postcard`
    leave the lock file too.
- **The stated minimum Rust version is 1.89**, was 1.85. Locked dependencies already declare up to 1.89. It stays 1.85
  for `nostr-bbs-ascii`, `nostr-bbs-poker` and `nostr-bbs-emoji-gen`, whose own dependencies declare no more than that.
  A new CI job checks the locked tree with both; everything else in CI uses the current stable Rust.
  With 1.89 stated, clippy asks for a few newer standard methods; the code uses them, with no change in behaviour.
  - For users of the published crates: from the next release each crate declares 1.89 (the three above 1.85), so an older
    `cargo` refuses to build it. Update Rust before updating the crates.
- **Signing out removes the account's stored zone keys, where the relay would give them back**, `nostr-bbs-client-core` (both
  clients). No relay or schema change.
  - A key is removed only when the relay has just served a grant that yields the same key, from a current admin. The inbox
    key goes only when its backup opens to the same key. Everything else stays, still bound to its account
    (`zone_crypto::log_out`, ADR-2016).
  - When a key could not be confirmed, or was made here and is not delivered yet, a dialog says so before signing out: stay
    signed in, or sign out and keep those keys on the device. It says that such keys are not encrypted.
  - A signing extension is asked only after a dialog has said how many keys there are and how many requests checking may cost.
  - Removal relies on a current admin's grant still being served at the next sign-in. If the granter loses that role, or the
    grant is deleted, after the sign-out, an admin has to send the key again. The dialog says so.
  - When the browser's database does not answer within five seconds, the member is signed out, nothing is removed, and the
    next page says that the keys are still on the device.
  - A session that ends by itself removes nothing.
- **A signing extension is no longer asked to open private messages on every page load**, `nostr-bbs-client-core` (both
  clients). No relay or schema change; members whose key the page holds see no change.
  - Messages wait, and the message pages and the coach panel show how many and what opening them may cost. The button opens
    them one at a time and stops at the first one refused or not answered within a minute (`dm::opening`).
  - "Open new messages automatically on this device" is off by default and kept per account and device. The first refused or
    unanswered message turns it off and says why.
  - A message that cannot be opened no longer stops the others or turns the choice off. After a failure the extension is asked
    to open one short test text; if it does, the message is set aside and remembered on the device (ids only, at most 500,
    for 90 days), and tried again only when the member asks. A refusal therefore costs two requests before the list stops.
  - The BBS no longer opens messages it has already announced when it starts; the forum already left them alone.
  - An extension that has NIP-04 and refuses a legacy message is no longer asked a second time through NIP-44.
- **A forum agent can post without its key being given to the agents that draft**, new crate
  `nostr-bbs-agent-signer` (native, not published), [ADR-2053](docs/adr/ADR-2053-a-forum-agent-signs-through-a-policy-enforcing-remote-signer.md)
  (proposed). No worker, client or schema change.
  - A NIP-46 remote signer holds the key in a NIP-49 file and signs only what a policy file names. By default that is
    kind-42 replies in named sections, and each waits for the owner.
  - Governance decisions (31403) are never signed. Decryption, key export and unknown methods are refused.
  - The owner approves one event by its id, on a screen that writes out every character that cannot be seen. Text
    stands behind a margin, long text comes in pages with the question after the last, and a terminal under 76 columns
    is refused. An approval lapses after 15 minutes; a denial is remembered for a day.
  - The signer refuses to run as root, or on files or directories that other users can change.
  - Clients are listed by key, connect once with a single-use secret, and can be revoked while the signer runs.
  - Every request is logged, and a signature leaves only after its log line is on disk.
  - The signer never posts: it gives the signed event to the client, which does. `deny` also withdraws an event signed
    before a kill that no client has yet, and refuses once a client may have it.
  - A relay that floods the signer can neither fill its log or memory nor keep it from another relay. One tag holds 16 values at
    most by default (`max_tag_values`).
  - `approve_with_passphrase`, off by default, asks for the passphrase at each approval.
  - Beside the question, `approve` repeats which card a kanban request (31402) moves where, and warns of a repeated or
    empty tag. `refuse_unclear_requests`, off by default, refuses such a request.
  - A hardened systemd unit, `crates/nostr-bbs-agent-signer/agent-signer.service`, is installed and run in CI.
  - Operator steps are in `docs/runbooks/agent-signer.md`, with a checklist to go through before installing a real key and
    an example policy for an agent that asks for decisions on kanban cards.
- **A zone key stored before keys recorded their account is no longer shown to every account on the browser**,
  `nostr-bbs-client-core` (both clients). No relay or schema change; no stored key is deleted.
  - Such a key now belongs to an account only once a grant addressed to that account carries the same key, or if the stored
    key names that account as its granter (`zone_crypto::key_owner::{claimable, granted_by_owner}`). Before, the next
    account to sign in on a shared browser could read encrypted posts with it.
  - To find those grants, a device that still has such keys looks at every grant once more. With a signing extension this is
    offered ("Check my keys"), with an estimate of the requests it may cost, and stops at the first message the extension does
    not open. Until then the posts stay closed (`zone_crypto::key_check`).
  - A grant from someone who is no longer an admin is refused when it is looked at again. Such a key stays on the device, and
    the posts it opened stay closed until a current admin sends the key again.
  - With an extension, a post whose key is missing no longer starts a run of decryption requests by itself; the same offer
    is shown instead.
  - Each stored key records the gift wrap that delivered it.
- **Board cards: a version's zone must match its board's**, relay, both clients and `nostr-bbs-core` (KF-76, ADR-2035). No
  schema change.
  - The relay checks write access to a card against its stored board's zone and refuses a version tagged otherwise
    (`blocked: kanban_card_zone_mismatch`), for every author. A board keeps the zone it is stored with
    (`blocked: kanban_board_zone_fixed`); an admin may still change their own.
  - Versions stored earlier with another zone are served only to their author and admins, and neither client shows them.
    They need no migration; `docs/runbooks/kanban-card-zones.md` lists them.
- **An approved card move is for the text that was asked about** (KF-77). An approval request names the card's title and
  description, and a move with other text is refused (`kanban_approval_text_changed`). `KANBAN_APPROVAL_GATE` still ships
  as `warn`; ask again for moves already pending before setting `enforce`.
- **Kanban requests, decisions and intents carry and follow their board's zone** (KF-79). No schema change;
  `docs/runbooks/kanban-card-zones.md` has the relay's answers and what agents and bridges need.
  - The retro client sends intents and approval requests through the shared builders: "Agent" asks for the agent's key,
    and a move keeps the card's due date.
- **An approver is shown the card itself** (KF-80), both clients and `nostr-bbs-core`. The governance pages and the forum
  board show the card as its board has it and accept Approve only when the request names that text (`card_to_approve`). The
  requester's words are shown apart. However many requests are listed, their cards are loaded over at most three relay
  subscriptions, and one that cannot be loaded says so and can be tried again. Each text is in a box of limited height under
  its own label and length, with invisible and direction characters written out. A kanban request is only approved or
  rejected, whatever panel it names. An approval request quotes the card's title and column, and is refused for a title or
  id over 200 characters or with control, separator, text-direction or invisible characters.
- **Calendar events are told apart by author and name, and the newest version is shown** (KF-78), both clients.
- The BBS client's Stratum command box is empty and disabled while a window switch is pending, and is cleared when the connection closes (`nostr-bbs-client-core`).
- **Deleting a member, `nostr-bbs-forum-client`.** When the pod or the auth record
  could not be cleared, the admin page says which and offers to try again; it used to report success (KF-75).
- **The relay names the governance contract revision it implements, `nostr-bbs-relay-worker`.** Its NIP-11 document has
  `contract_version` and `contract_revision` under `nostr_bbs.agent_control_surface`.
- **The relay's, pod's and search worker's handlers are tested in local workers, in CI:**
  `scripts/tests/relay-handlers-local-relay.sh` and `scripts/tests/worker-gates-local.sh`, with `worker-build` 0.8.4 (0.8.5
  does not build these workers).
- **The upper-case key fold (KF-62). Operator SQL, not run.** A run folds one row per key, and a stopped run is finished only if the
  row, the member and the effect are still the reviewed ones; `undo-mixed-case-pubkeys-*.sql` takes single folds back. Clients no longer show old
  messages stored under an upper-case author, and nothing can restore them without their authors: count them before
  deploying. Steps in `docs/runbooks/normalising-mixed-case-pubkeys.md`.
- **Every worker reads its on/off variables with one strict parser**, `nostr-bbs-core` (new `switches` module),
  `nostr-bbs-relay-worker`, `nostr-bbs-auth-worker`, `nostr-bbs-search-worker`, `nostr-bbs-pod-worker`, `nostr-bbs-jev`. On is
  `true`, `1`, `yes`, `on` or `enabled`; off is `false`, `0`, `no`, `off`, `disabled` or empty, in any case. Any other value
  logs `unclear_setting` once per isolate and takes the reading that stores, publishes or admits less. An empty
  `ENCRYPTION_ENABLED` or `MESH_DELEGATION_REQUIRED` is unclear, not off: both stay on.
  - A value written without quotes (`NAME = false`) reads as if it were in quotes if it is `true`, `false` or a number.
    Anything else that is not text is unclear and logged.
  - **Check before deploying: from this release on, `ENCRYPTION_ENABLED` is on in the relay when it is unset or unclear.** A
    zone flagged `encrypted` needs the variable set to `"true"` in the relay and the clients, or it stops taking posts.
    `"false"` on the relay turns the rule off there.
  - `MESH_DELEGATION_REQUIRED` is lifted only by a clear off-value.
  - The clients take only exactly `"true"`, and so does `DEVICE_KEYS_ENABLED` everywhere (ADR-2004).
  - An unclear `JEV_TRIAGE_LOCAL_ONLY` or `JEV_RATIONALE_CHECK_LOCAL_ONLY` keeps the check local.
  - The deploy runbook lists every switch and how it reads.
- **CI runs the pod worker's handler in a local workerd:** the new job `pod worker handler` runs
  `crates/nostr-bbs-pod-worker/tests/zone_files_e2e.mjs`, which also covers the 400, 412 and 413 answers. Required.
- **CI sends attachments from the composer in a real browser:** the new job `composer in a browser` runs
  `crates/nostr-bbs-forum-client/tests/composer_browser.mjs`. Not required for merging yet.
- **"Continue where you left off" names an attachment instead of showing the start of its link**, `nostr-bbs-forum-client`.
- **The random part of an uploaded file's name comes from the browser's secure source**, `nostr-bbs-client-core`. It
  only keeps names apart; the pod checks who may read a zone file.
- **The pod worker blocks scripts in every file it serves, and shows only a short list of types in the browser**,
  `nostr-bbs-pod-worker`. No migration, and no stored file is changed.
  - Every answer, errors included, carries `Content-Security-Policy: default-src 'none'; media-src 'self'; sandbox` and
    `X-Content-Type-Options: nosniff`.
  - A video that anyone with its link gets without signing in is answered with `Access-Control-Allow-Origin: null`, and
    no `Access-Control-Allow-Credentials`, when it is asked for with `Origin: null`: the browser's own page around a video
    does that in newer Chromium.
  - JPEG, PNG, WebP, GIF, AVIF and BMP pictures, MP4 and WebM videos, plain text and JSON are shown when opened by their
    link. MOV is on the list too, but Chromium saves it and plays it only inside a page. **Everything else is a download**:
    HTML, SVG, XML and PDF files too. The WebID profile page still opens. Pictures inside other pages, SVG included, still
    show, and apps that fetch files see no difference.
  - An upload whose `Content-Type` is not one media type is refused (415 `bad_content_type`). The others are stored in one
    spelling; a parameter such as `codecs=vp8,opus` is kept, in quotes. A stored type that is not one media type is
    served as `application/octet-stream`.
- **The pod worker lists a folder for its owner and for a key its access rules name with Read**, `nostr-bbs-pod-worker`. No
  migration, and no stored access rule changes.
  - Other requests for a folder are answered 401, or 403 when signed in. Links to files follow the folder's rules.
  - Name a key as `did:nostr:<key>`. The worker does not look up groups or WebID addresses.
  - Listings carry `Cache-Control: private, no-store`.
- **Where the web client speaks of private messages being encrypted, it says that this covers their text and not their
  pictures**, `nostr-bbs-forum-client`, `nostr-bbs-client-core`: the panel for adding a picture, the message pages, the
  confirmation for another person's relays, the glossary, the home page and the footer. Wording only: how pictures are
  sent has not changed.

### Added

- **Kanban contract amendment 1.2 (`contracts/kanban/v1/`, proposed, ADR-2035)**, `nostr-bbs-core`: agent columns
  (`agent_col`), pinned references, agent intents with a prompt (carrying instructions, not the card's text), and approval requests that carry an agent's result,
  matched to a card by its `card_text` and listed with a standing that takes the decision into account. No relay or client writes them yet.

### Changed

- `create_agent_intent_signer` gives each intent its own `d`, the card version and a seven-day `expiration`, so each
  dispatch is kept under its own address. `KanbanError` gains `NotALiveCard`, `EncryptedCard`,
  `IntentReadableBeyondCard` and `ResultReferenceTooLong`.
- `is_refused_request_char` also refuses U+13430-U+1343F, the Egyptian hieroglyph format controls.
- A result request is not read with a `panel` tag or an `e` marked `appeal` or `supersedes`
  (`card_result_other_case`), and a board does not take one naming another zone, as `card_to_approve` refuses both.
- An agent column is refused when the agent's key is a forum admin's or the caller cannot tell
  (`agent_col_agent_is_admin`).

## [1.0.0-beta.26] — 2026-12-22

`nostr-bbs-core`, `-config`, `-mesh` and `-rate-limit` are published at this version. `-core` changes behaviour as listed
below; `-mesh` and `-rate-limit` are re-released without change, to keep one version across the four.

None of this is in 1.0.0-beta.25: that release speaks revision 1.0 of the governance contract, without amendment 1.1.

- **A locked signing extension is asked once, not at every reconnect, and members-only pages fill once it is unlocked**,
  `nostr-bbs-client-core` (both clients). No relay or schema change.
  - Each new relay connection brings a new NIP-42 challenge, and each was put to the extension at once. A tab left open
    with the extension locked therefore opened one approval or unlock window for every reconnect. After a refusal, or
    while a request is unanswered, a reconnect now adds none.
  - The extension is asked again when the member presses "Ask again" or "Try again", when it signs or decrypts something
    else (once), and when the page comes back into view a minute or more after the last request. No timer asks. The
    subscriptions are sent again once the relay accepts, so the page fills without a reload
    (`relay::sign_in::{Cue, SignInLedger}`).
  - The notice says that the extension may be locked. A key held by the page itself is still tried on every connection.
- **Reloading one window no longer signs another account out, and a member signed out at load is told why**,
  `nostr-bbs-client-core`, `nostr-bbs-forum-client`, `nostr-bbs-bbs-client`.
  - Since 1.0.0-beta.25 a saved sign-in whose key is another account's is cleared at page load. The saved account is shared
    by every window of the browser, but with "Stay signed in" unticked the key is kept by one window only. So a window
    still holding an earlier account's key cleared the sign-in of the account that had since replaced it. Such a window
    now drops only its own key.
  - When the key saved for every window is another account's, the sign-in is still cleared. Both clients now say so, with
    what to do and a link to sign in, instead of opening signed out without a word.
- **A relay sign-in that is waiting for a signing extension says so, and can be asked for again**,
  `nostr-bbs-client-core`, `nostr-bbs-forum-client`, `nostr-bbs-bbs-client`. No relay or schema change.
  - Until the relay accepts the NIP-42 sign-in it answers as it would a signed-out visitor. When a NIP-07 extension left
    the request unanswered (locked, or an approval window nobody had noticed), every members-only page ended in "did not
    finish loading. Check your connection". The forum now shows what it is waiting for after four seconds, with an "Ask
    again" button that signs the same challenge on the same socket, and the timed-out page gives the same reason. The page
    still fills in by itself when a late answer arrives (`relay::sign_in`, `RelayConnection::{sign_in, retry_sign_in}`).
  - The BBS shows the same notice and button. A board whose topics never arrive stops at the same fifteen-second limit as
    the forum, says why and offers "Try again", instead of reading "Loading topics…" for ever. The notice's logic is
    shared (`relay::sign_in_line`).
  - The notice says which of these happened: the extension has not answered, did not sign, or signed with a different
    account; the relay refused the sign-in, or has not answered it. A new sign-in starts without an earlier one's
    failure. While a request is open, "Ask again" adds no other for a minute, and says it is waiting. Keyboard focus
    stays with the notice when its button goes. A page's fifteen seconds start again once a late sign-in is accepted.
  - A signer set for one kind of session no longer stays in use after signing in with another kind.
  - Behaviour change: in a session that signs with an extension the encrypted-zone search indexes load at the first
    message search, not at sign-in, in both clients. Each index read is a signature request, two or more per zone. The
    first search says it is preparing. Other sessions sign without asking, so they still load at sign-in and their first
    search is ready. An index that fails to load, or loads for some zones only, is now
    reported as that with "Try again", not as "no results". A request the pod does not accept (401, say one approved
    after more than a minute) counts as a failure to try again, not as a missing index. All zones are asked for at once,
    and a signature is waited for no longer than the minute it would be valid (`sealed_search::Failure`).
    A zone key that arrives during a session now makes its zone searchable without a reload.
  - Behaviour change: the relay list (kind 10002) is signed after the relay sign-in, for every session.
  - The forum index says "Posts not loaded yet" until the relay has answered for a section, instead of "No posts yet";
    for a members-only section only an authenticated answer counts. A section's topic count is hidden until its list is
    known, instead of reading "0 topics".
- **The relay refuses a verb opposite to the proposal (ADR-2013, KF-74), `nostr-bbs-core`, `nostr-bbs-relay-worker`.**
  Behaviour change, governance contract amendment 1.1: a `promote` of a demotion proposal, or a `demote` of any other,
  first-order or superseding, answers `blocked: decision_level_mismatch` and is not stored. It used to close the case.
- **A board, card or other named event is read under the `d` tag it is stored under (KF-72), `nostr-bbs-core`,
  `nostr-bbs-relay-worker` and the clients.** A card move with an empty `d` tag before the real one was hidden from the
  approval gate. Behaviour change: application data, boards, cards, moderation, governance and calendar events whose first
  `d` tag is empty are refused with `invalid: event_unnamed`.
- **Event verification is tighter (KF-73), `nostr-bbs-core`: the key and signature must be lower-case hex,** as NIP-01
  spells them, for every user of `verify_event` and `verify_event_strict`. A relay login under an upper-case key used to
  open a session for a second identity. An event already stored under an upper-case author no longer verifies.
- **Every expiry the relay would ignore is refused (ADR-2013, KF-71), `nostr-bbs-core`.** Behaviour change: also one given
  only inside `fields` with no `level` tag, one spelled `staleAfter`, a time with no UTC offset, and a kind-31402 with a
  `level` tag whose content is not a JSON object.
- **An ontology proposal with a missing or unknown level offers Reject alone (ADR-2013), `nostr-bbs-client-core`,
  `nostr-bbs-forum-client`, `nostr-bbs-bbs-client`.** It offered Promote, which nothing may apply.
- **Deleting a member again finishes a deletion that stopped half way, `nostr-bbs-forum-client`.** The relay's `404` for a
  member it no longer has no longer keeps the pod and the auth record from being cleared.
- **The search index builder reads only the pinned model file, `nostr-bbs-search-build`.** It checks the SHA-256 of
  `pytorch_model.bin` before parsing it.
- **The relay's handlers are tested in a local worker:** `scripts/tests/relay-handlers-local-relay.sh`. Not part of CI.
- **The upper-case key fold covers the relay's bans, and folds only reviewed rows (KF-62). Operator SQL, not run.**
  Folding a row left behind by a removal makes that person a member again, and folding a ban or its lifting changes who may
  post. So every member row, ban and unban needs a recorded review of the row as it was read, a read-only plan prints them,
  and each change is logged. Steps in `docs/runbooks/normalising-mixed-case-pubkeys.md`.

- **Attachments in end-to-end encrypted zones are encrypted**, `nostr-bbs-core`, `nostr-bbs-client-core`,
  `nostr-bbs-forum-client`, `nostr-bbs-bbs-client`, `nostr-bbs-pod-worker` (ADR-2052, proposed). No schema change.
  **Deploy in the order of
  [the rollout runbook](docs/runbooks/encrypted-attachments-rollout.md)**: the index builder of this change, the
  website without it, wait, this pod worker with `ENCRYPTION_ENABLED = "false"` on that worker only, this website, a short
  wait, then `"true"`.
  Going back to an earlier pod worker needs a step first: see the runbook.
  - Pictures, videos and EPUB files attached there are encrypted on the author's device as standard age files, each
    under its own key. The key travels in the link inside the encrypted message, so whoever can read the message can
    open the file and the server cannot. The reader's client checks the digest, every age tag and the type before it
    shows or saves anything.
  - The pod worker stores an opaque `.age` object. It still decides membership, quota, size and the 14-day expiry; it
    learns the uploader, zone, time, size and whether the file expires, not its name or type.
    `ZONE_MEDIA_VIDEO_EPUB=off` stops all encrypted uploads, pictures included, and does not let unencrypted ones back in.
  - Without the zone's key every attachment is refused, with the reason; nothing falls back to an unencrypted upload.
    A message carrying an attachment's key cannot be sent to an unencrypted section.
  - In a zone flagged `encrypted` the pod worker refuses every new file that does not have the form of an age file,
    pictures included (415 `encryption_required`). It holds no key, so it cannot prove that one is encrypted. **In the
    end give it the same `ENCRYPTION_ENABLED` as the relay worker**: unset counts as on. Members on an older client
    cannot attach pictures in those zones from then on until they reload.
  - Outside the encrypted message a file's key is replaced by its name: search index, link cards, notifications, quotes,
    titles, pins, drafts, exports and rendered text. No event that shows a key is sent to a relay. The
    guard finds a key in any spelling the client can open.
  - Files stored unencrypted in an encrypted zone before this stay, marked "Not end-to-end encrypted".
  - The BBS client names an encrypted attachment and links to the forum to open it.
  - Videos and EPUB files, refused in those zones until now, are taken there too. Removing an encrypted file is as
    thorough as removing a stored video: nothing is left behind, and the refund is what its row records.
  - **After deploying the pod worker**, upload a small EPUB on a zone board and check that it still downloads two hours
    later. An EPUB is due for removal until the worker has confirmed it as stored; if that failed, the hourly sweep would
    remove every new one.

- **The pod worker's on/off variables are read strictly, by one parser**, `nostr-bbs-pod-worker`. On is `on`, `true` or
  `1`; off is `off`, `false`, `0`, `no`, `disabled` or empty. A Worker cannot refuse to start, so any other value logs
  `unclear_setting` with the variable's name and takes the safer reading, the one that stores, publishes or admits less.
  - `ENCRYPTION_ENABLED`: `on` and `1` turned the rule **off**, as did any misspelling. They are on now, and an unclear
    value counts as on.
  - `ZONE_MEDIA_VIDEO_EPUB`: `false`, `0`, `no`, `disabled` and empty left uploads on. They are off now, and an
    unclear value counts as off.
  - `MEDIA_PUBLIC_REQUIRE_FOR`: `0`, `no` and `disabled` turned the rule on. They are off now; an unclear
    value still counts as on.
  - `PAY_ENABLED`: `on` works; unclear is off. `DEVICE_KEYS_ENABLED` stays on only for exactly `true` (ADR-2004).
  - No value set in the shipped `wrangler.toml` changes meaning.

**Known in this release**

- The BBS shows an encrypted attachment as a link to the forum, and cannot attach files in end-to-end encrypted zones.
- "Switch to this account" keeps the earlier account's relay socket until the next connection.
- A signing extension that answers in upper-case hex is refused, with a message that does not give that reason.
- The passkey buttons in the BBS do not sign in.

## [1.0.0-beta.25] — 2026-12-22

`nostr-bbs-core`, `-config`, `-mesh` and `-rate-limit` are published at this version. The library changes are additive;
`-mesh` and `-rate-limit` are re-released without change, to keep one version across the four. Deploying the workers from
this release applies relay migrations `0019` to `0021` through the relay's own schema pass, unless 1.0.0-beta.24 already
did: read `docs/runbooks/applying-pending-relay-schema-changes.md` first.

- **The BBS no longer puts pictures from members' boards in public media**, `nostr-bbs-bbs-client`,
  `nostr-bbs-client-core`. No worker change.
  - The BBS stored every picture under the author's world-readable `media/public/`, whatever board it was attached on,
    encrypted ones included, and checked neither type nor size. It now uses the forum client's rules: a picture goes to
    `media/zones/<zone>/`, readable by that zone's members, a board whose section names no zone refuses it, and types
    and limits come from `nostr_bbs_core::attachment`.
  - In an end-to-end encrypted zone the BBS refuses pictures, and says why, until attachments can be encrypted.
  - Its private copies of the image compression, pod upload and NIP-98 code are gone; it uses client-core's.
  - Pictures already uploaded are not moved by this change.

- **Videos and EPUB books can be attached to messages, and a refused file says why**, `nostr-bbs-core`,
  `nostr-bbs-client-core`, `nostr-bbs-forum-client`, `nostr-bbs-pod-worker`. Client half of the pod worker's zone
  media. No schema change.
  - In a zone channel or topic the composer takes MP4, WebM and QuickTime video (40 MB, removed after 14 days) and
    EPUB (20 MB, kept), with progress, cancel and retry. A video plays in place through a short-lived ticket; an EPUB
    is only ever a download. The file is hashed 2 MiB at a time and streamed, so it is never in memory whole.
  - The accepted types, limits, name grammar and content checks are one table, `nostr_bbs_core::attachment`, read by
    the pod worker and the client. The kind is decided by the extension and then by the file's first bytes, never by
    the browser's MIME type, which is often empty for EPUB.
  - Picking, pasting and dropping share one check, and every refusal names its rule: type not accepted here, too
    large (with the limit), contents that do not match the name, several files at once, an upload in progress, a file
    that cannot be read. A pasted file that is not a picture was ignored, and a dropped file replaced the page.
  - Videos and EPUB files are refused, with the reason, in end-to-end encrypted zones: an attachment is stored as it
    is, readable by whoever runs the server. Pictures are still accepted there, now with a note that says so.
    The pod worker enforces this for videos and EPUB files (415 `encryption_required`), so a hand-made upload is refused
    too. **Give it the same `ENCRYPTION_ENABLED` as the relay worker**: unset counts as on.
  - An upload that does not complete does not use up the member's storage. The worker owns this: an EPUB is recorded as
    pending and swept after an hour unless it was stored, as videos already were. The client also asks for the file's
    removal, more than once, because it may still be landing.
  - Deleting an EPUB twice at the same moment returns its bytes once.
  - An upload is posted only to the topic or section it was started in. Opening another one cancels it and says so.
  - Text can no longer be lost by typing while a file uploads. A file that changes during the upload is reported as such,
    not as an expired sign-in, and pasting or dropping several files into a direct message says why none was taken.

- **The pod worker refuses a public upload that does not say what it is for**, `nostr-bbs-pod-worker`,
  `nostr-bbs-client-core`. With zones configured, a write to `media/public/` needs `?for=profile`, `?for=dm` or
  `?for=zone:<public zone>` in the signed URL (else 400 `public_purpose_required`), so a client that sends pictures from
  members' boards there can no longer do so. The clients send it for profile pictures and direct messages. Other tools
  that write there must add the parameter.
  - The rule is off until `MEDIA_PUBLIC_REQUIRE_FOR = "on"` is set in the pod worker. While it is off, a write that
    does not say what it is for is stored as before and logs `public_media_without_purpose` (no key, name or path), so
    the operator can see when pages loaded before this release have gone. A purpose that is stated but does not hold
    is refused either way. Nothing makes an open page reload, so allow some days.
  - While it is off, a BBS page loaded before this release still puts pictures from members' boards in public media.
    Once it is on, a page that has not been reloaded can no longer change a profile picture, attach pictures to direct
    messages, or attach pictures in the BBS; reloading restores all three.

- **Removing a stored video or EPUB leaves nothing behind**, `nostr-bbs-pod-worker`. An upload landing while a delete, the
  sweep or a failed upload's clean-up was removing the same name could leave the file stored, without a row and
  unbilled: all of them now delete it once more after the refund. The refund is what the file's row records, not a size
  read earlier.

- **Zone ids that extend one another are told apart**, `nostr-bbs-client-core`, `nostr-bbs-bbs-client`,
  `nostr-bbs-bulk-import`. With zones `members` and `members-inner`, a section of the second could be taken for one of
  the first, depending on their order: its pictures went to the wrong zone's folder. The longest matching id now wins.

- **Reactions load without one database query each**, `nostr-bbs-relay-worker`. No schema change, no new index, no
  change to who can read what. A REQ or COUNT resolves the targets of all its reactions, comments and reports in at
  most four statements per 1000 targets, before the per-event read gate; it used to run one or two for each, in
  series, whenever the 60-second memo was cold (new `relay_do::reference_lookup`).

- **The upper-case key fold covers the relay's bans, and folds only reviewed member rows (KF-62). Operator SQL, not run.**
  Folding a row left behind by a removal makes that person a member again, so each member row now needs a recorded review.
  Steps in `docs/runbooks/normalising-mixed-case-pubkeys.md`.
- **Admin routes match a member in any spelling (KF-62), `nostr-bbs-relay-worker`, `nostr-bbs-forum-client`.**
  - Behaviour change: delete, suspend, silence and notes answer `404` when no member has the key. They answered success and
    changed nothing. The delete reply gains `member_removed`.
  - Fix: a ban or mute naming an upper-case key clears the cached state of the member it applies to.
  - Fix: the notes window shows a failed load or save, and cannot overwrite notes it did not load.
- **A proposal whose expiry would be ignored is refused (ADR-2013, KF-71), `nostr-bbs-core`, `nostr-bbs-relay-worker`.**
  Behaviour change: a kind-31402 with an unreadable `stale_after`, or a `stale_after` and no `level` tag, is refused before
  storage. It was taken as never expiring.
- **An ontology case offers the one verb that applies it (ADR-2013), `nostr-bbs-client-core`, `nostr-bbs-forum-client`,
  `nostr-bbs-bbs-client`.** Demote on a demotion proposal, Promote on any other, each with Reject. New contract vectors
  `proposal-decision-vectors.json`.
- **A panel action cannot replace a decision (KF-70), `nostr-bbs-core`, `nostr-bbs-relay-worker`.** It is refused when its
  signer holds a decision-like response at the same `d`, and `"approve "` is no longer read as a panel action.
- **"Acknowledge all alerts" is accepted again (KF-70), `nostr-bbs-core`, `nostr-bbs-relay-worker`,
  `nostr-bbs-client-core`, `nostr-bbs-forum-client`.** The case binding of 1.0.0-beta.24 refused a panel's own button, which names
  no case. The relay now stores an admin's action that the stored panel declares, and it decides nothing.
  New `nostr_bbs_core::governance::panel_action`.
- **Two-origin test of the client's Stratum requests (ADR-2045), `nostr-bbs-client-core`.** The requests the forum builds,
  checked against a real `stratum-gate` on another origin when `STRATUM_GATE_BIN` names one, and always against a copy of
  its CORS rules. Tests only.
- **The search worker's admin rule is one tested table (ADR-2047), `nostr-bbs-search-worker`.** No behaviour change: every
  route but the status one needed an admin already. Its unused `JEV_*` variables are removed from `wrangler.toml`.
- **An automatic promotion never overwrites a concurrent admin change (ADR-2006, KF-66), `nostr-bbs-relay-worker`.** The
  promotion applies only to the row it read, and its audit row is written only with it, as for demotions. Both are now
  tested with the production SQL.
- **A `.meta` file is decided by the ACL of the resource it describes (ADR-2009, KF-65), `nostr-bbs-pod-worker`.**
  - Behaviour change: `Control` of a folder no longer gives access to `x.meta` when `x` has its own ACL that does not
    give it. Without an ACL of its own, `x.meta` still follows the folder's.
- **Zone groups: two prerequisites of `ZONE_GROUPS_ENABLED` (ADR-2028), `nostr-bbs-relay-worker`,
  `nostr-bbs-client-core`. The flags stay off. No schema change.**
  - New admin route `POST /api/admin/zone-rotation/record` records the keys of epochs that predate the registry. It
    exists only with `ZONE_ROTATION_ENABLED` on and writes only with `"apply": true`. Steps in
    `docs/runbooks/deploy-phase-0-4.md`; not run anywhere.
  - The client keeps a zone-key ticket that arrives before its signer's binding, still encrypted, and judges it again at
    the next sign-in (KF-34).
- **Pubkeys are stored and matched in lower case (ADR-2014), `nostr-bbs-core`, `nostr-bbs-relay-worker`,
  `nostr-bbs-auth-worker`. No schema change.**
  - Behaviour change: the relay refuses an event whose author is not lower-case hex (NIP-01).
  - Fix: admin, web-of-trust and moderation routes store the key they are given in lower case, and removals match a row
    stored in any case. Removing an admin by another spelling used to answer `ok` and change nothing.
  - New operator steps, not run by any deploy, to fold rows already stored:
    `docs/runbooks/normalising-mixed-case-pubkeys.md`. New `nostr_bbs_core::nip98::normalise_pubkey`.
- **NIP-17 overlay: the adoption tests and restore drill ADR-2027 asks for, `nostr-bbs-relay-worker`,
  `nostr-bbs-client-core`. `RECIPIENT_KEYS_ENABLED` stays off and nothing changes with it off.**
  - The recipient gate's decision is now `recipient_keys::admit_recipient`, run by the relay and by the tests.
  - Fix, seen only with the flag on: the client recognises the relay's "not registered" refusal as the expected answer
    for a non-member, as it does "not whitelisted".
- **A decision signed after its proposal expired is refused (ADR-2013), `nostr-bbs-core`, `nostr-bbs-relay-worker`,
  `nostr-bbs-auth-worker`. No schema change.**
  - Behaviour change: a kind-31403 or an appeal signed after the case's `stale_after` is refused before storage with
    `blocked: proposal_expired`. The relay used to take it until the five-minute sweep closed the case. The signed
    `created_at` is compared; the expiry second is in time. A supersession that rejects is still taken.
  - `GET /api/governance/decisions` entries gain `proposal_stale_after` and `signed_after_expiry`, which mark decisions
    taken before this rule. They stay in force; `scripts/sql/decisions-signed-after-expiry.sql` lists them (read-only).
  - New `nostr_bbs_core::governance::{expired_proposal_refusal, PROPOSAL_EXPIRED}` and vectors
    `contracts/governance/v1/expired-proposal-vectors.json`.
- **Content a moderator removed cannot come back or get stuck (KF-67, KF-69), `nostr-bbs-relay-worker`,
  `nostr-bbs-forum-client`. No schema change.**
  - Fix: a kind-31403 whose decision row records a removal is refused by the store itself, so a delivery or an envelope
    repair already under way cannot store it again. A second "delete" of a removed decision deletes a copy that was stored.
  - Fix: a decision removed between its projection and its store is not undone; it stands, with its removal record.
  - Behaviour change: a report "delete" whose DELETE failed answers `503` with `deleteError` and leaves the report pending;
    it answered `200` and closed the report. For a kanban approval with no decision row, the attestation is written with the
    DELETE or neither is.
  - The admin reports page no longer says "No pending reports" when the list could not be loaded, loads 200 reports rather
    than 50, and says when there may be more.

## [1.0.0-beta.24] — 2026-12-21

Published to crates.io: `nostr-bbs-core`, `nostr-bbs-config`, `nostr-bbs-mesh` and `nostr-bbs-rate-limit`, in lockstep.
Core and config changed since `1.0.0-beta.23`. Mesh corrects its description, README and rustdoc, and rate-limit gains a
README; neither has a code change, and both move because a consumer pins the four at one version. `nostr-bbs-ascii` (1.0.0-beta.12) is unchanged and
`nostr-bbs-setup-skill` (1.0.0-beta.10) differs from its published source by one lint attribute, so neither is
re-released. The workers and the forum and BBS clients are not published; deployments build them from source. Core's own
changes are itemised in `crates/nostr-bbs-core/CHANGELOG.md`.

**Breaking changes for library users.** Pre-release semver allows them, and a `^1.0.0-beta.23` requirement admits this
release, so read these first:

1. **`nostr_bbs_core::boot_profile` is removed**, with its re-exports at the crate root (`BootProfile`,
   `WrappedKeyEnvelope`, `is_pwa_boot`, `parse_boot_profile`, `resolve_pinned_zone_index`, and the `AES_*`, `BAKED_*`,
   `BOOTPROFILE_*` and `PWA_QUERY_*` constants). It describes how the installed BBS app stores its wrapped key, which is
   a project-specific construction and not a reusable format. It now lives in the private workspace crate
   `nostr-bbs-client-core`; stored bytes and behaviour are unchanged.
2. **`nostr_bbs_core::sealed` is removed** (`OriginalSealer`, `SealedRef`, `SealError`, `seal_original`, `open_sealed`,
   `open_sealed_with_conversation_key`, `parse_sealed`, `channel_of`, `reply_root_of`, `is_topic_root`,
   `has_sealed_tag`, `SEALED_TAG`, `SEALED_VERSION`, `TOPIC_MARKER`, and the re-exports at the crate root). The
   sealed-original envelope (ADR-2017) is a project-specific construction and now lives in the private workspace crate
   `nostr-bbs-sealed-original` (`publish = false`). Its wire format and behaviour are unchanged. There is no published
   replacement.
3. **`nostr_bbs_core::KanbanError` is `#[non_exhaustive]`** and gains `RequestWithoutCase` and
   `RequestOutsideKanbanNamespace`. A `match` on it needs a `_ =>` arm; later variants will then not break callers.
4. **`nostr_bbs_core::create_card_approval_response_signer` refuses requests it used to accept**: a request with no `d`,
   or one that is not a kanban approval request with a `d` of the form `kanban-approval:<id>`. The decision it builds
   carries the request's `d` instead of a random one. Raise an older request again.
5. **`nostr_bbs_config::Stratum::validate` is stricter.** `[[stratum.mesh_nodes]]` entries that share an alias (after
   trimming and lowercasing) or an origin without being identical, or that name another DID at the storage origin, are
   refused with the new `StratumError::MeshConflict` (the numeric `as` value of the variants after it moves up by one).
   The private storage pair alone no longer offers an interactive
   session: list the node in `[[stratum.mesh_nodes]]` to keep it (see the migration section of
   `crates/nostr-bbs-config/README.md`).
6. **Gift-wrap plaintext bytes change.** The sealed rumor is serialised in one fixed key order. The rumor id does not
   change, and readers of earlier wraps are unaffected.

**Changes a deployment will notice** when it rebuilds from this commit:

- Clients: a stored local-key session whose secret does not derive its stored pubkey is refused and cleared, so that
  member signs in again. An event a NIP-07 extension returns is checked before use.
- Clients: the native Stratum panel for delegated members at `/stratum`, with private window switching on nodes that
  support it, and opt-in session speech in the panel and the BBS (off until the member starts it).
- Relay and auth workers: the governance refusals, evidence rules and two additive D1 columns described below. They take
  effect only when those workers are deployed; follow `docs/runbooks/applying-pending-relay-schema-changes.md`.

### Detail

- **A moderator's removal stays removed, and the report route says what it did, `nostr-bbs-relay-worker`, `nostr-bbs-core`, `nostr-bbs-forum-client`. No schema change.**
  - Behaviour change: a 31403 whose decision row records a moderator's removal is refused at ingest, before storage,
    with `blocked: decision_removed_by_moderation` (new `nostr_bbs_core::moderation_events::{DECISION_REMOVED_BY_MODERATION,
    removed_decision_refusal}`), whatever the tombstones hold, so neither a resend by anyone who kept the original nor
    a database reset brings a removed decision back. The removal batch now writes its tombstones from the row's removal
    record, so a removed orphan (a decision in force whose envelope was not stored) is tombstoned too. Vectors
    `contracts/governance/v1/removed-decision-vectors.json`.
  - Behaviour change: a report "delete" that removed nothing (the redaction matched no row, or the relay holds no copy)
    answers `409 {"error": "nothing_removed", ...}` and leaves the report pending; it used to answer `200
    success: true` and close the report. A second removal of a decision already removed answers `200` with
    `alreadyRemoved: true`, changes nothing, and resolves the report: the first removal's record and attestation
    stand (they used to be overwritten).
  - Behaviour change: a kanban approval from before kanban approvals joined their case (a 31403 with a random `d`, no
    decision row) that admitted a card move can be removed by a report "delete" again: it needs the same signed
    kind-30914 attestation, is tombstoned under its author and deleted, `kanban_move_approvals` keeps the move's
    record, and the attestation is kept in the audit log (`admin_log.new_value`).
  - The envelope repair ignores an id tombstone written no later than the relay accepted the decision (a signer's
    kind-5 that ran between the ingest's check and the projection), so it restores such a decision once its envelope
    is lost.
  - Behaviour change: the forum client's calendar RSVP, badge and profile
    readers read addressable coordinates with `nostr_bbs_core::coordinate` and ignore a non-canonical one; they used
    to take everything after the last colon.
  - The forum client's admin reports page can list and resolve reports again (it read the list with the wrong field
    types and sent `action` where the route reads `resolution`), and its "delete" builds
    and signs the removal attestation with the moderator's session signer. Its "Warn" button is gone (the route has
    no such resolution).
  - The private `nostr-bbs-sealed-original` workspace dependency carries its version, so `cargo deny check` passes
    (`wildcards = "deny"`).

- **A deliberate removal is a fact, `nostr-bbs-relay-worker`, `nostr-bbs-auth-worker`, `nostr-bbs-core`,
  `nostr-bbs-client-core`, `nostr-bbs-forum-client`. No schema change** (one new `settings` key,
  `governance_envelope_repair_cursor`). Nothing automatic may bring back what a moderator removed or what a signer
  replaced; see the notes in ADR-2010.
  - A moderator's report "delete" of a decision is one D1 batch (redaction, tombstones, DELETE) and removes nothing when
    the target cannot be read (`503`, report left pending); the envelope repair honours tombstones, removal records and
    cleared content.
  - The repair restores a decision only if the decision rows say it is its signer's decision in force on the case; a
    removed newer decision no longer resurrects the superseded one.
  - Every kind-5 deleter statement and tombstone carries the "taken effect" predicate itself.
  - Behaviour change: a supersession or appeal must name its target by its full lower-case id
    (`invalid: supersession_target_malformed`, `invalid: appeal_target_malformed`) and is matched on the whole id; the
    clients read every coordinate with `nostr_bbs_core::coordinate`, so a non-canonical panel `a` tag is skipped as the
    relay skips it. Vectors `contracts/governance/v1/target-id-vectors.json`.
  - Behaviour change: removing a decision's content needs the moderator's signed kind-30914 removal attestation
    (`moderation_action`), kept in the record; `GET /api/governance/decisions` adds `link_status` and `removal`.
    New `nostr_bbs_core::moderation_events::{build_removal_attestation, removal_attestation_refusal}`. Vectors
    `contracts/governance/v1/removal-vectors.json`.
  - A request a projected decision cites, and a kanban approval that admitted a card move, are evidence.
  - The repair pages with a durable cursor and restores decisions older than an hour without broadcasting them; the
    `signed_event` backfill is keyed, batched and resumes after a rollback; a missing `signed_event` column no longer
    refuses every kind-5 by `e`.

- **Governance evidence, `nostr-bbs-relay-worker`, `nostr-bbs-auth-worker`, `nostr-bbs-core`. No schema
  change in this group.** A governance event that has taken effect (a request a case holds, a decision or supersession
  with a decision row, an admitted appeal) is now kept, verifiable, for as long as its effect stands; every exit from the
  store is tabled in ADR-2010.
  - One parser for an addressable coordinate (`nostr_bbs_core::coordinate`). Behaviour change: a kind-5 naming an `e` id
    that is not 64 lower-case hex, or an `a` coordinate not in canonical form (`31403.0`, `+31403`, `031403`, an
    upper-case pubkey...), is refused for every signer with `invalid: deletion_target_malformed`.
  - NIP-40 expiry no longer deletes or hides a governance event that has taken effect, whatever its case's state.
    VisionClaw's 14-day `vault propose` requests are kept while their cases hold them.
  - Every undo and withdraw is conditional, in its own statement, on what it undoes not having taken effect.
  - A decision in force with no stored envelope is restored from its decision row by a cron-driven repair inside the
    relay's Durable Object and broadcast once (within one cron interval after its first minute); it is protected from
    deletion meanwhile; a resend records a lost delegation. Pre-`0021` decision rows are backfilled, verified,
    from stored envelopes.
  - A 31402 store never prunes a request a case holds or an admitted appeal; an appeal whose `d` is a case id is refused
    with `blocked: appeal_d_names_a_case`.
  - Operator routes: the user purge keeps governance evidence and reports `governance_events_kept`; the database reset
    reports what it removed; a moderator's report "delete" of a decision leaves a redacted record (no content) that the
    decisions API serves as `envelope_removed` with `signed_event: null`.
  - `POST /api/governance/agents/case-prefix` answers `409` with `foreign_cases` for a prefix covering another key's
    cases unless `acknowledge_existing_cases` is sent; the pre-storage probe needs `case_prefix` only for a 31402 under
    `enforce` and `signed_event` only for a 31403.
  - Vectors `contracts/governance/v1/evidence-vectors.json`.

- **Schema (relay D1), two additive nullable columns, applied by the next relay deploy's schema pass:**
  `agent_registry.case_prefix TEXT` (migration `0020`) and `broker_decisions.signed_event TEXT` (migration `0021`). See
  `docs/runbooks/applying-pending-relay-schema-changes.md`.
- **`nostr-bbs-relay-worker`, `nostr-bbs-auth-worker`, `nostr-bbs-core`:** a per-agent case-id namespace (ADR-2024
  option 2). An admin assigns each registered agent a unique
  prefix (`POST /api/governance/agents/case-prefix`); a non-kanban, non-appeal 31402 must have a `d` inside its author's
  prefix. Relay var `GOVERNANCE_CASE_NAMESPACE` (NIP-11 `nostr_bbs.case_namespace`): `warn` (default) admits and logs;
  `enforce` refuses with `blocked: case_id_outside_agent_namespace` or `blocked: agent_case_prefix_unassigned`. The
  unregistered-cases admin route lists cases outside their creator's prefix and squatted prefixes. No behaviour changes
  under `warn`. Vectors `contracts/governance/v1/request-agent-namespace-vectors.json`.
- **`nostr-bbs-relay-worker`:** a kind-5 naming a governance event the relay has projected (held request, decision,
  supersession, admitted appeal) is refused for every signer with `blocked: governance_event_protected` (KF-44). Behaviour
  change: a signer, moderator or admin can no longer delete those envelopes.
- **`nostr-bbs-relay-worker`, `nostr-bbs-auth-worker`:** decision rows keep the full signed 31403 and
  `GET /api/governance/decisions` serves it as `signed_event` (`null` for rows written earlier), so every link of a
  decision chain is verifiable from the API alone.

- **`nostr-bbs-relay-worker`, `nostr-bbs-core`:** a first-order kind-31403 (no `supersedes` tag) is now checked before
  storage by everything its projection checks and projected before it is stored, so a decision on an already-decided
  case is refused with `OK false` and `blocked: case_already_decided` and never replaces its signer's decision in force,
  and of two decisions racing on one open case exactly one is stored (the loser gets the same reason). Other new
  refusals, all before storage: `blocked: case_state_unknown`, `decision_outcome_malformed`, `decision_human_required`,
  `self_review`, `decision_outcome_incomplete`, `decision_share_transition_rejected`. A failed store undoes the
  projection; a repeat of a projected decision is `OK true`. No schema change: the existing projection batch is the claim
  (KF-42). Behaviour a publisher will notice: a second decision on a decided case, including a kanban approval flipped to
  a rejection, is now refused; change a decided outcome with a supersession. A delegated reviewer's decision on a
  `delegated` case is refused too (it never projected; KF-45). New core rule
  `nostr_bbs_core::governance::first_order_decision_refusal` and vectors
  `contracts/governance/v1/first-order-decision-vectors.json`.
- **`nostr-bbs-relay-worker`, `nostr-bbs-core`:** an appeal (a 31402 with an `appeal` tag) is now checked before storage
  for standing, the cited decision and the case state, and reopens the case before it is stored: a refused appeal is
  `OK false` (`blocked: appeal_no_standing`, `appeal_target_missing`, `appeal_target_mismatch`,
  `case_not_appealable:<state>`, `case_missing`) and is neither stored nor broadcast; of two appeals of one case one is
  stored (KF-43). New core rule `nostr_bbs_core::governance::appeal_refusal` and vectors
  `contracts/governance/v1/appeal-vectors.json`; no existing golden file changed.
- **`nostr-bbs-relay-worker`, `nostr-bbs-core`:** a decision is superseded at most once, and the relay stores at most one
  successor per decision. A superseding kind-31403 is now checked before storage by everything its projection checks
  (target, case, chain head, authority, stated reason, supersedable state, human decider on a high case, self-review) and
  refused with `OK false` and `blocked: <token>`; the relay then takes the target's successor slot with one conditional
  update before storing the event, projects it before the `OK`, and withdraws it (giving the slot back) if the projection
  does not commit. Before, the only pre-storage check read a mark that the projection wrote after the `OK`, so a
  supersession whose projection was refused, or two arriving together, left two stored and broadcast successors of one
  decision with at most one projected (KF-41, reported from VisionClaw). The loser of two concurrent supersessions gets
  `blocked: supersession_target_already_superseded`; a repeat of a stored supersession is now `OK true` instead of
  `error: failed to save event`. New contract vectors `contracts/governance/v1/supersession-vectors.json` and the core
  rule `nostr_bbs_core::governance::supersession_refusal`; no existing golden file changed.
- **`nostr-bbs-forum-client`, `nostr-bbs-core`:** a board card whose pending move rests on a kanban request made before the
  `kanban-approval:` namespace now shows an "ask again" badge, the notice "This request predates the current format: ask
  again." and an "Ask again" button that raises a new request, instead of Approve and Reject buttons that only failed
  (the decision builder refuses such a request). Decided legacy requests can still be finalised.
  `nostr_bbs_core::kanban_request_predates_namespace` is the shared test. Nothing changes for data the relay holds; the
  runbook `docs/runbooks/governance-case-ownership.md` gives the count query.
- **`nostr-bbs-relay-worker`:** an event whose projection needs a table the schema pass has not completed is refused
  before storage with `error: relay schema incomplete (<table>); retry later`, instead of being stored and acknowledged
  without its projection. Applies to 31402, 31403, 1984, the moderation kinds, kind 0 and kind 40; each
  table is probed once per isolate with every column the pass gives it. A 31402 whose case upsert fails after storage is
  now withdrawn and refused (`error: the relay could not record the request's case; retry`). Tests take every column the
  pass adds away in turn, and whole projection and flag-gated tables.
- **`nostr-bbs-relay-worker`:** an isolate runs one schema pass at a time. Requests that arrive while a pass is awaiting
  skip the gate (served with the schema the database has) instead of each starting another pass, so the five-attempt cap
  and the backoff now hold under concurrent requests. A request dropped mid-pass releases the claim
  without counting an attempt.
- **`nostr-bbs-relay-worker`, `nostr-bbs-core`:** the relay answers `OK false` with `blocked: case_held_by_another_request`,
  and does not store the request, when a kind-31402's case would not take it: the case named by its `d` belongs to another
  author, is decided, or holds a request at least as new. Before, the request was stored and acknowledged while the case
  kept the other author's request (the result of the case upsert was discarded), so a publisher whose predictable case id
  another registered agent had taken could not tell, and every decision bound to the other request.
  The request is now projected before the `OK` and the case read back; a request that lost a race to another first
  request is withdrawn and refused the same way. New contract vectors
  `contracts/governance/v1/request-case-holding-vectors.json`, no existing golden file changed. New read-only admin route
  `GET /api/admin/governance/unregistered-cases` lists cases outside the kanban namespace whose creator is not an active
  registered agent; runbook `docs/runbooks/governance-case-ownership.md`. Nothing is cleaned up; the per-agent case-id
  namespace that would stop the squat is written up as options for the owner (ADR-2024 note).
- **`nostr-bbs-relay-worker`:** a schema pass that fails no longer reruns on every request. After an `ALTER TABLE ... ADD
  COLUMN` error other than `duplicate column name`, the pass probes for the column and counts it done when present, whatever
  the error said (as the auth worker's bootstrap does); a pass that still fails is retried by each isolate at most five times,
  30 s, 1, 2 and 4 minutes apart, and each failed attempt logs one `schema_gate:` line naming the failing statements. Before,
  an unrecognised error wording, or a transient D1 "overloaded", reran the whole pass (triggers, the probe-blinding `DELETE`,
  indexes) on every request in every isolate. Runbook notes and its "if something goes wrong" table
  updated.
- **`nostr-bbs-relay-worker`, `nostr-bbs-core`:** the relay refuses a kind-31402 at ingest when it breaks the kanban
  namespace, whoever signs it: a kanban approval request (`k=30302`) whose `d` is not `kanban-approval:<id>`
  (`blocked: kanban_request_outside_namespace`), and any other 31402 whose `d` starts with `kanban-approval:`
  (`blocked: kanban_namespace_reserved`). Before, any member could publish a kanban request with a governance case's `d`
  before the agent asked; the case then belonged to the member, the agent's request never took it over, and every human
  decision on the agent's request was refused before storage (KF-39). The rule is
  `nostr_bbs_core::kanban_namespace_refusal`; new contract vectors `contracts/governance/v1/request-namespace-vectors.json`,
  no existing golden file changed. A case already opened by a member's request under a governance id stays as it is.
- **`nostr-bbs-relay-worker`, `nostr-bbs-auth-worker`:** the relay's schema pass ignores only `duplicate column name` from an
  `ALTER TABLE ... ADD COLUMN`; any other `ALTER` failure fails the pass, so the stamp is not recorded and the next request
  runs it again. Before, every `ALTER` error was ignored, so a transient failure of the `recipient_keys.proof` `ALTER` (which
  `0012` no longer creates) would have recorded the stamp without the column. A missing `event_tags` is still tolerated for
  its one `ALTER` (the pass never creates that table). The auth worker's column step already re-probed after a failed
  `ALTER`; it now reports the `ALTER`'s own error. The migration contract tests inject a non-duplicate failure into every
  `ADD COLUMN` of both workers.
- **`nostr-bbs-relay-worker`, `nostr-bbs-core`:** the relay refuses, before storing it, a kind-31403 decision whose `e` does
  not cite the request its case (its `d`) holds (`blocked: decision_case_missing`, `decision_cites_no_request`,
  `decision_request_not_case_request`). Before, such a decision was stored and only its projection refused, and storing it
  replaced the signer's earlier decision on that case: since the KF-37 fix a member could make a kanban request reuse a
  live case's `d`, so an admin's approval of it evicted their own decision on that case (KF-38). Kanban requests now carry
  `d` = `kanban-approval:<random>` (`KANBAN_APPROVAL_D_PREFIX`), and the kanban decision builders refuse any other request
  (`KanbanError::RequestOutsideKanbanNamespace`); a kanban request made before this change must be raised again. New
  contract vectors: `contracts/governance/v1/response-binding-vectors.json`.
- **`nostr-bbs-relay-worker`, `nostr-bbs-auth-worker`:** tests now pin the migration contract (the numbered files are
  apply-once; `ensure_schema` and the auth bootstrap are the idempotent path; no repeated number beyond the two `0015`
  files; no unlisted destructive statement from `0012` on). Three fixes found by them: `0012` no longer creates
  `recipient_keys.proof` (so `0013` applies after it), `ensure_schema` adds `agent_registry.panel_address` after it creates
  `agent_registry`, and creates `idx_broker_cases_stale_after`. Operator procedure:
  [`docs/runbooks/applying-pending-relay-schema-changes.md`](docs/runbooks/applying-pending-relay-schema-changes.md).
- **`nostr-bbs-core`:** `contracts/nip59/v1/` is a vendorable NIP-59 unwrap conformance corpus (13 gift wraps, one per
  link of the trust chain: wrap kind and signature, wrap decrypt, seal kind, signature and decrypt, rumor kind, and the
  rumor's author bound to the seal's signer), generated deterministically and checked against `unwrap_gift_kind` by
  `tests/nip59_conformance.rs`. Test and data only; no code change.
- **Docs:** the relay runbook's deploy step (`docs/runbooks/applying-pending-relay-schema-changes.md` section 5) now uses the
  DreamLab website's dispatch-only relay job (`workers-deploy.yml`, `target` = `relay`) and keeps the hand procedure as the
  fallback; the cited "RUNBOOK §9" is gone from the website. Still never run against a live account.
- **Docs:** the kit publishing section of `docs/BASELINE-architecture.md` gains a release checklist: a change to a published
  crate bumps its version in the same pull request, because `nostr-bbs-config` `1.0.0-beta.23` now names two different
  sources (the published crate and the source from `5dcdc6fd`).
- **`nostr-bbs-relay-worker`, `nostr-bbs-client-core`, `nostr-bbs-forum-client`, `nostr-bbs-core`:** the relay publishes its
  ADR-2024 rollout mode in NIP-11 (`nostr_bbs.panel_binding`: `mode`, and the tiers at which a decision needs a rationale).
  The client's tier preview follows it (the bound rule under `enforce`) and takes the default tier from the relay's
  document; the kanban card asks for a rationale, and sends it as the 31403's `reasoning`, only when the relay will require
  one. With `GOVERNANCE_PANEL_BINDING=warn` (the default) nothing a member or admin sees changes.
- **`nostr-bbs-poker-citizen`:** a payment claim whose transaction id is 64 characters but not hex is ignored, so it no
  longer starts the grace that lets a debtor sit before the chain shows the payment (DW-POKER-CLAIM-NONHEX-TXID).
- **`nostr-bbs-relay-worker`, `nostr-bbs-client-core`, `nostr-bbs-forum-client`:** ADR-2014 phase 1 items: the admin member
  list returns each member's trust level, suspension and silence, and the member table shows them instead of a fixed `TL0`
  and an always-off silence switch; the relay's whitelist writers store pubkeys in lower case. No schema change.

- **`nostr-bbs-core`:** gift-wrap rumor serialised in a fixed key order (plaintext bytes change, rumor id does not);
  kanban 31403 decisions carry the request's `d` and so join its case (KF-37); ADR-2024 `effective_tier_bound` and
  panel addresses; `contracts/nip98/v1/` conformance corpus; the ontology deadline parser no longer panics on
  multibyte input.
- **`nostr-bbs-relay-worker`:** the schema gate's stored stamp now includes `PUSH_ENABLED`, `RECIPIENT_KEYS_ENABLED`
  and `ZONE_GROUPS_ENABLED`, so switching a flag on at deploy time creates its tables; the wrangler template declares
  `RECIPIENT_KEYS_ENABLED` and `ZONE_GROUPS_ENABLED` (`"false"`). Panel binding behind `GOVERNANCE_PANEL_BINDING`
  (`warn`); zone epoch claims checked against the owner's epoch registry.
- **`nostr-bbs-client-core`:** a restored local-key session whose stored secret does not derive its stored pubkey is
  refused and cleared; an event returned by a NIP-07 extension is verified (id, signature, session key, and the kind,
  tags and content asked for) before use.
- **`nostr-bbs-bbs-client`:** the app rebind shows a failed bake as a failure instead of "Rebind complete!".

- The delegated Stratum terminal, voice and telemetry now live only in the retro BBS at `#/stratum`. The terminal opens first, follows the BBS palette and displays live output. Switching accounts or nodes clears the session. The main forum retains administration, invitations and private storage.

## [1.0.0-beta.23] — 2026-12-19

`nostr-bbs-core`, `nostr-bbs-config`, `nostr-bbs-mesh` and `nostr-bbs-rate-limit` move together from `1.0.0-beta.22` to
`1.0.0-beta.23` in lockstep.

- **`nostr-bbs-config`:** extends `[stratum]` with `[[stratum.mesh_nodes]]` (federated Stratum nodes with alias,
  canonical origin, `did:nostr`, BBS phosphor theme, and tmux session name) and `default_delegated_pubkeys` (operator
  pubkeys enabled by default for the cross-federation Stratum interface), projected by `forum-env` into
  `STRATUM_MESH_NODES` and `STRATUM_DELEGATED_PUBKEYS` (ADR-2046). Adds `STRATUM_MESH_COHORT` (`"stratum-mesh"`).
- **`nostr-bbs-client-core`, `nostr-bbs-forum-client`, `nostr-bbs-bbs-client`:** adds the gated cross-federation
  Stratum Mesh workspace (`/stratum` and `#/stratum`) with three BBS-styled tabs — `[1] BBS TEXT` (pure-Rust VT100/ANSI
  emulator with geometric 2×4 Braille `<canvas>` rendering, mobile accessory keybar, and tmux window switchers),
  `[2] CAPYBARA VOICE` (`stratum-animation` `0.1.0-alpha.30` animated capybara with client-side Web Speech STT/TTS,
  explicit browser vendor privacy consent, editable sanitised draft confirmation, and Layer 1 server speech fallback
  hook), and `[3] TELEMETRY` (`stratum-animation` federation globe & terrain with live CORS node reachability probes).
  Upgrades `stratum-node-core` to `=0.1.0-alpha.30` and adds `stratum-animation = "=0.1.0-alpha.30"`.
- **Admin delegation controls:** adds the global **Cross-Federation Stratum Interface (Delegated Users)** checkbox in
  Admin → Settings (`stratum_federation_enabled`, default `true`) and per-user **Stratum Mesh** delegation checkboxes in
  Admin → Users (backed by the existing whitelist cohorts API with zero D1 migration), enabled by default for
  configured `default_delegated_pubkeys`.
- **Previously unreleased on `main`:**
  - Merged topics show every post in date order, regardless of the chosen main topic.
  - Forum admins can [merge topics](docs/forum-access.md#merge-topics), review similar titles and undo a merge within a section.
  - Added recent visitors with per-account browser opt-out below the forum section description. See [section privacy](docs/forum-access.md#recent-section-visitors).
  - The forum and BBS sync encrypted read positions and recent post acknowledgements across sessions using the same key. Opening a section no longer clears its replies. See [read progress](docs/forum-access.md#read-progress-across-sessions).
  - Admins can tick multiple accounts and group them in one reversible operation. The whitelist uses indexed profiles, retries transient reads and distinguishes failed loads from empty lists.
  - [Member access](docs/forum-access.md) now includes private sign-in links, expandable admin groups, retryable zone invites and issuer-side encrypted grants. Auth setup runs once per warm isolate.

## [1.0.0-beta.22] — 2026-12-10

`nostr-bbs-core`, `nostr-bbs-config`, `nostr-bbs-mesh` and `nostr-bbs-rate-limit` are published together at
1.0.0-beta.22, in lockstep. Only `nostr-bbs-core` changed in source since 1.0.0-beta.21: a behaviour change in the
NIP-98 verifier, a new public `is_canonical_pubkey`, and a new `pod_layout` module behind the `did` feature (details in
`crates/nostr-bbs-core/CHANGELOG.md`). Config and mesh have no source change, and rate-limit's source is unchanged (its
packaged manifest now requires `solid-pod-rs` 0.5.0-alpha.27, and it verifies tokens through core), so the four stay one
version. No public item is removed or changed in signature, so the release is not breaking for the Rust API.

- **`nostr-bbs-core` (behaviour change):** `nip98::verify_token_full`, and so every verifier built on it
  (`verify_token`, `verify_nip98_with_replay`, and the `nostr-bbs-rate-limit` entry points), refuses a token whose
  `pubkey` is not exactly 64 **lower-case** hex characters (`Nip98Error::InvalidPubkey`, whose message now says so). It
  used to accept upper case, which verifies because the event id covers the pubkey as written, so one key could present
  as two identities that string comparisons (pod names, ACL agents, quota rows) treat as different. A client that signs
  with an upper-case pubkey field must lower-case it; every client of this kit already does. New helper
  `nip98::is_canonical_pubkey`; new `pod_layout` module (feature `did`) with the recorded WebID layout of a pod.
- **`solid-pod-rs` 0.5.0-alpha.27** (was alpha.24; still a caret requirement) for core's `did` feature and for
  rate-limit.
- Config and mesh: no change; they move with the others.
- Unpublished application crates (workers, forum and BBS clients, bulk import, preview fetcher) keep their own
  versions and build from source. `nostr-bbs-setup-skill` (1.0.0-beta.10) is unchanged since the last release and its
  `^1.0.0-beta.10` dependencies accept beta.22; `nostr-bbs-ascii` was released on its own as 1.0.0-beta.11 and
  1.0.0-beta.12 (sections below) and is not part of this release.

### Changed

- **New member pods get a JSON-LD WebID card at `profile/card.jsonld`; existing pods keep `profile/card` and their
  `…/profile/card#me` WebID for ever.** `solid-pod-rs` moves to `0.5.0-alpha.27` (its `Layout` helpers and
  `generate_webid_jsonld`; the unsuffixed `webid_url` and `generate_webid_html` are byte-identical, and a golden test
  captured from the previous release pins every Legacy output: DID document, WebFinger answer, card HTML, WebID URLs).
  Each pod's layout is **recorded**, in the new nullable `quota_usage.profile_layout` column of the shared auth D1
  database (`NULL` = Legacy, `jsonld` = JSON-LD, anything else an error; every existing row stays `NULL`), and is never
  inferred from which files exist. The column is added at worker start-up like `limit_explicit`, and
  `crates/nostr-bbs-auth-worker/migrations/0006_quota_usage_profile_layout.sql` mirrors it. Provisioning records the
  layout first, writes every object create-only, and writes the root marker last, so an interrupted creation resumes
  under the same layout; re-provisioning an existing pod, or a key that already has a `quota_usage` row, never rewrites
  it, adds a card in the other layout or changes its WebID. The DID document, WebFinger `self` link, `.provision` and
  `/.pods` answers, `/api/profile` and the BBS client's WebID all follow the recorded layout; a failed or unknown
  recorded layout answers 503, never Legacy. `profile/card.jsonld` is served as `application/ld+json`, validated on PUT
  and PATCH (422) for a JSON-LD pod, and 404 when absent (never generated); on a Legacy pod it is an ordinary document.
  The pod browser lists both card paths and signup shows the WebID the pod worker reports.
- **The D1 row is the only decider of a pod's layout.** Provisioning inserts a proposal (`NULL` when anything is stored
  under the pod's prefix, `jsonld` when nothing is) with `ON CONFLICT DO NOTHING`, reads the row back and follows it, so
  two concurrent first provisions can no longer leave one pod with both cards. Any authorised write or delete on a pod
  ensures the key's row exists first, by the same rule provisioning uses (objects stored: `NULL`; nothing stored: `jsonld`), so a new member's first write does not fix them as Legacy. On a pod recorded as JSON-LD, creating or changing `profile/card` is refused
  (409). Rollout needs a one-off backfill of `NULL` rows for existing pods, **before** this version is deployed:
  [`docs/runbooks/profile-layout-rollout.md`](docs/runbooks/profile-layout-rollout.md), with
  `nostr-bbs-import pod-layout-backfill --pod-quota-mb <POD_QUOTA_MB>` to generate the SQL from an R2 listing. A bulk-import `quota.sql` now records
  every imported member with a `NULL` layout.
- **Behaviour change for existing members: `/api/profile` answers with the stored card's real content type.** It used
  to label the legacy HTML card `application/ld+json`; it now says `text/html`, with a sandboxing
  `Content-Security-Policy` and `X-Content-Type-Options: nosniff` (the HTML is member-editable). The body bytes are
  unchanged. A JSON-LD card is `application/ld+json`.
- **Behaviour change for existing members: the DID document and the WebFinger answer now read D1.** For a Legacy member
  they are byte-identical to the previous release, but during a D1 outage they answer 503 (`layout_unavailable`) where
  the previous release answered from the key alone. A failed or unknown layout read is never answered as Legacy.
- **Behaviour change for existing members: writes, deletes and ACL edits ensure the pod's row first.** Every
  authorised write, `DELETE` or owner ACL change on a pod now begins with a D1 `INSERT … ON CONFLICT DO NOTHING` of the
  key's `quota_usage` row (never changing an existing one). During a D1 outage these requests answer 503
  (`layout_unavailable`) where they used to work for a member whose row already exists. And an authorised write that
  then fails (404, 413, 422) on a key that never had a row still leaves that row behind, which records the key as
  Legacy.
- **Known limit.** A key that is given a `quota_usage` row by another route before it has a pod (the admin `/.quota`
  call, a bulk-import `quota.sql`, a zone-media write, the owner's own first upload) is recorded as Legacy and
  provisions as Legacy. A Legacy pod deprovisioned before this release has no row and looks new.
- **Fixed: a pod key has one spelling.** The NIP-98 verifier (`nostr-bbs-core`) refuses a token whose pubkey is not 64
  lower-case hex characters (it used to accept upper case, so one identity could sign for a second pod name), and the
  pod worker lower-cases every pod key from a path or body, including `POST /.pods`, `…/.provision`, and the public DID
  document and WebFinger lookups (an upper-case lookup now answers with the lower-case DID and WebID), so a second R2
  namespace, quota row and `did:nostr:` identity cannot be created for the same member.
- `POST /pods/<key>/.deprovision` keeps a `quota_usage` row for the pod (creating it, with no layout, if the pod never
  took a write) so a Legacy pod that is torn down and provisioned again stays Legacy and keeps its WebID.
- A pod's objects are written create-only during provisioning (an existing object is never replaced), and the root
  container marker is written last.
- **Stratum client: `stratum-node-core` `=0.1.0-alpha.16` (profile card is JSON-LD).** `nostr-bbs-client-core` moves
  its exact pin from alpha.14 and reads and writes the member's Stratum card at `profile/card.jsonld`
  (`application/ld+json`, WebID `…/profile/card.jsonld#me`) with the ACL at `profile/card.jsonld.acl`, through the
  crate's own `profile_card`, `profile_acl` and `profile_card_path`. The join flow now passes the card's absolute URL to
  `card_names_owner`, and treats a card reply as published only when its `Content-Type` is exactly
  `application/ld+json`: a `charset` parameter, `text/turtle` or no type leaves the card as "not ours", which the flow
  never overwrites. A node still on alpha.14 or alpha.15 does not publish the new path, and an alpha.16 node does not
  publish the old one, so deploy the client after the nodes upgrade; a member whose card is unpublished repairs it
  with `stratum profile init`. Nothing changes in the forum's own pod worker, auth worker or their WebIDs. Crate
  versions are not bumped.

## nostr-bbs-ascii 1.0.0-beta.12 — 2026-12-09

`nostr-bbs-ascii` moves from 1.0.0-beta.11 to 1.0.0-beta.12 on its own; no other crate is re-released. **Not breaking:**
the public API is unchanged, and the output is identical for every input that rendered correctly before. `render_luma`
computed its sampling positions as `cy * src_h` and `cx * src_w` in `u32`, which passes `u32::MAX` for a very long image
within `MAX_PIXELS` (a 10.8 M × 1 PNG at 400 columns, or 1 × 15 M at 300 rows): debug builds panicked and release builds
sampled the wrong pixels. The sampling, the area guard and the source index are now computed in `u64`; the area guard
used to wrap for declared dimensions such as 65 536 × 65 536 and accept an empty slice. `to_plain`, `to_html` and
`to_ansi` no longer panic on an empty render, and `to_plain` sizes its buffer from the cells rather than the public
`cols`/`rows` fields. Details are in `crates/nostr-bbs-ascii/CHANGELOG.md`.

## nostr-bbs-ascii 1.0.0-beta.11 — 2026-12-09

`nostr-bbs-ascii` moves from 1.0.0-beta.10 to 1.0.0-beta.11 on its own. It was last released in lockstep with the kit at
1.0.0-beta.10 and has not followed the kit line since. This heading is not the kit's `[1.0.0-beta.11]` of 2026-09-14,
further down. The changes since 1.0.0-beta.10 come from #127 and are itemised in `crates/nostr-bbs-ascii/CHANGELOG.md`.
**Breaking:** `AsciiError` is `#[non_exhaustive]` and gains `NotAnImage`, which is now returned for non-image bytes
that used to return `Decode`. Also, `render_bytes` checks the header against `MAX_PIXELS` before decoding, bounds
decodes with the new `MAX_DECODE_BYTES`, and downscales a JPEG during decode. The crate now has a README, a CHANGELOG
and docs on every public item. No other crate is re-released: `nostr-bbs-setup-skill` 1.0.0-beta.10 differs from its
published source by one `clippy::double_must_use` allow attribute only.

## [1.0.0-beta.21] — 2026-12-09

`nostr-bbs-core`, `nostr-bbs-config`, `nostr-bbs-mesh` and `nostr-bbs-rate-limit` are published together at
1.0.0-beta.21, in lockstep. Core, config and rate-limit changed since 1.0.0-beta.20; mesh has no source change and moves
with them so the four stay one version (it depends on config, whose public schema changed). Core's own changes are
itemised in `crates/nostr-bbs-core/CHANGELOG.md`. The application crates (workers, forum and BBS clients, preview
fetcher) are not published; deployments build them from source. `nostr-bbs-setup-skill` (1.0.0-beta.10: no change
since 1.0.0-beta.20, no use of the removed native-pod items, and its `^1.0.0-beta.10` dependencies accept beta.21) is
not re-released. `nostr-bbs-ascii` (1.0.0-beta.10) changed in #127 but does not depend on the four and is not part of
this release.

- **`nostr-bbs-config` (breaking):** the `[stratum]` section replaces `[native_pod]` (ADR-2045, entries below);
  `ForumConfig::native_pod` and `schema::NativePod` are removed, while a leftover `[native_pod]` table is still accepted
  and ignored. Also new since 1.0.0-beta.20: `[[zones]] channels` pins and the `validate-zone-config` command,
  `[preview].allowed_hosts`, per-zone search mode, the `history_from_epoch` floor, the key-rotation-on-removal setting
  (ADR-2040, off by default), poker group no-limit settings (ADR-2041, ADR-2042), and `forum-env` projection of
  `[stratum]` into `window.__ENV__`.
- **`nostr-bbs-core`:** precomputed-conversation-key NIP-44 and sealed-envelope helpers, `sealed::OriginalSealer`,
  outer topic and reply tags on sealed envelopes with a stricter outer-shape check on open, kanban approval-column
  checks, `BootProfile` bound to the baked identity's pubkey, and the zone-rotation SQL used by ADR-2040.
- **`nostr-bbs-rate-limit`:** `verify_nip98_at` and `verify_nip98_at_with_store` check a NIP-98 token against the
  request-arrival time for workers that read a large body first, capped at `MAX_TRANSFER_SECS`, with replay rows kept
  for `ARRIVAL_REPLAY_TTL_SECS` (pod worker attachment uploads, #162).

### Kit tags `v1.0.0-beta.21-rc.1` to `-rc.3` (2026-11-22)

Kit tags `v1.0.0-beta.21-rc.1` (da08b53, #89) and `v1.0.0-beta.21-rc.2` (3c48e26, #90 to #94). Only the relay worker and
the forum client changed; the four published library crates are unchanged since 1.0.0-beta.20. None of this has been
exercised in a browser or against a live relay at the time of writing: the PR threads record that the live test follows
the repin. Operator procedure for the upgrade: [`docs/runbooks/relay-deletion-and-tombstones.md`](docs/runbooks/relay-deletion-and-tombstones.md).
Decisions: [ADR-2033](docs/adr/ADR-2033-nip09-tombstones-member-deletion-gate-and-deleter-scoped-sync.md),
[ADR-2034](docs/adr/ADR-2034-absence-is-reported-only-after-an-authenticated-answer.md), and the 2026-11-22 section of
[ADR-2016](docs/adr/ADR-2016-end-to-end-encrypted-zones.md).

> Note 2026-11-23: kit tag `v1.0.0-beta.21-rc.3` (`fd31193`, #98) followed, and the operator has since run the
> encrypted-zone cold link live on a deployment of `fd31193` (entry below). The rest of this section is not re-verified live.

### Native pod tier removed (ADR-2045)

The self-hosted native pod tier of ADR-093 is gone. It was dead or broken in the kit: the `[native_pod]` section was
parsed and never read, the client's native card appeared only when the build-time `NATIVE_POD_URL` was set, and the
admin "Provision" button called an auth-worker route that forwarded a shared admin key to an external pod server and
relayed its answer verbatim (CLOSEOUT-SECURITY-AUDIT findings on the provision forwarder and the unvalidated section).

- **Auth worker:** `POST /api/native-pod/provision` and its handler are deleted; the route now falls through to 404. The
  `NATIVE_POD_URL` var and the `NATIVE_POD_ADMIN_KEY` secret are no longer read. Operators can delete both after
  deploying this worker.
- **Forum client:** the native pod probe and card on `/pod` and the admin "Provision Native Pod" panel are deleted, as is
  the `?tab=nativepods` alias. The Workers pod tier, its git probe and `GitPanel` are unchanged.
- **`nostr-bbs-config` (breaking):** `ForumConfig::native_pod` and `schema::NativePod` are removed. A leftover
  `[native_pod]` table in `forum.toml` is still accepted and ignored, pinned by a test, so a deployment can repin before
  deleting it.
- `scripts/anti-drift-lint.sh` rule 4 refuses `NATIVE_POD`, `NativePod` and the provision route in `crates/`.
- **Operator action required** if you ran the native tier: `wrangler secret delete NATIVE_POD_ADMIN_KEY` (and
  `NATIVE_POD_URL`, if set as a secret) on the auth worker; revoke or rotate that admin key on, or decommission, every
  native pod server that accepted it; remove the `NATIVE_POD_URL` variable from CI. Removing the binding from
  `wrangler.toml` deletes neither.

### Stratum steward invitations from the admin Users tab (ADR-2045, proposed)

A forum administrator whose key the Stratum node lists in `membership.stewards` sees "Invite to private storage" in the
admin Users tab. Everyone else sees nothing: the panel appears only after a signed probe the node answers as a
steward's. The steward picks a member; the node issues an invitation bound to that member's key, within its free
capacity; the forum shows the link `<site>/pod#stratum-join=<invitation>` to copy, or sends it by encrypted direct
message. Not a steward, the steward's own key, a key the node's administrator removed (only the administrator can
re-admit it), a key that is already a member, no free slots, invitations off, an earlier workspace present and other
refusals each have their own message. The steward route is new in Stratum 0.1.0-alpha.14, now released; no published
crate exposes its request and answer types, so they stay local copies. A test compares them with a hand-written mirror
of the alpha.14 controller's shapes, checked against the source by review; it would not detect a change on the node. A
401 to the steward check is not read as "not a steward": the gate gives it both to a signature it did not accept and,
while its gate-wide signature budget is spent, to a validly signed non-steward. The panel stays hidden, the console
says both, and the check is not retried; it runs when the admin members list is opened from another view, and a click
on the view already showing sends none. After a 429 the next attempt is newly signed with the same operation id, never
resent. The operation id is also kept after a lost answer, 500, 502, 504 and any 503 but `runner_unavailable`, when the
node may have issued, so trying again returns the same invitation instead of a second one holding another slot. The
node's answer is read ignoring fields a newer node adds. Requests to the admission and steward routes send only
`Accept`, `Authorization` and `Content-Type`, the node's narrower preflight list there.

The membership probe now asks `GET /api/v1/admission/operation` after a 403 on the member's pod root, because a
redeemed but still reserved key gets the same 403 as a key with no membership. Join polling follows the node's own
client (250 ms doubling to 2 s) and honours `Retry-After`.

### Private storage card and in-app join on a Stratum node (ADR-2045, proposed)

When `window.__ENV__` names a node (`STRATUM_ORIGIN`, `STRATUM_NODE`), signed-in members see a "Private storage" card
on `/pod`. Without the pair nothing is shown. Requests go from the browser straight to the node, signed by the member's
own key; the node must list the forum's origin in its browser origins before any of this works.

- **Membership:** a signed `GET` of the member's own pod root. Unreachable, origin not allowed, timed out, clock and
  rate refusals are each a stated state with "Try again". The node-wide admission operation read is used only during a
  join or on "Check membership".
- **Files:** list folders, preview text and raster images, download, upload (create-only, with an offered replace on a
  conflict) and delete files. `GET`, `HEAD`, `PUT` and `DELETE` only; no git on this tier.
- **Join:** an invitation from `#stratum-join=<id>` (removed from the address bar at once) or pasted; the node's notice,
  pinned to the configured node and origin, shown verbatim and accepted explicitly; then the node's own sequence
  (redeem only if no membership, poll, profile card and access rules, confirm). A lost redemption is never resent.
- `client-core` now depends on `stratum-node-core` `=0.1.0-alpha.14` at runtime (it is `publish = false`); no new
  `getrandom` entry is needed for wasm32.

### Stratum node for private member storage: config and request primitives (ADR-2045, proposed)

The first half of the replacement. Nothing is shown to members yet: the private storage card and the in-app join
follow, and need the Stratum gate's cross-origin support.

- **`nostr-bbs-config`:** an optional `[stratum]` section with `origin` and `node`, both or neither. `origin` must be a
  canonical `https` origin under the node's own rules (lowercase host, optional non-default port, no path, query,
  fragment or trailing slash), because the node compares signed URLs byte for byte; `node` must be `did:nostr:` plus
  64 lowercase hex. Unknown keys are refused. New `stratum` module (`StratumNode`) and `client_env` module, and a
  `forum-env` command that prints the `STRATUM_ORIGIN` / `STRATUM_NODE` pair from the validated `forum.toml` (JSON, or
  with `--script` a `<script>` merging into `window.__ENV__`) for the deploy step to inject.
- **`client-core`:** `auth::nip98::nip98_unsigned_event` and `sign_nip98_token` factor the signer-path builder out of
  `create_nip98_token_with_signer` (tags and their order unchanged). A new `stratum` module reads the node from
  `window.__ENV__` with the config rules, builds pod URLs that need no percent-encoding, models requests so that a body
  travels exactly with PUT and POST, and signs immediately before `fetch` with a nonce.
- A native test proves the forum's tokens verify under Stratum's own `verify_request` (`stratum-node-core`
  `=0.1.0-alpha.14`, the same exact pin client-core depends on).

### Unread: a dot per topic, unread-topic counts per section, and a floor

A member reported that unread state could not be trusted: the index chips missed sections not opened for days, and in a
section the only signal was title weight, which marked nearly every topic. Four changes, all in the clients:

- **A floor per account.** Everything at or before it counts as read in every topic. It is set once per browser to 14
  days before the account's marks first load there, so a topic never opened in this browser is unread only for recent
  activity, not for its whole history. "Mark all read" on the forum index moves it to the present.
- **A dot on unread topic rows**, as well as the bold title, in the forum; the retro board's NEW follows the same rule.
  Both now also honour a followed topic's read marker, so a followed topic read on another device no longer shows unread.
- **Section chips count unread topics from the relay.** The forum index and a zone's section cards ask the relay's section
  stats ([ADR-2038](docs/adr/ADR-2038-one-request-returns-a-section-s-topic-stats.md)) for each section, one request at a
  time, and show "N unread": topics whose latest activity is newer than the reader's mark and floor. A section not loaded
  this session is counted, a glance at a section no longer clears its chip, and reading a topic lowers the count. Where
  the stats are unavailable (signed out, an older relay, a refusal) the chips fall back to posts since the last section visit.
- The relay's section stats list only posts carrying the topic marker, so a reply to an older, unmarked thread is not in
  the count. A section card therefore still shows "N since last visit" (or "New since last visit") when no listed topic is
  unread but posts have arrived since the reader's last visit; "Mark all read" clears that too. A stats request that times
  out or is refused as busy or rate-limited is asked again, up to three times.
- Read state is still kept per browser. Carrying it between devices is the next change.

The model is described in [`docs/audit/2026-12-06-unseen-posts.md`](docs/audit/2026-12-06-unseen-posts.md).

### Emoji picker: the full set, searchable, fetched on demand

The composer and the reaction bar share one emoji picker: their quick row first, then recently used, the member's own
emoji (add and remove as before), and "More" with every emoji up to Emoji 15.0 by category, a skin-tone choice and a
search box ("happy" finds 😀, `:tada:` finds 🎉). The catalogue is a separate file fetched the first time "More" or
search is used, not part of the app bundle (which grows by about 21 KB gzip); if it cannot load, the quick, recent and
own tiers still work and a Retry appears. Source data: emojibase-data 18.0.0, MIT ([ADR-2044](docs/adr/ADR-2044-emoji-catalogue-is-fetched-on-demand-not-compiled-in.md)).

### Topic rows: no bell

The subscribe bell is gone from topic rows, and so is the row padding reserved for it. On touch and pen, swiping left
still subscribes or unsubscribes, and swiping right still copies the topic's link. With a mouse or keyboard, open the
topic and use its Subscribe button (`aria-pressed`, focus ring), which is unchanged. The subscribed-topics panel's empty
state now says this.

### Poker: group no-limit tables for the chain asset

`[poker.group] money = true` with a house seat started with `--group-max-seats N` (3 to 9) adds group tables to the chain
tables: open one or join one listed, it deals when full or 45 s after its third member, no-limit, the house dealing with
no seat of its own. Seats go in pubkey order and the button is drawn from the shuffle, so the house chooses neither. When
the hand ends your browser replays it and checks the house's account of who pays whom (`group::bind_group`) before paying;
each loser pays each winner it owes with its own transfer, memos `hand:<root>` and `from:<payer>`, and the house clears a
debt only from that debtor's own payment. A slow member is checked or folded after 90 s. The protocol stays version 1:
every new field is additive. The forum shows group tables only where its house seat deals them, so a deployment that opts
in before restarting its house seat stays heads-up. Decision: [ADR-2042](docs/adr/ADR-2042-group-money-tables-settle-one-transfer-per-debt.md).

### Poker: group no-limit at the practice table, opted in per deployment

`[poker.group] practice = true` (with `max_seats`, 3 to 9, default 6) adds "No-limit, N seats" to the practice tab: you
and a house bot in every other seat, the bet sized with a slider, a number field and quick sizes (min, half pot, pot, all
in), and positions shown as BTN, SB and BB. It is for practice chips only, shown flat (the 3D table seats two), and not
coached. This is the forum client only: the BBS poker door stays heads-up. Omit the section and nothing changes: `POKER_CONFIG` stays byte-for-byte as before. Money tables stay heads-up
limit. `tests/multiway.rs` holds the Rust engine to the JavaScript on 120 recorded 3 to 9 seat no-limit hands with side
pots. Decision: [ADR-2041](docs/adr/ADR-2041-group-no-limit-tables-opted-into-per-deployment.md).

### Relay: `WRITES_CLOSED` retires a relay without losing its history

Set the relay worker var `WRITES_CLOSED` to a short message (for example where the new relay is) and every `EVENT` is
refused with `["OK", id, false, "blocked: this relay is closed to writes: <message>"]` before any other check: nothing is
stored, admitted or broadcast. `REQ`, `COUNT` and NIP-42 `AUTH` keep working, so the old relay stays readable for
switch-back and as a record. Unset or blank leaves writes open. HTTP admin endpoints are not affected. Why: a relay kept
after a move kept answering `accepted` to writes nobody read, so forgotten clients and agents looked healthy.
The deployment-specific `e2e-smoke-test.mjs` and `e2e-forum-test.mjs` (unreferenced since May, hard-coded to one
deployment's retired workers) are removed.

### Encrypted zones: removal owes a key rotation (ADR-2040), shipped switched off

Removing someone from an encrypted zone used to leave the zone key as it was until an admin remembered to press
"Rotate key". With `ZONE_ROTATION_ENABLED = "true"` on the relay worker, the auth worker and the client's
`window.__ENV__`, a removal (whitelist delete, cohort change, admin demotion, zone reset) records a rotation debt on
the relay; the relay assigns and registers epoch numbers on an admin's NIP-98 claim; an admin's browser mints the new
key, grants it to everyone still entitled and excludes the removed pubkeys by name; and a zone set to
`rotate_on_removal = "freeze"` goes read-only after `rotate_freeze_grace_secs` if nobody rotates. Members of a zone
with a rotation pending see a notice.

**Off by default.** With the switch absent (any value but the exact string `"true"`), the relay's new routes answer
404, no gate reads D1, the removal handlers run their old statements, the client makes no extra request and asks for
no extra signature, and an existing `ZONE_CONFIG` loads and projects byte for byte as before. The one thing that runs
regardless is six `CREATE TABLE IF NOT EXISTS` statements in the relay's once-per-deploy schema pass (also in
migration `0018_zone_rotation.sql`). Enable all three switches together, workers first: relay on with the client off
records debts that nothing clears. New optional zone keys: `rotate_on_removal` (`owed` | `freeze`),
`rotate_freeze_grace_secs`. Not exercised against a live D1 database or in a browser; see the ADR's Verification and
its list of known limits.
Decision: [ADR-2040](docs/adr/ADR-2040-removal-from-an-encrypted-zone-owes-a-key-rotation.md).
### Forum client: the page links of a topic no longer take the app down (the reported "disposed" panic)

The panic a member reported (`Tried to access a reactive value that has already been disposed`, three times in a row)
was located by disassembling the deployed build at the reported addresses: the frame that reads the signal builds a
`?page=N` link. It is the `href` of each link in the topic pager (`components/pager.rs`), which read the topic address
with `get`. When the topic page is torn down while those effects are queued, the address signal is already disposed and
`get` panics. The read is now `try_get`, as the "new replies" link beside it already was. The earlier hardening (#159)
was aimed at the post cards and did not touch this read. A source test pins it. Not reproduced in a browser.

### Forum client: a topic you have read opens at its newest post

A topic with nothing unread opened at the top of its last page, so a reader who had read everything scrolled down to
reach the reply box. With a read mark, no unread post and no linked post, the page now opens on its newest post
(`caught_up_target` in client-core `topics/pages.rs`). Unchanged: a topic with unread posts opens at the first unread
one, a topic never opened opens at its top, and a page the reader turns to opens at its heading.

### Forum client: a pinned section leads the zone page too

A zone's `section_order` put a pinned section first on the Forums index tile and in the retro BBS, but the zone's own
page (`pages/category.rs`) sorted its sections by name only, so a pin such as `section_order = ["zone2-rants"]` had no
effect there. The zone page now uses the same rule (`section_cmp`, then name). Ordering only: no config, relay or key
change. Two unit tests cover a pinned zone (reached by slug and by id) and an unpinned one.

### Forum client: post cards and the reaction bar read their own state with `try_*` (hardening; root cause not confirmed)

Follow-up to the entry below, for the same three-panic report. That change covered values the thread page owns; this
one covers values a post card owns. Cards are keyed by content, so an edit, a decrypt or a new child reply disposes
and rebuilds a card while the page stays up, and the card's nested closures stay subscribed to app-level stores (the
reaction aggregate, thread subscriptions, the profile cache) for a task hop longer. A store write in that window
re-ran them against the disposed card. With an extension signer each decrypt lands as its own store write, which is
the likely reason the report came from a NIP-07 user; that is an inference from the code, not something observed.
Changed to `try_*`: `ReactionBar` (`reactions`, `reactors`, the "who reacted" and picker flags, the emoji draft), the
thread cards' `is_author`, `can_delete`, `is_editing`, `engaged`, `is_own` and the Subscribe button's `pressed`, and
the display-name reads in `KeyName`, mentions, the tip button and message bubbles. A source test
(`a_post_card_never_reads_its_own_values_with_a_panicking_read`) keeps the card and reaction-bar reads on `try_*`. The
panic was not reproduced before or after, so this is not confirmed as the fix.
### Link cards in encrypted zones for allow-listed sites; YouTube cards via oEmbed

Operator decision, recorded in [ADR-2016](docs/adr/ADR-2016-end-to-end-encrypted-zones.md) (2026-11-30). A post in an
end-to-end encrypted zone now gets a link card when its site is on the preview allow-list. The client checks
`window.__ENV__.PREVIEW_ALLOWED_HOSTS` before any request, using the worker's matching rules, so a link to an unlisted
site never reaches the preview worker. A URL with credentials, a port or an IP literal never passes. Without the list
there are no cards in encrypted zones. Both render paths, `pages/thread.rs` and `components/message_bubble.rs`, go through
`link_preview::card_link`. The gate now goes by the zone as well as the post. Until now a plaintext post in an encrypted zone
(one imported before the zone was sealed, for instance) sent its link to the worker whatever the site. With encryption on, an
unknown zone counts as encrypted.

A card's image still loads from the third-party site in the viewer's browser. Deployments must add
`PREVIEW_ALLOWED_HOSTS` to the forum client's `window.__ENV__`, or encrypted zones stay without cards.

Preview worker: YouTube video links (`watch`, `shorts`, `live`, `youtu.be`, on `www.`, `m.` or `music.`) now get their card
from YouTube's oEmbed answer. A plain fetch of the page failed with "too many redirects" at YouTube's consent or bot check.

### Forum client: thread page view reads page state with `try_*` (hardening; root cause not confirmed)

A member's browser hit three fatal WASM panics (`reactive_graph-0.1.8/src/traits.rs:388`, "Tried to access a reactive
value that has already been disposed") straight after posting a reply in an end-to-end encrypted thread on build
`c52d95f3` (kit 4502bf7). That line is the tracked `Get::get`, so the panicking read was a plain `.get()`. The client
was left frozen until a reload. Two staged reproductions with a symbol-carrying build did not trigger it, so the
panicking call site is **not** confirmed. This change removes the remaining candidates of that kind in
`pages/thread.rs`: the painted page's pager, fallback note, root-post and "new replies" closures (`position`,
`root_view`, `shown`, `topic_path`), the composer's quote chip (`reply_target`), the page gate (`has_zone_access`)
and the cards' Reply buttons (`can_reply`). They sit several render levels below the page and read page-owned values
that the channel store drives, the same class #120 fixed elsewhere in this file. A source test
(`the_page_view_never_reads_a_page_owned_value_with_a_panicking_read`) keeps them on `try_*`. Other components with the
same pattern (`ReactionBar`, `KeyName`, per-card signals) are unchanged.

### Forum client: the iOS install card no longer pretends to install

A member reported that on iPhone, Settings → Install the app offered a "Continue to the app" button. It saved the key in
Safari, reloaded the page, and left them in Safari with no Home Screen app and a status line saying "Saved on this device".
On iOS the Home Screen app has its own storage, so a key saved in Safari can never sign it in. All the step did was leave
the private key stored in Safari. On iOS Safari the card now shows the Add to Home Screen steps, and nothing is saved and
nothing reloads. The steps start with how to bring back a hidden Safari toolbar, say that Share may sit under the "···"
menu, and end with leaving Safari for the new icon. A line says the forum works fine in Safari for anyone who would
rather not install. The installed app still saves the key after its own first sign-in (`app.rs` standalone re-bake).

The status line now reports only what the page can see. Outside the installed app it never says "installed". On iOS, if
the old flow saved a key in Safari, the status line says so and offers Forget this device. Inside the installed app the
card says so and hides the install controls. Android and desktop behave as before: save the key, then show the browser
prompt or manual steps. The busy state is now cleared after a successful save. `pages/settings.rs` gains the pure
functions `install_section` and `install_status`, with unit tests. `client-core`'s `ios_instructions` gains the toolbar
and "···" steps, which onboarding shares. The unused `open_installed_app` (the `?pwa=1` navigation) is removed.

### Forum client: Enter inserts a new line in the post composer

In the post and reply composer (`components/message_input.rs`), Enter and Shift+Enter now insert a new line; Ctrl+Enter, or
Cmd+Enter on macOS, sends, as does the Send button (tooltip "Send (Ctrl+Enter)"). This matches the BBS client's
"Ctrl+Enter to send". A key pressed while an input method is composing never sends. Enter still picks a candidate in the
@-mention list. The DM composer is a single-line input and keeps Enter to send. Requested by a member.
### Pod worker: video and EPUB attachments in zone containers (2026-11-29)

Package P1 of the video and EPUB attachments design. Not deployed, and not run on a real worker at the time of writing:
the tests are native unit tests, and the streaming, `Content-Length` and cron behaviour is unverified until staging.

- **Uploads.** A zone object PUT (`media/zones/<zone>/<name>`) also accepts video (`video/mp4` for .mp4 and .m4v,
  `video/webm`, `video/quicktime` for .mov; up to 40 MiB) and EPUB (`application/epub+zip`; up to 20 MiB). The
  declared type must match the extension (415 `unsupported_type`), and the file must start with the matching magic
  bytes (415 `content_mismatch`): an `ftyp` box, the EBML magic, or a stored `mimetype` entry first in the EPUB
  (an extra field is accepted). Names must be `<13-digit ms>-<4 hex>-<stem ≤ 48>.<ext>`, and a video's time must
  be within 10 minutes of the request's arrival (400 `bad_object_name`). These files are create-only (412 `exists`).
  Images are unchanged. DMs and other public paths refuse video and EPUB (415 `zone_only`).
- **Kill switch.** `ZONE_MEDIA_VIDEO_EPUB = "off"` refuses new video and EPUB uploads (415 `media_type_disabled`).
  Existing files are still served.
- **Slow uploads.** The NIP-98 clock is now checked against the request's arrival, not the end of its body, so an
  upload that takes longer than 60 s to send is no longer refused for it (new additive
  `nostr_bbs_rate_limit::verify_nip98_at`). A body may take up to 15 minutes. Replay rows written by this path
  live 1,020 s instead of 120 s, so a slowly sent replay cannot outlast the first request's row.
- **Streaming and Range.** Object GETs stream from R2 instead of loading the whole object; only the opt-in
  image→ASCII view still buffers. A single `bytes=` range is served as 206 with `Content-Range`. An unsatisfiable one
  gets 416 with `Content-Range: bytes */<size>` (previously a silent 200). Multi-range requests are served whole, and
  `If-Range` with a stale tag gets the whole object. HEAD carries `Content-Length`.
- **Video links.** `GET …/<video>?ticket` (NIP-98, membership checked like any read) returns a link
  `?exp=&sig=` valid for at most 15 minutes and never past the video's expiry. The link carries an HMAC-SHA256 tag
  (RustCrypto `hmac`, constant-time verify) under the new Worker secret `MEDIA_TICKET_KEY` (64 hex). It allows GET
  and HEAD only (405 otherwise), and only its responses carry `Cross-Origin-Resource-Policy: cross-origin`. Without
  the secret, ticket requests answer 503 `ticket_key_missing` and nothing else is affected.
- **EPUB serving.** Served as `application/epub+zip` with `Content-Disposition: attachment; filename="<name>"`,
  `nosniff` and the sandbox CSP.
- **Expiry.** Videos are deleted 14 days after the time in their name. A new table `media_expiry` (additive,
  `CREATE TABLE IF NOT EXISTS`, in `REPLAY_DB`) is written before the object. An hourly cron (`[triggers] crons =
  ["17 * * * *"]`, `#[event(scheduled)]`) deletes due objects and refunds the owner's quota in one D1 batch that
  refunds only while the row exists, so a sweep, a retry and a DELETE refund once between them. The ticket request
  answers 410 `expired` from the name alone.
- **Moderation.** A static admin or a whitelist admin (active row) may DELETE any zone object, refunding the owner.
- **Library crate.** `nostr-bbs-rate-limit` gains public API (additive, unreleased, version not bumped):
  `verify_nip98_at`, `verify_nip98_at_with_store`, `MAX_TRANSFER_SECS`, `ARRIVAL_REPLAY_TTL_SECS`. The relay and
  auth workers keep `verify_nip98` unchanged. This supersedes the note above that the published library crates are
  unchanged since 1.0.0-beta.20.

- **Review fixes.** A DELETE that races the owner's own video PUT no longer leaves an unbilled, never-swept object: after the
  put the row is re-read, and if it is gone the object is removed and the upload fails 409 `upload_cancelled`. A video or EPUB
  PUT or POST without `Content-Length` is refused 411 `length_required` (other names are still accepted without one), and one over the largest cap for its name (40 MiB
  video, 20 MiB EPUB, otherwise the general cap) 413 `too_large`, before the body is read. Deprovision deletes the pod's
  expiry rows, so the sweep cannot refund the same bytes twice. A failed EPUB put verifies with a head before refunding, as
  video does. The sweep reads up to two pages of 100 per run (stopping when a page makes no progress), and a video under
  1 KiB is refused (415 `content_mismatch`). Accepted as designed: bearer-ticket format (F6), 1,020 s replay rows (F7), and
  the 416, `zone_only`, admin-DELETE, ticket-query and HEAD/GET-streaming behaviour changes (R1 to R5).

### Relay: message and tag size limits are enforced (2026-11-29)

Found by the security review of the thread-pages relay work (#147). Not yet deployed at the time of writing.

- **Frame length.** A WebSocket frame over 131,072 bytes is refused with `NOTICE invalid: message too long` before it
  is parsed. NIP-11 `max_message_length` advertised 65,536 and nothing enforced it; it now advertises the enforced
  figure.
- **Tag size.** An event whose tags serialise to more than 16 KiB is refused with `OK false invalid: tags too large`.
  The existing limits (2000 tags, 1 KiB per value) did not bound a tag set, because a tag may carry any number of
  values; one accepted event could reach the platform frame limit, and every later read of it paid for that. The
  largest tag set stored on the DreamLab relay was 484 bytes.
- **Unchanged.** The content limit stays 64 KiB (8 KiB for kinds 0 and 9024). Stored events are not re-checked.
- **Not covered.** A `REQ` answer has no byte budget: up to 1000 rows of about 80 KiB each can still be asked for.

### Forum client: subscribe to topics, subscribed-topics panel (2026-11-28)

Built on the client-core subscriptions store below. Not seen in a browser.

- **Topic rows.** A bell button (outline / filled, `aria-pressed`, tooltip, focus ring) subscribes or unsubscribes
  without opening the topic; its place is always reserved in the row, so it never changes a row's height or moves its
  contents. On touch and pen a horizontal swipe either way does the same (claimed only after 10 px and twice the
  vertical travel, never within 24 px of a screen edge, committed past a third of the row, springing back otherwise or
  on cancel, instant under reduced motion); the strip behind shows the bell and "Subscribe" or "Unsubscribe".
- **Panel.** Subscribed topics, alphabetical, with a glowing new-post numeral to the left of names with unread posts
  and one-line names with the full title as a tooltip; a neutral "Topic unavailable" when a title cannot be read;
  "Mark all read". Desktop: a column fixed at the left under the header, overlaying the page (opening or closing it
  moves nothing), collapsed to an edge tab, the choice remembered on the device. Mobile (≤ 640 px): a drawer opened by
  tapping or dragging a small edge tab (which shows the unread count), closed by swiping it left, the scrim or Escape,
  with focus trapped while open and returned to the tab. Nothing shows signed out.
- **Reading.** Opening a subscribed thread marks it read; the panel numeral and the bell notices for the same posts
  clear together.
  The notification centre's "Mark all read" clears the panel numerals too.
- **Section "new" badge** (live defect, before this work): it showed for any section active in the past 24 hours,
  whatever had been read, so it never cleared. It now shows only for activity newer than the channel's read position
  (the one the index's "N new" chip uses and opening the section advances).
- **Page freeze fixed.** Opening a subscribed thread could hang the tab: the thread page's mark-read effect read the
  subscriptions and called a method that wrote them back unconditionally, so it re-ran for ever (a microtask loop
  that starved the page). State is now written only when something changes.
- Subscribe and unsubscribe publish within seconds (read markers alone at most every 30 minutes, or on page hide for a
  local-key session), so little is pending when sign-out closes the connection. A relay copy that has disappeared is
  republished. A still-locked sealed topic is followed under its original id (the one its replies name). After a
  swipe, the next tap on the row is no longer eaten, and a mouse press released elsewhere no longer blocks later
  touches.
- Fixes after a browser check: the mobile drawer and its tab carry `touch-action: pan-y` (a horizontal drag was taken
  by the browser and cancelled the close swipe), the drawer's swipe binding belongs to each open drawer, and the tab's
  drag-to-open uses the row swipe's axis rule. The desktop column starts open only from 1280 px wide when the member
  has not chosen. Client core: `RowSwipeState::with_reduced_motion`, `ThreadSubsStore::mark_read_while_viewing_ids`,
  `subs_panel::initial_open_at`.
- Shared pieces in client-core: `stores::subs_panel` (panel state, toggle action, labels), `utils::swipe` (gesture
  logic and binding), `ThreadSubsStore::mark_read_while_viewing`, `NotificationStoreV2::mark_read_ids`; prefetched
  topic roots kept in their own list, out of the section's topic board. web-sys features `MouseEvent` and
  `PointerEvent` enabled on client-core.

### BBS client: topic subscriptions UI (2026-11-28)

BBS client only (`crates/nostr-bbs-bbs-client`), on the client-core pieces below; no core, worker or relay change. Not
seen in a browser or against a live relay at the time of writing: checked by unit tests, clippy, the wasm build and
`trunk build --release` only.

- **Topic rows** (board view). Signed-in members get a `[ ]`/`[*]` toggle beside each topic card: a real button with
  `aria-pressed` and a "Subscribe to / Unsubscribe from this topic" label and tooltip, in a gutter the card reserves, one
  line high and 3ch wide, so it never changes the row's height, and it never touches the frozen board order. It is a
  sibling of the card (the card is `role="button"`), so pressing it does not open the topic. On touch, a horizontal
  swipe either way toggles, over a strip that says what the swipe will do (client-core `attach_row_swipe`). Keys: `s`
  on a focused card toggles (announced in a polite live region; ignored on auto-repeat or with a modifier), and Enter
  or Space now opens the focused card, which had `role="button"` without a key handler. A refusal (150-topic limit) is
  a warning toast.
- **Subscribed topics panel.** Alphabetical as delivered, a glowing new-post numeral in a fixed slot left of each
  name (nothing at zero; "N+" and "99+" from `unread_badge`), names on one line with an ellipsis and the full title on
  hover, "Topic unavailable" while a title is unknown, and an empty-state line. Desktop: a right-hand column of the
  TUI grid, present only while open (when the member has not chosen, open from 1280 px wide and closed below, by
  client-core `initial_open_at`; remembered per device; known at first paint, so nothing shifts on load); shown or hidden with `]`, the top-bar `[*]` button (with the total) or the footer's `[]] subs`. At 641 to
  899 px it stays a narrower column. Phones (<= 640 px): a right-hand drawer behind a 24 px `SUBS` edge tab showing the
  total; opened by tapping or pulling the tab, closed by pushing it right, tapping the scrim, Escape or opening a
  topic. No open-by-edge-swipe and no open-by-swipe from content. While open it is a modal dialog: Tab and Shift+Tab
  stay inside, focus returns to the tab on close, and it closes the navigation drawer (and the reverse).
- **Thread view** calls `mark_read_while_viewing_ids` with the newest shown post's time, under the id it was opened by
  and the root's own id when they differ (a sealed root), so opening a followed thread clears its numeral.
- Visitors who are not signed in see neither toggle nor panel. Motion (swipe spring, drawer slide) is off under
  `prefers-reduced-motion` and under the BBS's own REDUCED MOTION setting (the row spring through
  `RowSwipeState::with_reduced_motion`). The keys are on the Help screen and in the
  crate README.

### Client core: topic subscriptions, unread counts and a private cross-device copy (2026-11-28)

Client core plus one provider line in each client's `app.rs`; no view yet, so nothing is visible until the forum and BBS
panels land, and those must call `mark_read` in the same release as the subscribe control. No worker or relay change.
None of this has been seen in a browser or against a live relay.

- **Store** (`stores/thread_subs.rs`). A member can subscribe to up to 150 topics. Each subscription records the topic
  root, its channel and zone, on or off, and when it changed; switching one off leaves a tombstone for a year (at most
  300) so merges converge. Each topic has a read marker that never moves back and never past this device's clock (a
  post's time is chosen by its author and the relay accepts a week ahead); a new subscription starts it at the newest
  reply already known, so a fast local clock cannot hide the next posts. Saved per account in localStorage
  (`nostrbbs:thread_subs:v1:<pubkey>`, with the last relay copy seen), merged with what another tab saved on every
  write, reloaded when another tab writes, removed at sign-out. Topic titles are never stored: the panel list resolves
  them at runtime from root events in the channel store, re-resolving when a followed root arrives or a zone key
  changes, fetching missing roots by id (20 a REQ, one in flight) through the usual admission and zone-decrypt path.
- **Unread counts.** After NIP-42 AUTH, one paced pass asks for each subscribed topic's posts since its marker
  (`{kinds:[42], #e:[root], since, limit:100}`, at most 9 filters a REQ, one REQ in flight, closed on its answer, a
  refused batch re-sent with backoff up to six times). After a reconnect it asks only from each topic's in-session
  high-water mark. While the app is open, counts grow from a new `ChannelStore::on_inserted` hook, fired once per batch
  from `apply_page`, the live message handler and the channel-history subscription; no polling and no extra open
  subscription. Edits, the member's own posts, duplicate ids and deleted posts are not counted; a still-locked sealed
  post is counted only once it opens.
- **Cross-device copy** (`stores/thread_subs_sync.rs`). A kind-30078 event whose only tag is
  `["d","nostr-bbs/thread-subs/v1"]`, content NIP-44 encrypted to the member's own key through the auth store's signer.
  Fetched and merged entry by entry before every publish (newer change wins, off wins a tie, markers take the larger),
  and fetched again if it has gone stale while the copy was being sealed. Never published before a successful fetch,
  nor over a copy that cannot be read. Pending changes go out at most once a minute, rate-limited on the last attempt
  with backoff (up to 30 minutes) after failures; hiding the page skips the minute only for a subscribe or unsubscribe;
  on `pagehide` only if the last fetch is under 10 s old. With a NIP-07 extension only subscribing and unsubscribing
  schedule a publish; read markers alone go at most every 30 minutes; a declined prompt stops prompts for the session
  until the next subscribe or unsubscribe; a prompt left open is abandoned after two minutes. An unchanged relay copy is
  never decrypted again (any other id, even in the same second, is a change), and one tab publishes at a time.
- **Sign-out** now clears everything persistent for the account at the click (keys, remembered session, push
  registration, per-account lists, subscriptions), so closing the tab at any point leaves nothing signed in. For a
  local-key or passkey session with unpublished subscription changes, the in-memory signer alone is kept for one last
  publish (at most 3 s, nothing written to storage) before the page navigates; if that fails, changes made on this
  device since its last successful publish are lost. A sign-out now always ends in a full page load (a reload when
  already on the destination, which before this was skipped on the home page), so no account state stays in memory;
  sign-in is refused ("Signing out…") while the last publish runs. `logout()` returns a `LogoutOutcome`; the forum's two
  sign-out buttons and the BBS show "Signing out…" only for the sign-out that started it, and the welcome page's
  sign-out uses `logout_to("/login")`. The installed-app boot profile is removed synchronously too, the load waits
  (at most 500 ms) for the installed-app key's delete, and the BBS one-shot boot now requires a valid boot profile
  before adopting a baked key, as the forum already did. A document that has signed out refuses sign-in until a fresh
  load (even if that load is cancelled), the boot-time NIP-07 re-poll stops, and a page restored from the
  back/forward cache reloads when its in-memory account is not the stored session. Subscriptions are
  written only while the browser's stored session still names the account, so a second tab cannot write them back
  after a sign-out elsewhere. A NIP-07 extension without `nip44`, or any error, leaves the feature local-only. A
  device-key session's copy belongs to the device key, not the identity, and is refused by the relay unless the
  device-key gate is on and the device is registered.
- **Privacy.** Third parties see only that a member has such a copy, when it changed and its size. The relay operator
  can also learn which topics a member follows and roughly how far they have read, from the client's own backlog
  (`#e`/`since`) and title-fetch REQs.
- **Bell.** A reply in a subscribed topic (not the member's own, not an edit, not a still-locked sealed post) raises an
  in-app notice titled "New post in a subscribed topic in <section>", judged against the topic's marker rather than the
  channel's read position. It is the same notice as the existing post notice (same id; a mention stays a mention), uses
  the existing `Message` kind so stored lists stay readable by older builds, and passes the "Mentions only" level. No
  push or OS alert.
- New member data kept across a relay change (`relay_scope`), and a row in the kind-30078 `d`-tag table of
  [`docs/BASELINE-architecture.md`](docs/BASELINE-architecture.md).

### Relay and clients: one request lists a section's topics in true order (2026-11-28)

Decision: [ADR-2038](docs/adr/ADR-2038-one-request-returns-a-section-s-topic-stats.md); requirements:
[`docs/prd/prd-section-topic-lists.md`](docs/prd/prd-section-topic-lists.md). Relay worker, client-core and both clients.
No D1 schema or data change. Not exercised against D1, a live relay or in a browser; costs are measured on native SQLite.

- **Relay.** New frame `["SECTION-STATS", <id>, {"channel": <id>}]`, answered once with every marked topic root of the
  section, its last activity, last participant and reply count, newest activity first, plus `truncated` past 1,000 topics.
  Admitted exactly as the section's messages are on REQ (zone cohorts, admin bypass, encrypted zones, zone-config pins,
  AUTH); a refused or unknown section gets `CLOSED`, never an empty list. Deleted and expired events, edits and other
  channels' events never count; a sealed root is reported under its envelope id with its original id. Bounded index walks
  and a reply-count budget; one answer per section per 30 s is computed and shared. Advertised in NIP-11 as
  `nostr_bbs.section_stats`. Holds no subscription.
- **Clients (forum and BBS).** A section asks for it with its root list (after AUTH in a gated zone) when the relay
  advertises it, and the list freezes in true order for every marked topic once the window, the root list and the section
  stats have each answered or failed (20 s cap unchanged). First paint waits for it only within the existing 1.5 s hold. The
  per-topic stats now run only for figures the answer lacks, and no longer take an edit as a topic's newest reply. Against
  an older relay, on a refusal or after 8 s without an answer, the list behaves exactly as before.
- **"↻ N updated".** Also counts a topic that arrived after the freeze below a topic of lower known activity (never an
  older page's older topics), and after a freeze forced by the 20 s cap before the window or the section stats arrived, the
  baseline is taken again when the first of them lands, so a quiet section no longer shows a count.
- **Review fixes (PR #134).** One computation per section at a time, shared by every reader asking meanwhile, and at most two
  at once; every query walk is capped by rows visited, so a topic buried in reactions or a small section on a big relay stays
  cheap (a 300-topic section now costs 4 statements, was 34). Topic roots are read through a new partial index,
  **migration 0017 (`idx_events_topic_root_channel`, additive, applied by the operator; `DROP INDEX` to roll back)**; until it
  exists the relay walks at most 20,000 topic roots and says `truncated`. Expiry is read exactly as REQ reads it. A live
  reply now raises its row's reply count, and a reply arriving after a capped freeze is offered by "↻ N updated". Re-review: a busy relay answers a missing section like a gated one (no
  existence oracle), counts exclude replies dated after the answer, and a planner refusing the index falls back to the walk.

### Zones: pin a section to a zone from config (2026-11-28)

Decision: [ADR-2037](docs/adr/ADR-2037-pin-a-section-to-a-zone-from-zone-config.md). Relay worker, both clients,
`nostr-bbs-config` and `nostr-bbs-search-build`. With no pins configured nothing changes, and `ZONE_CONFIG` projects
byte-for-byte as before. Not exercised against a live relay or in a browser.

- **Config.** `[[zones]] channels = [<kind-40 id>, ...]` pins existing channels to that zone. Validation refuses a malformed
  id, a channel listed twice or pinned by two zones, and a pinning zone whose id extends another zone's (`<zone>-...`).
- **Relay.** The pin decides a channel's zone ahead of its `channel_zones` row and ahead of the 60 s memo, for every read
  and write gate, profile stats and the triage sweep; a pinned channel resolves while D1 is down, and a double pin fails
  closed. A post into a pinned channel encrypted for another zone is refused.
- **Clients.** A pinned channel is listed, opened, searched and encrypted under its pinned zone (forum and BBS). The cached
  channel list heals on load, so adding or removing a pin needs only a reload; caches from older builds load unchanged.
  The admin Channels tab shows "Pinned to zone X by zone config" instead of "Bind to zone" for a pinned channel.
- **Tiles.** A non-public zone with no `required_cohorts` (admins only on the relay) is no longer shown to everyone as an
  open tile. Public zones with no cohorts stay open.
- **Sealed search.** `nostr-bbs-search-build --zone-config <file>` leaves posts of a channel pinned to another zone out of
  an index, and a reconcile excludes those already in it.
- **Security review fixes.** A malformed or misspelt pin list fails closed on the relay (logged), and config loading
  refuses misspelt pin keys; `validate_zone_config_json` checks a hand-edited `ZONE_CONFIG`. `/api/admin/channel-zone`
  refuses a pinned channel (409). Comments into a pinned channel encrypted for another zone are refused.
  `scripts/sealed-search-nightly.sh` passes `NBSS_ZONE_CONFIG` as `--zone-config`.
  Second pass: the misspelt-key rule is an explicit list plus edit distance 2 from `channels` (unrelated keys such as
  `channel_order` are no longer refused or quarantined); a wrong-typed `channels` breaks only its own zone's pins instead
  of the whole `ZONE_CONFIG`; `scripts/validate-zone-config.sh` checks a `ZONE_CONFIG` file; kind-41 must name a stored
  kind-40 by its exact id; edit-target lookups that fail are retryable, and placement checks run after the zone gate.
- **Behaviour change, all zone-bound channels.** A non-admin's kind-41 (rename, description, picture, pin/unpin control)
  now needs write access to the channel's zone, after the existing trust-level rule: a TL3 member or a channel's TL2
  creator who cannot write the zone can no longer edit its metadata. A kind-42 edit whose target is not a message of the
  same channel is refused by the relay and ignored by clients. Channels with no zone, admins, and edits this kit's
  clients publish are unaffected.
- **Limits.** Posts made before the move stay under the old zone's key, so anyone who synced them or holds that key can
  still read them; the pinned id is visible in page source; existing images stay under the old zone's media path; a
  `locked` target zone still shows the channel's name, description, picture and rename history to non-members (use
  `hidden`); sealed-search rows indexed before the pin persist until a reconcile or rebuild removes them. Removing a pin
  hands the channel back to its `channel_zones` row; with no row it becomes unscoped, so confirm the row first.

### Forum and BBS clients: topic lists stay put while they load (2026-11-28)

- **Forum section page.** The topic list was rebuilt whenever the channel list was written (a reconnect, an AUTH replay, any channel's rename), because the page's branch read the whole resolved channel. It now reads one memo of the lookup state and the channel id, so the list, its rows and its history loaders survive unrelated writes. The store's channel list also notifies only when a channel is added or pruned, not when the relay re-sends one it already holds.
- **Rows update in place (both clients).** Topic rows were keyed by their reply count, last activity, content length and last poster, so every stats answer and every decrypt chunk destroyed and rebuilt the row (avatars flashed, the browser lost its scroll anchor). Rows are keyed by topic id and read each field reactively.
- **Order: provisional, then frozen once (both clients).** While a section loads its list is provisional, in the true order from structure only: topics with activity in the channel's newest 100 messages (the history window) by that activity, the rest below by when they were started, ties by id. Stats never enter that order, so it moves only when the window or the root list lands (none at all when both arrive before the list shows), and "↻ N updated" stays hidden. When the window has settled and the root list has answered or failed (or 20 s after the list first showed rows, whatever has arrived), the order freezes once for the visit, with a baseline of the newest activity known. After that no row moves, above or below the fold: stats, reply counts and decrypted titles change a row's figures only; a sealed topic root swaps in place when it opens or closes; a row leaves only when its deletion is honoured (one evicted by older paging stays); a topic not yet shown goes on top only if it is the reader's own and was posted within two minutes of the freeze, and otherwise is added at the bottom, always shown. "↻ N updated" counts topics with activity newer than the baseline that are not already in place at the top (anyone's, including replies to the reader's own topics; never late stats or counts), and pressing it re-sorts by the full true order (rows kept for evicted topics stay, at the end; the baseline never goes down). The reader's own just-posted topic is left out of the count only until someone replies to it. A section switch never shows the previous section's rows, and the paint and freeze timers of an earlier visit are ignored. A root list that failed on an earlier visit no longer counts as settled once it is asked again. An empty list never freezes. Replies to a sealed root still listed under its envelope, or naming an envelope whose opened original is listed, count towards the right row, and an envelope and its original are one row. The rule is shared in client-core (`topics::FrozenBoard`); the sorts break ties by id (`board_order`).
- **First paint.** The forum shows skeleton rows, and the BBS its loading card, until the history window has its settled answer and the section's root list has answered (or failed), or 1.5 s after the topics were found; stats are not waited for, and a list the store already holds paints at once. The hold only decides when the skeleton gives way to the list; it does not freeze the order. The root list is now asked alongside the history request (once sign-in is done in a gated zone) instead of after its answer. The forum's older-topics loader waits for the root list to answer, fail, or for that 1.5 s hold to expire, so a slow or refusing relay never switches paging off. A root-list request that times out or is refused may be asked again once a backoff has run out (20 s, doubling to 5 minutes) when a view next asks, or at once on a new visit, instead of never; views that re-ask on every message no longer add requests to a relay that is refusing them. Topic stats are fetched exactly as before.
- **Fixed row heights.** Forum rows always reserve the "started by" line, and on phones the title always takes two lines' height; skeleton rows match real rows. BBS rows no longer wrap either line; in the 2x phone layout the title clamps to two lines and reserves both. On a desktop the BBS title is one line, with the whole title in its tooltip.
- Client only; no relay or event-format change. Not seen in a browser.

### Forum client: layout shift and a two-tab notice gap (2026-11-28)

- **Notifications.** A tab that received a "New section" or "New member" notice from another tab (through the storage listener) never recorded its id as announced, so its next sync-state save omitted it and the notice returned after Clear and a reload. That case now records the id. More generally, saving the sync state now merges its id lists (notified posts, announced sections, announced members) with what is already stored, keeping the newest within the existing caps, and the tab adopts the merge, so one tab's save no longer drops ids another tab recorded. The stored format and the baseline are unchanged; Clear still only empties the visible list. Client only. Not seen in a browser.
- **Page frame.** The main content area has a minimum height of the viewport less the 64px sticky header (`100dvh` where supported), so the footer starts at the fold while a topic, section or channel page loads, rather than being pushed down when its posts arrive (measured CLS 0.53 on a topic page). On mobile the nav padding sits inside that minimum, so chat views gain no dead band. Not seen in a browser.

### Forum client: cleared notices stay cleared; topic heading (2026-11-27)

- **Notifications.** "New section" and admin "New member" notices came back after Clear and a reload, because only post and DM ids were persisted. Announced section ids and member pubkeys now live in the per-account sync state (bounded at 1,000 each, oldest evicted first; state stored by older builds still loads). Not seen in a browser.
- **Topic page.** A heading shows the topic title with its section beneath; the breadcrumb wraps, and long link crumbs truncate, so the topic name is no longer clipped. Modern client only. Not seen in a browser.

### Sealed search: incremental nightly updates (2026-11-27)

Sealed-search crate, builder, client core and search worker. Nothing is deployed or scheduled by this change; operator
steps: [`docs/runbooks/sealed-search-incremental.md`](docs/runbooks/sealed-search-incremental.md).

- **Manifest content v2** (versioned, backward compatible). Objects may carry the `version` their header was built at
  and the trusted publisher (`owner`) whose pod holds them; the content may list `excluded` row ids. Defaults read as
  v1, so a v1 manifest verifies and opens unchanged; a v1 manifest carrying v2 fields is refused. Browsers built before
  this refuse v2 manifests as unsupported and keep using the newest v1 one (the archivist's base).
- **Builder.** `nostr-bbs-search-build` is now a library plus binary. `--from-relay` (or `--from-events`, a NIP-01
  export) reads and opens a zone's posts in memory: live posts by their own id, sealed originals by the original id;
  deleted (kind-5) and superseded (edited) posts left out. New `update` (seal only new rows, list earlier objects
  unchanged, exclude deleted or edited indexed posts), `compact [--all]` (re-pack shards verbatim, drop excluded rows
  only), and `status`. State file with the high-water
  mark, rollback check against the last version published, and a one-run grace period before superseded objects are
  deleted. An update refuses (exit 7) when the relay serves none of the zone's indexed posts to the indexer (the zone
  read gate withholds silently). Full builds sign v1 while no trusted publisher holds a v2 manifest for the zone, v2
  once one does (`--manifest-format auto|v1|v2`); the import hand-off (`--input … --dry-run --out DIR`, no pod) still
  yields a v1 base at version 1. Publisher key from `NOSTR_BBS_MIGRATE_KEY` or `--key-file` (0600). The explicit
  `--version` flag is gone: a run always publishes the newest verified version + 1.
- **Client.** Each object is fetched from the pod of the publisher that holds it; hits whose id the manifest excludes
  are dropped (the worker's `Index` already skips them). The IndexedDB cache was already keyed by SHA-256, so objects a
  new manifest lists unchanged are not fetched again.
- **zone-migrate.** `Filter` gains `since` and `#sealed`.
- **Security review of #126.**
  - v2 manifests carry a zone-key MAC (HKDF-SHA256 then HMAC-SHA256 over the signed content, keyed from the newest
    epoch listed), checked by `Manifest::accept` in the client and the builder before a manifest is used.
  - Version jumps are bounded at 16,384 and exclusion lists at 16,384 ids (a set lookup).
  - Deletions need the post's author (from the post, the job's author book or the relay) or a configured moderator
    (`--moderators`). Edits of posts whose author is unknown are skipped. Compaction drops only excluded rows.
  - The high-water mark moves only on verified in-zone events, never past the job's clock, and stays below seconds
    the relay cannot page.
  - Exit 8 for a full exclusion list; `compact --all` runs by default at 4,096 exclusions.
  - The grace period before deleting superseded objects is 48 hours (state v2). The state file is written through an
    exclusive 0600 temporary file.
  - `--keys-file` and `NBSS_KEYS_FILE` must be 0600, and the nightly config's directory must not be writable by
    others. `--dump-vectors` works only with `--input` and writes 0600.
  - Equal-version manifests resolve to the first listed publisher everywhere.
- **Second security review of #126.**
  - Moderator deletions count without a known author.
  - The author book is seeded once (`seed-book`). The first update refuses an unseeded book (exit 9). The book is
    written before the state and pruned to the index's rows.
  - Operator takedown: `takedown --ids FILE --reason …` excludes indexed posts in the next manifest.
  - Unpaged seconds hold the mark only with a relevant verified event of the same query, and for at most 3 days.
  - `--moderators` and `--publishers` refuse malformed entries.
  - Browsers fall back to the next verified manifest when one fails to load, and record the newest epoch accepted;
    a later v2 MAC must use at least that epoch.
  - The nightly script checks the state directory (owner, 0700) and the config directory's owner.
- **Job.** `scripts/sealed-search-nightly.sh`: update, then compact when enough partial shard pairs exist; lock,
  time budget, distinct exit codes, no secrets in argv.

### Inter self-hosted; BBS page gets the baseline CSP (2026-11-26)

Forum client and BBS client shells only.

- **Inter.** The forum loaded Inter from Google Fonts on every page view, handing each visitor's IP and Referer to a
  third party. It now ships `assets/fonts/InterVariable.woff2` (Inter 4.1, rsms/inter release `v4.1`, one variable file
  for weights 100 to 900; SHA-256 `693b77d4f32ee9b8bfc995589b5fad5e99adf2832738661f5402f9978429a8e3`) with its SIL OFL
  1.1 licence, copied to `<public-url>/fonts/`, and declares it with `@font-face` in `style.css`. No font CDN request
  remains. First load fetches about 344 KiB of font instead of Google's Latin subset; the service worker caches it.
- **BBS CSP.** The BBS page had no CSP at all. It now carries the forum's baseline meta policy
  (`object-src 'none'; base-uri 'none'; form-action 'self'`). A `script-src` for either page needs the host site to
  stop injecting inline scripts after the build; that is a separate, cross-repository change.

### Forum deep-link restore stays inside the forum (2026-11-26)

Forum client `index.html` only. The GitHub Pages pickup concatenated `__p` onto `/community` unchecked, so
`?__p=/../contact/` rewrote the address bar out of the forum (same origin only: `history.replaceState` cannot leave
the origin, so this was a path escape, not an open redirect). The target is now resolved with the URL parser and kept
only when it is same-origin and under `/community/`; otherwise the page lands on `/community/`. `__p` is stripped in
both cases. `tests/deep-link.test.mjs` drives the real script; CI now runs `node --test` over the forum client's
`tests/` (which also brings the existing, previously unrun `sw-push.test.mjs` into CI).

### Jev transport: no redirects with the bearer key, response capped (2026-11-26)

`nostr-bbs-jev` only; covers both consumers, the relay worker's triage call and the auth worker's rationale check.

- `WorkersFetch` sends with `redirect: manual`. The request may carry `Authorization: Bearer <TYPESAFE_API_KEY>`; a
  followed redirect would have handed it to any host the upstream named. A 3xx now reaches `ask` as its status and
  becomes `Fallback::Http`.
- The body is read with a running total and refused past `MAX_RESPONSE_BYTES` (64 KiB), checked first against
  `Content-Length`; overflow is `TransportError::Other` (`Fallback::Transport`). The deadline race, already present,
  covers the body read.

### Preview worker egress fails closed without an allow-list (2026-11-26, breaking)

Preview worker only. **Breaking for deployments that do not set `PREVIEW_ALLOWED_HOSTS`:** link previews and the BBS
ASCII image route now answer 503 until it is set.

- **Why.** The Workers runtime resolves the hostname again at `fetch` time and cannot pin an IP, so the hostname
  denylist alone is open to DNS rebinding (an attacker domain that resolves to `127.0.0.1` or `169.254.169.254`). The
  allow-list was documented as the real mitigation but defaulted off.
- **What.** `ssrf::EgressPolicy` (`AllowList`, `DenylistOnly`, `Closed`) is derived from the worker's `Env` on every
  request. A non-empty `PREVIEW_ALLOWED_HOSTS` is authoritative; unset or blank is `Closed`: every fetch, redirect hop
  included, is refused and `/preview` and `/ascii` return 503. The denylist-only mode needs the development opt-out
  `PREVIEW_ALLOW_ANY_HOST = "true"` (exact value). The kit `wrangler.toml` now ships an example allow-list.

### Zone-key grant backlog paged past the relay's row cap (2026-11-24, PR #95)

Forum client only. Not yet exercised in a browser or on a live relay; see "Not verified" below.

- **Paging.** Every kind-1059 addressed to a member arrives through the grant sync, and the relay answers one REQ with at
  most 1,000 rows, newest first; zone-key grants are usually the oldest. Each grant scope (identity, and inbox with
  `RECIPIENT_KEYS_ENABLED`) now pages with an inclusive `until` at the oldest wrap seen, one page subscription at a time,
  each closed at its EOSE, by the deletion sync's rule (`deletion_sync::next_page_within`). The state is
  `zone_crypto::grant_paging::ScopePager` (`grant_paging.rs:357`); `ZoneKeyStore::run_scope` and `after_page`
  (`store.rs:784`, `:841`) only open and close what it asks for. Bound: page 0 plus `GRANT_MAX_PAGES` = 50 pages
  (51,000 wraps, `grant_paging.rs:108`), separate from the deletion sync's 20; giving up leaves the backlog unsettled
  (keys-timed-out copy, never "not found") and writes no marker (KF-32). An empty later page is asked again with the
  same inclusive `until`, then once past the boundary; a walk that steps past a boundary ends *unverified*: it settles
  but writes no marker (KF-31).
- **Backfill markers and warm stop.** A completion time per identity, scope and addressed key, written only after a
  verified walk once every wrap has finished and none waits for a retry (`GrantBacklog::take_due_markers`,
  `grant_backlog.rs:288`). A later session stops at a full, fully processed page lying more than eight days
  (`WARM_STOP_MARGIN_SECS`: the relay's seven-day past drift, `nostr_bbs_core::event::MAX_CREATED_AT_DRIFT_SECS`, plus a
  day of clock skew) below the marker and below its floor (see below); never while `GRANT_SWEEP_ENABLED` is on.
- **A retryable wrap holds the backlog open.** `WrapOutcome::Retry` (admin check unanswered, key not persisted, ticket
  bindings not loaded) and `WrapOutcome::Refused` now keep the backlog unsettled (`through`, `grant_backlog.rs:324`), so
  a page waiting on that grant shows the keys-timed-out copy instead of "Topic Not Found". Before this, such a wrap still
  let the backlog latch settled.
- **NIP-07.** A signer decrypt failure under NIP-07 is `Refused` on the first attempt (a denied prompt, a locked
  extension and an unreadable wrap look the same), parked, and queued once more after the extension decrypts another
  wrap; failing again then, it is `UnreadableBySigner` (`unwrap_failure_outcome`, `grant_backlog.rs:144`): it no
  longer holds the backlog, but its timestamp becomes the marker's floor. A refusable signer gets
  one unwrap slot until its first success (one prompt, not four). A ticket's own decrypt now returns a typed error
  (`TicketVerdict::SignerFailed`), so a refused prompt no longer marks a ticket processed for good. A wrap is opened only
  with the key it is addressed to (`inbox_key::opener_for`), so an inbox wrap never prompts the NIP-07 identity.
- **Unwrap queue** (`zone_crypto/wrap_queue.rs`): newest-queued first (a page's oldest wraps, and later pages, run
  first), at most four at once, slots tagged by sign-in generation, a slot released after 60 s whatever its wrap is doing
  (`UNWRAP_SLOT_TIMEOUT_MS`, `store.rs:65`; not a refusable signer's single slot before its first success, which waits
  on a prompt), the admin check bounded at 10 s (`:70`). The 120 s cap now runs from the last
  scope's delivery rather than the start of the sync.
- **Security review fixes (2026-11-24, review of `63490f4`).** Each has a test, and each test fails with the fix
  reverted.
  1. *Warm-stop margin narrower than the relay's drift.* The relay accepts a kind-1059 dated up to seven days before
     it lands, so a late grant could sort below a three-day stop. The margin is now the relay's bound plus a day,
     eight days, from one constant shared with the relay (`nostr_bbs_core::event::MAX_CREATED_AT_DRIFT_SECS`; the relay's
     `MAX_TIMESTAMP_DRIFT` is defined from it). Test: `a_page_inside_the_relay_drift_window_is_not_a_warm_stop`.
  2. *A wrap refused twice was lost to the warm stop.* It is now `UnreadableBySigner`: it settles, but the marker
     stores a floor (the oldest such wrap's timestamp) and a warm stop must lie below it, so the next session tries the
     wrap again. Tests: `the_warm_stop_lies_below_the_floor`, and
     `a_grant_refused_twice_is_reached_again_by_the_next_warm_session` (two sessions, with a no-floor control).
  3. *One failed query inside a shared timestamp skipped wraps and still ended verified.* An empty page now repeats the
     same inclusive `until` first; only a second empty answer steps to `until - 1`, and a walk that does so ends
     unverified. Tests: `a_failed_query_inside_a_shared_timestamp_skips_nothing`,
     `stepping_past_a_shared_timestamp_ends_unverified`.
  4. *A forged ticket held the backlog every session.* A ticket whose signer the session's bindings bind to no zone is
     `TicketVerdict::Unbound`: left unmarked, holding neither the backlog nor the marker. Only unloaded bindings still
     hold it. Test: `a_forged_ticket_from_an_unbound_key_holds_nothing`.
  5. *A whole walk could sit in the unwrap queue.* The next page is opened only while fewer than a page of wraps are
     queued (`WrapQueue::has_page_room`); settled wraps leave `seen_wraps` (the processed set turns re-deliveries away),
     except with the sweep on. Test: `paging_waits_while_a_page_is_queued` (the store's deferral itself is wasm glue).
  6. *An old sign-in's wrap could count as the new one's first NIP-07 success.* Successes count only for the slot
     generation they ran in, the signer kind travels with each queued wrap, and `note_signer_success` checks the
     lease. Test: `a_success_from_before_a_switch_does_not_count`.
  Recorded, not fixed here: KF-33 (junk wraps sharing one timestamp can make grant paging give up).
- **Security re-review fix (2026-11-24, review of `76f1184`).** An empty page 0 ended the walk verified, but a failed D1
  query looks the same (KF-31): the backlog settled and a fresh marker was written, which could put a wrap that landed
  since below the next warm stop. An empty page 0 is now done but unverified (no marker; a member with no wraps loses
  nothing). Tests: `empty_first_page_is_done_but_unverified`, and
  `a_failed_page_zero_writes_no_marker_and_a_late_grant_is_still_reached` (two sessions, with a fresh-marker control).
  The relay's `tests/nip_handlers_tests.rs` now takes its drift constant from core. Recorded: KF-34 (an Unbound
  ticket whose binding appears later is lost on warm devices; blocks enabling `ZONE_GROUPS_ENABLED`) and KF-35 (a
  junk wrap pins the floor, so NIP-07 members walk all newer history each session).
- **Tests.** 1,119 forum-client tests on the rebased base, 1,157 after (one more ignored); 1,166 after the security
  review fixes, 1,167 after the re-review fix. New: `ScopePager` against a fake
  relay (just over a page, multi-page, shared timestamps at boundaries, a page of one timestamp, inside and beyond the
  bound, 21 pages, deleted boundary, one and two failed queries, warm stop, a replayed page, live wraps);
  `WrapQueue`; `GrantBacklog`; `grant_sync_sim` with real NIP-59 wraps and mock NIP-07 signers (cooperative, denied then
  approved, locked mid-backlog, a junk wrap, all denied), a retry mid-backlog that writes no marker and recovers next
  session, and a warm session that still finds a new grant. Each rule was checked by reverting it and watching its tests
  fail. `scripts/tests/grant-paging-local-relay.sh` runs the ignored `grant_paging_local_relay` test against the relay
  worker under `wrangler dev --local`: 2,231 wraps seeded over NIP-42-authenticated EVENT frames; page 0 alone has 1,000
  rows and none of the 25 oldest grants; paged, all 2,231 are delivered over 4 pages and all 30 grants settle, with a
  local key and with a mock NIP-07 signer that denies its first four prompts.
- **Not verified.** The browser glue (`store.rs`: IndexedDB writes, `spawn_local`, timers, the forum's
  `RelayConnection`) is compiled and linted for wasm32 but run by no test. No real NIP-07 extension was exercised; the
  signer path is covered by mock signers. The live acceptance is the cold-link test on a repinned deployment.

### Documentation and comment drift corrected (2026-11-23)

No behaviour change. Corrections found while re-verifying the VisionFlow corpus at `4a73a7a`:

- **KF-23 closed** in `docs/security/known-findings.md`, with the fix (#98, `fd31193`) and the operator's live check;
  ADR-2034 gets a dated note and `implementation_status: complete`; the baseline, the deletion runbook and the earlier
  changelog bullet get dated notes. KF-29's `wrangler.toml` and call-site lines re-derived.
- **Relay AUTH log** (`relay_do/nip42.rs`): with `RELAY_URL` and `RELAY_URL_ALIASES` blank the console error now says
  every NIP-42 AUTH is refused (no client can authenticate), not only authenticated writes; the call-site comment in
  `nip_handlers.rs` says the same.
- **`SECURITY.md`** names the current versions (library crates 1.0.0-beta.20, tag `v1.0.0-beta.21-rc.3`) instead of
  1.0.0-beta.3, and the root `Cargo.toml` comment over the internal path deps no longer says they are published as
  1.0.0-beta.3.
- **`docs/architecture.md`** no longer claims NIP-90 events are validated at ingress (the module was removed; the relay
  handles no DVM kind and does not advertise 90), and the NIP coverage table drops its NIP-90 row.
- **Pod worker**: the `solid-pod-rs-phase1` feature comment and `docs/consumer-surface-map.md` no longer name the
  `key_provisioning` and `nip05_endpoint` shims removed on 2026-07-03; the feature still gates `src/export.rs`.
- **README** working status dated 23 November against `4a73a7a`.
- **ADR-2017** dated note: #99 corrected the two relay comments that still said `fold_deletions`.
- **`zone_crypto/inbox_key.rs`**: the lookup-reply sentence that sat on top of `proof_binds` moved into
  `parse_lookup`'s doc comment, where it belongs.

### Forum client: cold encrypted-zone links wait for zone keys (#98, 2026-11-22; recorded 2026-11-23)

- In an encrypted zone a cold deep link showed "Topic Not Found" between the relay's authenticated answer and the arrival
  of zone keys (KF-23; live, about 12 s to 29 s). `Lookup::decide_with_keys` now also takes the zone-key grant backlog's
  phase: while it is pending or moving the topic page and section topic list show "Fetching your keys for this zone…",
  once it stalls (20 s without progress, 120 s cap) "Your keys for this zone are taking too long to arrive. Reload to try
  again.", and only once keys have settled an absence. The grant filter asks for `limit` 1000. The REQ answer timeout
  now runs from when the frame leaves the paced queue. Live check 2026-11-22 on a cold device: "Fetching your keys for
  this zone…" from 9.2 s, the topic at 28.4 s, no "Topic Not Found".

### Documentation: diagrams moved to VisionFlow; stale comments and records corrected (2026-11-22)

- **Diagram corpus moved.** The five files under `docs/diagrams/` (the anomaly register and the relay, client, pod and
  auth diagram sets) are removed; this repository's diagrams live in VisionFlow `docs/diagrams/nostr-rust-forum/`, and
  `docs/diagrams/README.md` points there. Open findings stay in `docs/security/known-findings.md` under their KF ids.
- **Stale statements corrected, no behaviour change.** Code comments (zone-key `store_id`, client tombstone scope, the
  removed `fold_deletions`, the NIP-42 relay-URL docs, migration 0013 labels, the member-signed recipient-key proof),
  the relay wrangler template's `RELAY_URL` note, `SETUP.md` (a blank `RELAY_URL` fails closed, not open), README
  (the NIP-17 and NIP-171 work merged at `a80c572` and ships off), ADR-2027 and ADR-2028 implementation records, the
  baseline's kit-version, `solid-pod-rs` requirement and gift-wrap paragraphs, and two new known-findings rows
  (KF-29 the blank `RELAY_URL` template, KF-30 tombstone tables created only by `ensure_schema`).

### Relay: deleted events stay deleted, and members can no longer hide ids they do not own (2026-11-22)

- **NIP-09 tombstones** (#89): the relay honoured a kind-5 by deleting the target row and kept no record, so anyone
  holding the original signed event could publish it again and it was stored as new. Two new D1 tables, `deleted_events`
  `(id, pubkey)` and `deleted_addresses` `(kind, pubkey, d_tag, deleted_until)`, are created by `ensure_schema` (there is
  no migration file). Ingest refuses a tombstoned event with `blocked: this event was deleted`, after every other gate and
  before `save_event`; a failed lookup lets the event through, because this is a re-insert guard, not an availability
  gate. An event id commits to its author, so a tombstone naming the wrong author blocks nothing. An `a`-ref records an
  address tombstone only for replaceable and addressable kinds and spares versions newer than the deletion.
- **One-time backfill** (#89): the first `ensure_schema` pass after the upgrade rebuilds tombstones from the kind-5s already stored
  (own-deletion semantics) and then writes the `settings` row `nip09_tombstones_backfilled`. A moderator's past deletion
  of someone else's event left no record of that author, so it is not backfilled.
- **Every deliberate deletion route tombstones** (#90): a report resolved as `delete`, the ADR-2017 purge
  (`POST /api/admin/events/delete`), and a user delete with `delete_events` now record the tombstone under the row's real
  author before the DELETE, through `tombstone_before_delete`. A tombstone failure is logged and never blocks the
  deletion. Kind retention in `cron.rs` records none: it is storage policy. A report resolved as `hide` records none.
- **Reply and audit fields** (#90): resolving a report as `delete` now answers `removed` (`{id, author, kind}` of the row
  actually deleted, or `null`), `tombstoned`, and `deleteError` when the DELETE failed, and the audit row's
  `target_pubkey` is the stored author. A user delete with `delete_events` answers `tombstoned`.
- **`a`-refs of regular kinds are ignored** (#90): `["a","1:<pubkey>:"]` used to delete every kind-1 the author had
  posted with an empty d-tag, with no tombstone, and a moderator could do it to anyone. Only a non-negative integer kind
  that is replaceable or addressable acts, and without delete-any privilege only the signer's own address.
- **Plain replaceable kinds (0, 3, 10000 to 19999) are keyed on `(kind, author)` alone** (#90): their address tombstone
  and its lookup use an empty d-tag whatever `d` tag the event carried. A second one-time re-key moves rows written
  under the earlier scheme and records itself as `nip09_plain_addresses_rekeyed`.
- **Member deletion gate** (#94): `deletion_targets_others` counted an `e` target with no stored row as the signer's own,
  so any whitelisted member could publish a kind-5 naming an id the relay did not hold, and every forum client folded it
  into its tombstones and hid that id. Sealed originals (ADR-2017), whose plaintext rows are purged, were the main
  casualty. Below TL3, every `e` target must now be the signer's own stored event, a gift wrap addressed to one of their
  recipient keys, or an id they already deleted (a `deleted_events` row for `(id, signer)`). Otherwise the whole kind-5
  is refused, because the event is signed and the relay cannot strip a tag: `restricted: TL3+ required to delete
  others' events`, `restricted: migrated (sealed) posts can only be removed by a moderator`, `restricted: deletion
  names an event this relay does not hold` (also for any id that is not 64 lowercase hex), or `error: could not check
  deletion targets, try again` when D1 fails (the gate fails closed).
- **Moderators delete sealed envelopes** (#94): a kind-5 from an admin or TL3+ that names a sealed original also deletes
  the envelope row that wraps it, tombstoned first under its author. Only a row with the envelope's full wire shape
  written by a current admin qualifies; a look-alike kind 42 is left.
- **Subscription cap** (#91, relay half): a REQ that reuses a subscription id the session already holds replaces that
  subscription, so it no longer counts towards the 20-subscription cap. At a full session the client's replay after
  NIP-42 AUTH was refused wholesale.

**What members and operators will notice**

- Members cannot delete their own migrated (sealed) posts, and cannot delete an id the relay does not hold. Moderators
  (admin or TL3+) remove migrated posts on their behalf. The relay does not record the original authors of migrated
  posts, so it cannot tell whose post a sealed original was.
- Tombstones live in D1. `POST /api/admin/reset-db` clears them with the events; a D1 restore returns the tombstones of
  its restore point. Moderator and purge tombstones are permanent: there is no un-delete route.
- A user delete with `delete_events` leaves that member's pubkey and event ids (no content) in `deleted_events`.

### Forum client: deletions fetched incrementally, deleter-scoped tombstones (2026-11-22)

- **Incremental kind-5 sync** (#93): instead of the newest 1,000 deletions every session, the kind-5 filters carry a
  `since` marker, `min(newest kind-5 delivered, local now) - 14 days`, kept per scope (channels, reactions) under
  `nostrbbs_deletion_sync_v3_*` in localStorage. The marker never moves backwards and advances only when a sync settles
  complete. A backfill that hits the 1,000-row cap pages downwards on `until`, up to 20 pages, and keeps the old marker
  if it gives up. A device with no marker behaves as before.
- **Tombstones are `(id, deleter)`** (#93): a restored sealed original is hidden only by a kind-5 from its inner author
  or from a pubkey the relay vouches for as admin (`GET /api/check-whitelist`, `isAdmin`); any other tombstone on a
  restored sealed original hides nothing. A tombstone on an ordinary post counts whoever its deleter is, because the relay
  gated that deletion. The client cannot identify TL3 moderators, so a moderator's deletion of a sealed original takes effect through
  the relay deleting the envelope (#94), not through the client.
- **Persisted across sessions** (#93): only tombstones on restored sealed originals, in a `sealed` set (honoured
  deleters) and a `held` set (not yet resolved), with per-deleter and global fair-share caps.

### Forum client: cold deep links wait for an authenticated answer (2026-11-22)

- **"Not found" is reported only on an authenticated EOSE** (#91): a cold link to a topic, section or zone showed "Topic
  Not Found", "Section Not Found", "No topics yet" or "No sections yet" until the message sync finished, because the pages
  decided from `ChannelStore::loading`, which clears on the channel list's first EOSE or after six seconds. Pages now
  decide from the relay's EOSE for the subscription that would have carried the thing, and for a members-only zone only
  from an EOSE that followed the relay's `OK true` for the client's AUTH. A sync that has not finished within 15 s
  shows a separate "Unavailable" message instead.
- **AUTH acceptance and a per-subscription REQ ledger** (#91): the client treats AUTH as accepted only on the relay's
  `OK true` for the kind-22242 event it sent, then replays subscriptions and flushes held writes. A rate-limited AUTH is
  re-sent up to 3 times; a rejected or stalled AUTH (60 s to sign, 10 s to answer) releases held writes so the relay's
  refusal reaches each publish callback. Each subscription counts REQs sent and unanswered; a REQ unanswered after 8 s is
  re-sent under a new subscription id, up to 2 times, and an answer under a retired id is discarded.
- Known gap: in an encrypted zone a cold deep link can still say "Topic Not Found" for some seconds, between the
  authenticated answer and the arrival of zone keys. See `docs/security/known-findings.md` KF-23.
  Note 2026-11-23: closed by #98 (`fd31193`, tag `v1.0.0-beta.21-rc.3`); see the #98 entry above.

### Forum client: zone keys, drafts, bookmarks and notification previews are per identity (2026-11-22)

- **Zone keys per identity** (#92): each IndexedDB row in `zone_keys` carries its owner in an `owner` field and in its id
  (`<owner pubkey>/<store id>`), so two accounts on one browser profile no longer see or overwrite each other's keys.
  Rows written before this change cannot be attributed to an account: they stay, are never rewritten, and every
  signed-in identity still sees them. Signing out drops every key from memory; a locked session loads none. This is
  isolation between accounts in the UI, not access control: same-origin IndexedDB is unencrypted.
- **Create and Rotate guard** (#92): the Encryption card now plans a new epoch above every epoch any account on the
  browser holds for the zone; a device that holds no key for the zone and sees only far-ahead epochs is blocked with an
  explanation; when posts name an epoch above the one to be minted, the admin must confirm.
- **Drafts** (#92): stored per identity as `draft:v2:<pubkey>:<channel>`; nothing is loaded or saved while signed out or
  locked. Drafts saved before the change (`draft:<channel>`) are deleted once at start-up: unsent text is lost once.
- **Bookmarks** (#92): stored per identity under `nostrbbs_bookmarks:v2:<pubkey>` (`anon` while signed out). A bookmark of a
  message from an encrypted zone keeps no text preview. Bookmarks saved before the change stay visible to every account
  and have their previews erased at start-up; the bookmarks themselves are kept.
- **Notification previews** (#92): a notification for a post in an encrypted zone reads "New encrypted message in
  <channel>" with no text and no author. A post notification saved before the change has its body replaced with "Open to
  read this message." and its author key dropped when the list loads.
- Behaviour change: keys load after sign-in rather than at boot (`key_owner::owner_from_auth`), so the first encrypted
  messages of a cold load can show placeholders briefly.


## [1.0.0-beta.20] — 2026-11-22

`nostr-bbs-core`, `nostr-bbs-config`, `nostr-bbs-mesh` and `nostr-bbs-rate-limit` are published together at
1.0.0-beta.20, in lockstep. Core, config and mesh changed since 1.0.0-beta.19; rate-limit has no source change and
moves with them so the four stay one version. Core's own changes are itemised in `crates/nostr-bbs-core/CHANGELOG.md`.
The application crates (workers, forum and BBS clients) are not published; deployments build them from source.

### Forum client and dependencies since the upgrade merge (2026-11-21 to 2026-11-22)

- **Subscription caps** (#81): channel definitions, deletions, reactions and per-zone messages each get their own
  filter with an explicit limit. One `[5, 40, 41]` filter with the relay's default limit of 500 returned only
  deletions once they passed 500, so a device with no cached channel list saw no sections.
- **Add User sends zone keys** (#82): the whitelist form calls the same allocation grant as the cohort editor.
- **Rotated keys wait for delivery** (#83): a created or rotated zone key is not sent under until the relay has
  accepted every grant of it, the admin's own included.
- **No second key for an epoch in use** (#84, #87): receivers refuse a different key for a held `(zone, epoch)`,
  read and written in one IndexedDB transaction, and memory adopts what storage holds; a device behind the zone
  mints above the highest believable epoch its posts carry, a forged far-ahead epoch is named and ignored, and a
  device with no key for the zone refuses to mint under only far-ahead epochs.
- **solid-pod-rs 0.5.0-alpha.24** (#85): WAC, JSON-LD and conformance fixes. A differential over every ACL document
  the pod worker writes found no changed access decision (744 cases).
- **url 2.5.9** (#86) for RUSTSEC-2026-0592; RUSTSEC-2026-0543 (`chrono` unmaintained, via solid-pod-rs) recorded
  as a reviewed exception.


### Merged from `feat/upgrade-phase-0-1` (ADR-2014 integration, 2026-11-16)

Core, config, mesh and rate-limit stay at their released 1.0.0-beta.19 / beta.16 versions on this branch; the branch's own unreleased core "beta.19/beta.20" entries are folded into core's `[Unreleased]` section, because main already published a different beta.19. The inbox-key attestation fix (`2047c1b`) is now present with the feature it fixes.

### Changed: relay ban gate and counters cover kind 9 and 34550; NIP-29 no longer advertised; `groups.rs` builders deprecated

The ban gate now covers kind 9 and kind 34550; kind 9 counts towards `posts_created` and profile-stat posts.
NIP-11 drops 29 from `supported_nips` (only admin kinds are gated). Every public builder in
`nostr-bbs-core::groups` is `#[deprecated]` (no caller; ADR-2029 is a-scoped); removal is a later step.

### Upgrade Phase 3: NIP-17 overlay, ADR-2027 accepted and implemented behind the flag (2026-10-20)

ADR-2027 was accepted by the operator and decision 1 is implemented, all behind the same
`RECIPIENT_KEYS_ENABLED` flag, default off. Forum client DMs: the recipient's kind 10050 (then
NIP-65 read relays) is resolved from the public indexers and our relay concurrently, candidates
verified by signature and author; the recipient copy goes to up to four `wss://` foreign relays and
to our relay only for members or ingress recipients; the self-copy goes to our relay first and must
be acknowledged before any recipient copy is sent; delivery is Sent, Partial or Failed and never
Sent with zero acknowledgements; an empty route is Failed before anything is published. Replying
to a non-member shows a one-time-per-recipient confirmation naming the relay hosts, because the
member's browser connects to relays that recipient chose. Rumor kinds 7, 5 and 15 render as
reaction, sender-only deletion and `https` attachment; outgoing rumors are validated so `p` tags
name only the recipient and self and `e` tags reference known messages; replies carry the `reply`
marker and media carries `imeta`. A Requests lane holds DMs from outsiders with no unread badge.
The `public_inbox` opt-in publishes the member's relay lists to purplepag.es, indexer.coracle.social
and relay.nos.social by merging over the newest list already there, keeps a local baseline so a
stale indexer cannot shrink the list, needs two indexers or an agreeing baseline, retracts fully on
opt-out, and shows the consent text fixed in ADR-2027 verbatim. BBS client: NIP-17 self-copy, an
outbox state machine that queues until NIP-42 AUTH completes and marks Sent only when both wraps
are acknowledged, and the same future-timestamp clamp as the forum client. Inbox-key attestation:
the auth-worker stores and returns each key's kind-27237 registration proof (migration 0013) and
grant issuers refuse any key whose proof does not bind it to the member. `nostr-bbs-core`
1.0.0-beta.20 adds `gift_wrap_rumor_with_signer` and its pair form. Reviews: Opus seam review
(outsider lookup never reached indexers, among seven confirmed findings), Codex gpt-6-astra
cross-vendor audit (six findings, five fixed, one accepted and documented), deepsec over the
pre-fix tree (one HIGH, fixed here); 3,043 workspace tests.

### Upgrade Phase 2: private inbox keys for zone-key grants (ADR-2027 decision 2), flagged off (2026-10-20)

Zone-key grants (rumor kind 21453) can now be addressed to a per-member inbox key instead of the
identity key, so a member who later advertises this relay in a public kind 10050 does not hand
their zone grants to every NIP-17 client they log into. Everything is behind
`RECIPIENT_KEYS_ENABLED` (relay and auth-worker vars, client `window.__ENV__`), default off; with
the flag off every path is byte-identical to before. Relay: `recipient_keys` table (migration
0012), admission precedence ingress > registered row > raw whitelist, read set A = authed key plus
its registered inbox keys applied per event on REQ, COUNT, broadcast and the protected-read gate,
a kind-1059-only recipient deletion lane, 60 s positive-only caches. Auth-worker: register (proof
kind 27237 signed by the new key), revoke, admin lookup, epoch registration for Phase 4. Client:
random inbox key backed up as kind 30078 NIP-44 self-encrypted, backup before registration,
restore on a fresh browser and generate nothing when the relay is unreachable or the backup will
not decrypt; grant issuers look up inbox keys; v2 grant ledger keyed by recipient key. The
old-grant sweep exists behind a second flag `GRANT_SWEEP_ENABLED`, off, and can only delete an
identity-addressed grant whose `(zone, epoch)` has already arrived at the inbox key on that
device. Zone migrator and the agentbox zone-key module read inbox-addressed grants when given the
key. Design: `docs/interop/phase-2-inbox-keys-design-2026-10-20.md`. Four workers, Opus seam
review (two blocking seam bugs fixed), Codex gpt-6-astra cross-vendor audit, deepsec PASS.

### Upgrade Phase 0 and 1: backup discipline and interop hygiene (2026-10-20)

Phase 0: `docs/runbooks/disaster-recovery.md` and `scripts/dr-export.sh`. One restore rehearsal
was run into a scratch D1 and deleted; per-table counts matched production exactly, in all
21 tables. The runbook records that the live account names its D1 and R2 resources
`dreamlab-*` while every config in this repo says `nostr-bbs-*`; D1 binds by UUID, R2 by name.

Phase 1, all additive or correctness fixes, no wire change: core 1.0.0-beta.19 accepts NIP-17
rumor kinds 7, 5 and 15 through the generic unwrap and exposes `RumorKind`; consumers that only
expect chat (both DM inboxes, the mesh transport, the poker coach) now check or pin the kind, and
the crate states the invariant that unwrapping authenticates but never authorises. Relay
addressable (3xxxx) replacement is conditional on NIP-01 order (newer wins, equal timestamp lowest
id) and `save_event` reports whether the row was kept so a refused stale event is neither
broadcast nor projected into moderation and broker tables. The ban gate and post counters cover
kinds 9 and 34550. NIP-29 is no longer advertised (never implemented); the unused `groups.rs`
builders are deprecated. Baseline citations corrected. Cross-vendor audit by Codex gpt-6-astra and
an Opus review were applied before commit.

## [1.0.0-beta.19] — 2026-11-08

`nostr-bbs-core`, `nostr-bbs-config`, `nostr-bbs-mesh` and `nostr-bbs-rate-limit` are published together at
1.0.0-beta.19, in lockstep. This section covers everything since 1.0.0-beta.15. All four were released together
at 1.0.0-beta.16. Core 1.0.0-beta.17 was then published on its own, and core beta.18 never reached crates.io, so
config, mesh and rate-limit move directly from beta.16 to beta.19. Core's own changes are itemised in
`crates/nostr-bbs-core/CHANGELOG.md`.

### Security: deepsec HIGH fixes ported from `feat/upgrade-phase-0-1` (`2047c1b`)

Three of the four fixes in `2047c1b` apply to code on `main`. The fourth (inbox-key attestation) patches the
Phase 2 inbox-key plane, which is not on `main`, and stays with that branch.

- **Zone-key auto-grant no longer trusts the relay roster for first grants** (`nostr-bbs-forum-client`). The
  sign-in sweep wrapped the zone key to every pubkey the relay's roster placed in a required cohort, so a
  compromised relay could exfiltrate the key by injecting a row. The sweep now auto-grants only to members this
  device has granted before or an admin has approved. A never-granted pubkey is held for one-time approval in
  Admin → Encryption (Pending approvals). An explicit allocation still grants immediately. A device with no
  record for a zone adopts the current roster as its baseline once; the residual risk (a relay compromised
  before a device's first sweep) is recorded for ADR-2016. **Behaviour change:** a new member who arrives
  without an allocation (invite redemption, `auto_approve` zones) needs one admin approval before the sweep
  grants them a zone key.
- **NIP-26 delegation expiry is enforced against the verifier's clock** (`nostr-bbs-mesh`, **breaking**).
  `DelegationToken::verify_for_event` takes `now: Option<u64>` (passed from `ReceiveOptions::now`), so a
  backdated rumor can no longer reuse an expired `created_at<` window. Dormant under `MESH_MODE=standalone`.
- **Push notifications honour whitelist expiry** (`nostr-bbs-relay-worker`). `push.rs::is_whitelisted` now
  uses the same `expires_at IS NULL OR expires_at > now` rule as admission.

### Security: RustCrypto 0.14 line (k256 0.14, p256 0.14, ecdsa 0.17) closes RUSTSEC-2026-0387 (breaking)

`crypto-bigint` 0.5.5, reached through `elliptic-curve` 0.13 (`k256` 0.13, `p256` 0.13), is affected by
RUSTSEC-2026-0387, patched only in >= 0.7.6. The workspace moves to `k256` 0.14.0 / `p256` 0.14.0, which
bring `elliptic-curve` 0.14 and `crypto-bigint` 0.7. Source changes: `from_bytes` now takes the
`hybrid-array` reference type; SEC1 encoding is `ToSec1Point::to_sec1_point`; `Reduce` takes a `U256`.
`nostr-bbs-core` 1.0.0-beta.19 is breaking because k256 0.14 types (`SigningKey`, `VerifyingKey`, `Error`, and with `did` `PublicKey`) are in its public API; see its changelog.
`getrandom` 0.4 (now in the k256 graph) needs its `wasm_js` feature on wasm32; core enables it. New `tests/nip01_vectors.rs` (NIP-01 ids, sign/verify, cross-check against the upstream `nostr` crate) and
`tests/bip340_vectors.rs` (the 19 official BIP-340 vectors: verify all, reproduce every signature that carries a
secret key). A P-256 high-S regression test guards passkey login against the ecdsa 0.17 low-S change. Also fixes the clippy lints that blocked `main` (`Waker::noop`, dead code,
`type_complexity`, redundant match).

### Fixed: image upload failed as "Authentication required" for most real filenames (`nostr-bbs-forum-client`, `nostr-bbs-pod-worker`)

The forum client signed the NIP-98 `u` tag with the raw filename while the browser percent-encoded the request
URL, so any name with a space, parentheses or a non-ASCII letter ("Screenshot 2026-10-20 at 12.00.00.png",
"photo (1).png", "Café.png") failed verification and the pod-worker answered 401. The client now encodes the
path segment it signs, and stores post and DM images under a stamped, URL-safe object name, which also stops
two uploads with the same local name (every pasted image is "image.png") overwriting each other. The pod-worker's
401 now carries a `reason` (URL mismatch, payload hash, clock) so this class is diagnosable from the client.

### Fixed: Enter wiped an unsendable draft (`nostr-bbs-forum-client`)

Enter in the composer bypassed the Send button's guards: an over-limit message or one with an upload still in
flight was not sent, yet the text and the saved draft were cleared. Enter now obeys the same guards.
A message that only went over the limit once its image link was appended was discarded the same way; it now
stays in the composer with a message saying why.

### Fixed: SVG, XHTML and XML pod resources were served without the script sandbox (`nostr-bbs-pod-worker`)

The `Content-Security-Policy: sandbox` that neutralises stored HTML on the pod origin only matched a
lower-case `text/html`. It now covers every document type a browser would execute script from, whatever the
uploader's spelling. Images shown through `<img>` are unaffected.

### Fixed: the admin Overview's post and channel counts stopped at 500 (`nostr-bbs-forum-client`)

The figures were counted in the browser from a REQ without a `limit`, which the relay caps at 500 rows. They
are now asked of the relay with NIP-45 `COUNT` (the client relay gained `count()`, replayed after NIP-42 AUTH
like a REQ), so they are exact however large the board grows.

### Added: paste an image into a post or a DM (`nostr-bbs-forum-client`)

An image on the clipboard pasted into the thread, section or channel composer becomes the pending attachment
(uploaded on send, as a picked file is); pasted into a DM it opens the attach panel with the image staged for
preview, and nothing reaches the pod until Upload is pressed. A paste that carries text as well (Office, Docs)
is left to the browser as text.

### Changed: topic rows name the latest participant (`nostr-bbs-forum-client`)

The byline and avatar on a topic row are the most recent poster, with "started by" demoted to the right-hand
column when that is someone else; a reader scanning the list wants to know who spoke last. A reply to a reply
now reaches its topic (it counts, and can be the latest participant), and an edit no longer moves a topic.

### Fixed: the DM unread badge counted every message ever received (`nostr-bbs-forum-client`)

Each conversation keeps a read mark (per account, in localStorage): only a message newer than the mark counts.
Opening a conversation moves the mark to its newest message, a message read as it arrives moves it, and so does
a reply of your own from any device.

### Fixed: a post or mention notification opened the section list, not the post (`nostr-bbs-forum-client`)

Those notifications now deep-link through `/go/:event_id`, which resolves the post to its thread and focuses it.

### Fixed: Web Push registration refused every non-branded Chromium browser (`nostr-bbs-relay-worker`)

Vivaldi, Brave, Linux Chromium and some Edge channels subscribe on `jmt17.google.com`, Google's second FCM host,
not `fcm.googleapis.com`; the endpoint allow-list only knew the latter, so "Turn on alerts for this device"
failed with `endpoint host is not a known push service`. The exact host is now admitted; `google.com` is still
not a suffix.

### Changed: every gift-wrap reader verifies the wrap before decrypting and never echoes decrypted bytes (ADR-2025)

From a review of lnbits/anagram. `nostr-bbs-core` 1.0.0-beta.18 verifies the kind-1059's own id and
signature before either NIP-44 layer is opened (`WrapVerification`), and every decrypt or parse error on
the unwrap path is a fixed string naming the layer, since serde quotes offending values and a malformed
rumor could otherwise copy its decrypted bytes into a console line. The forum client's zone-grant unwrap
and the zone migrator's `open_gift_wrap`, which never went through core, get the same check and the same
fixed strings; the DM screen shows one fixed sentence per send-failure category and detects an extension
without NIP-44 by the signer error variant and its text, never by core's text. Wire format unchanged: rumor, seal, wrap, the
kind-21453 grant payload and the `zk` tag are byte-identical, and compatibility tests open a pre-`id`
bare-rumor seal, a rumor signed by a foreign client, and non-DM rumor kinds through both paths.

### Added: meta Content Security Policy and `no-referrer` on the forum client

`object-src 'none'; base-uri 'none'; form-action 'self'` as a meta tag, first in `<head>`. No `script-src`:
GitHub Pages sends no headers, Trunk's inline loader hash changes per build and the deploy step rewrites
the `window.__ENV__` block. `frame-ancestors` cannot be set from a meta tag. `referrer: no-referrer` keeps
the channel or thread URL out of linked sites' and image hosts' logs; the YouTube iframe opts back in with
`referrerpolicy="strict-origin-when-cross-origin"` because YouTube refuses an embed with no Referer.

### Proposed, not built: a 12-word recovery master for zone epoch keys (ADR-2026)

Recorded with the advisor's corrections (bounded revision, length-prefixed zone id, no plaintext master
in the shared IndexedDB) after the first design was found to re-derive a secret removed members still hold.

### Proposed, not built: interoperability with nostr.chat, Anagram and Iris (ADR-2027, ADR-2028, ADR-2029)

Three assessments under `docs/interop/` and three proposed ADRs, advisor-reviewed, no code. ADR-2027: reach
the nostr.chat cluster by NIP-17 routing changes only (resolve the recipient's kind 10050, publish wraps to
several relays, accept rumor kinds 7/5/15, indexer publication behind a per-member opt-in); public channels
stay NIP-28; the double ratchet is consumed as a pinned crate if ever, never ported. ADR-2028, superseding
ADR-2026: zones adopt the NIP-171 key plane and `kind:1014` tickets, legacy epochs are imported into a
private record because ciphertext-signed posts cannot be re-sealed, the zone-to-group binding lives in
`ZONE_CONFIG`, one owner per zone, board transport stays signed kind 42. ADR-2029: a second deployment
profile, `room`, speaking Anagram public rooms (kind 34550 + kind 9, flat chat with quotes, world-read),
NIP-171 private groups and the NIP-17 overlay, with the relay as the single authority for the dialect; the
DreamLab board stays `forum`. Documentation written ahead of the code: `docs/deployment-profiles.md`
(comparison, three diagrams, decision tree), `SETUP.md` step 0, the `[deployment] profile` key in
`forum.example.toml`, README, baseline. Production backup verified read-only: all events live in D1, a
full export succeeded, D1 Time Travel is enabled; a lossy reset is acceptable only for operational
metadata, re-sealing of plaintext originals and the operator's own mirror DMs.


### Fixed: a fresh Durable Object isolate could hand a new connection a prior session's identity (`nostr-bbs-relay-worker`)

Session auth and subscriptions persist in DO storage under `ws_auth:{id}` / `ws_sub:{id}`, but the in-memory
session counter restarted at 1 whenever the runtime rebuilt the object. A socket that died without its rows being
cleared left `ws_auth:1` behind, and the next isolate's first connection, still unauthenticated, was recovered
under that identity. The counter is now seeded from a persisted high-water mark that is advanced before each id
is used, so an id is never re-issued while its rows might still exist.

### Fixed: a superseding 31403 could mutate another case's decision chain, and supersession was not atomic (`nostr-bbs-relay-worker`)

The ingest gate checked only that the signer outranked the superseded decision's signer, so a 31403 could cite a
decision on a different case, re-supersede one that already had a successor, move an `open` or `under_review`
case to `superseded`, or (as a `system:` decider) supersede a high or critical case, and a missing case row was
treated as created by nobody. The decision row, the `superseded_by` mark and the case state were three unbatched
writes with their results discarded. Supersession now goes through the ADR-2010 receipt stage machine as one
four-statement batch in which every statement must change exactly one row, and the ingest and plan refusals carry
the tokens `supersession_target_missing`, `_case_mismatch`, `_target_already_superseded`, `_unauthorised`,
`_state_not_supersedable:<state>`, `_case_missing`, `_human_required` and `self_review`. `blocked: unauthorised
supersession` is now `blocked: supersession_unauthorised`.

### Fixed: any account could reopen any terminal case with an appeal; standing and shape only (`nostr-bbs-relay-worker`)

`project_appeal` took the case from the `d` tag and checked nothing about who was appealing. Only the case's
requester of record may now appeal, the appeal must cite a decision on that case, and the case must be terminal;
a refusal leaves a `projection-failed` receipt instead of a silent no-op. An appeal-marked 31402 must carry a
`case` tag different from its `d` tag (`blocked: appeal_shape`), since `d` equal to the case id would replace the
requester's own signed request. Still open pending ADR-2024 (known-findings KF-12, partially fixed): the receipt is keyed on the appeal's own `d` tag
rather than the case, and the forum client still lists an appeal as a new pending case.

### Fixed: a banned or suspended owner could publish through a device key (`nostr-bbs-relay-worker`)

`handle_event` resolved a registered device key to its owner for the allowlist only; the suspension, silence, ban and
admin gates still read the raw author, so a sanctioned owner evaded moderation by signing with a device key. The
effective principal is now resolved once, after signature verification and the write gate and never for gift wraps,
and an event is refused if either the device key or its owner is suspended, silenced, banned or muted. The allowlist,
trust level and zone-write checks use the owner; admin status stays the signing key's own, so a device key never
inherits admin powers (a stolen admin device key cannot sign an enforced ban, and banning a device key directly holds).
The RSVP cohort check, the `posts_created` counter, activity stamp and delete-any trust level follow the owner too,
so a device key's posts promote its owner. A channel's creator is matched against both keys, since creation records the raw signing key. Behaviour with device
keys off is unchanged.

### Fixed: kind-41 channel metadata used a different channel than kind-42 and was not zone-read-gated (`nostr-bbs-relay-worker`)

The kind-41 write gate took the first `e` tag, so a decoy first `e` could authorise edits to another channel, and
the zone read gate mapped only kinds 40 and 42, so kind-41 escaped zone gating altogether.
Kind-41 now resolves its channel with `channel_tag` (root marker, else first `e`) for both gates, and is zone-gated
identically to the kind-40 definition.

### Fixed: CLOSE and AUTH frames bypassed the per-IP frame limiter (`nostr-bbs-relay-worker`)

Only EVENT, REQ and COUNT were counted, so a client could flood the Durable Object with CLOSE or AUTH frames for free.
Both now pass the same limiter and budget. An over-budget AUTH is answered with a refused `OK` (`rate-limited`) so the
client retries, and a CLOSE for a subscription the session holds is always processed since it only sheds load.

### Fixed: live subscriptions matched filters differently from stored reads (`nostr-bbs-relay-worker`)

`event_matches_filters` ignored `search`, treated an empty tag array as no constraint and applied tag names the SQL
builder discards. SQL builder and live matcher now decide through shared helpers: `search` is an ASCII
case-insensitive substring match, an empty tag array matches nothing an invalid tag name is ignored and a `#probe` filter matches nothing live, as it does in SQL (probe tags are never indexed). The
`LIKE` pattern builder also escapes the backslash escape character itself.

### Fixed: NIP-09 `a`-tag deletion truncated d-tags containing `:` (`nostr-bbs-relay-worker`)

The reference `kind:pubkey:d-tag` was split on every colon, so the d-tag stopped at its first `:` and the delete
matched nothing. Only the first two colons now separate fields.

### Fixed: the per-IP connection cap raced across await points (`nostr-bbs-relay-worker`)

The count was checked, then incremented only after several awaits, so concurrent upgrades from one address could
all read the same count. The slot is now reserved in the same borrow as the check and released on the early-return
path.

### Fixed: schema bootstrap ran ~80 D1 statements on every request, and fresh databases skipped governance ALTERs (`nostr-bbs-relay-worker`)

`ensure_schema` (including a DELETE) ran before the CORS preflight, the WebSocket upgrade and any auth, on every
request. It now runs at most once per isolate, after the preflight but before the WebSocket branch (the Durable
Object never bootstraps the schema), and only latches once every CREATE has succeeded. Separately, the `broker_cases` and
`governance_receipts` ALTERs ran before those tables' CREATEs, so on a fresh D1 they failed and the
`effective_tier` index was skipped; both tables are now created first.

### Fixed: blank `RELAY_URL` skipped the NIP-42 relay-tag check silently (`nostr-bbs-relay-worker`)

Enforcement is unchanged (the shipped `wrangler.toml` still deploys blank), but the relay now logs a console error
on every AUTH when `AUTH_MODE` is `nip42` and `RELAY_URL` is blank. `wrangler.toml` marks `RELAY_URL` as required
in that mode, and SETUP.md documents it and `CALIBRATION_SELECTION_KEY` (unset falls back to an empty HMAC key).

### Fixed: two events for one device in one window both sent a push, and DM pushes had no budget (`nostr-bbs-relay-worker`)

The per-device throttle read `last_push_at` before the send and wrote it after, so a race sent twice. Delivery now
claims the slot with an atomic `UPDATE ... WHERE last_push_at <= now - interval` first, sends only on a changed row,
and rolls the timestamp back if the send fails. Gift-wrap senders are not allowlisted, so each device also has a
rolling hourly DM wake-up budget (default 30, `PUSH_DM_HOURLY_BUDGET`); over-budget DMs still count in the app but
do not wake it, and the cron flush skips a device held only by a spent budget until its window resets. Adds two `push_subscriptions` columns (migration 0010 and `ensure_schema`).

### Fixed: saving the profile deleted every kind-0 field Settings does not manage (`nostr-bbs-forum-client`)

Settings rebuilt the replaceable kind-0 from only name, about, picture, birthday and nip05, so `lud16`, `lud06`, `banner`, `website`, the bot flag and anything set from another client vanished permanently on save. The hydrated kind-0 object is now kept and `merge_profile_fields` overwrites only the managed fields; an existing `nip05` is kept unless a username is claimed.

Saving before the relay had answered still published without those fields, so Save, picture upload and picture remove are now disabled ("Loading profile…") until the kind-0 arrives or the relay signals end-of-stored-events with none; only then does a member with no kind-0 start from an empty object. A relay that stays silent for 5 s is not taken to mean there is no profile: Save stays disabled and "Profile not loaded yet. Check your connection." is shown until the relay answers.

Each kind-0 subscription now carries a generation, so after an account switch the previous account's event, end-of-stored-events or timer can no longer fill the form or flip the state; previously the first account's `lud16` and `banner` could be re-signed under the second. An unclaimed save also drops a stale `nip05` on our own host (no longer backed by the host's `nostr.json`), keeping any foreign-host value.

Settings used its own `example.test` placeholder for the NIP-05 host, so every claimed save published `name@example.test` and the stale-handle check never matched in a configured build. It now imports the onboarding modal's `NOSTR_BBS_NIP05_DOMAIN`-derived constant. The kind-0 subscription is also closed as soon as it is answered or superseded, instead of staying open on a slow relay and counting against the relay's per-session subscription cap.

Leaving Settings while the profile was still loading could panic the app: the 5 s timer read signals the unmounted page had disposed, and the kind-0 subscription was never closed. The timer and relay callbacks now use `try_` accessors and return once the page is gone, and an `on_cleanup` closes the subscription on re-run and on unmount.

### Fixed: DM relay list used the wrong tag (`nostr-bbs-forum-client`)

The kind-10050 event was published with `["r", url]`; NIP-17 reads `["relay", url]`, as the BBS client already emits. The tag name is now pinned by a test.

### Fixed: Export Private Key panicked for NIP-07 sessions (`nostr-bbs-forum-client`)

The click handler called `use_toasts()` inside a DOM event, where `expect_context` panics (bug #32). It now reuses the handle bound at component setup.

### Fixed: SVG avatars were accepted (`nostr-bbs-forum-client`)

The pod serves stored bytes with their declared type, so an SVG carrying a script was a stored XSS when opened directly. Avatar uploads now accept only PNG, JPEG, WebP and GIF; SVG is refused with "SVG avatars are not supported". Post-media uploads are unchanged.

### Fixed: Profile hydration trusted any signed kind-0 (`nostr-bbs-forum-client`)

A relay could answer the settings page's own-profile query with another author's event and seed fields the member would then re-sign. Events whose `pubkey` differs from the requested one are now ignored.

### Fixed: Notifications leaked between accounts on a shared browser (`nostr-bbs-forum-client`)

The visible list lived under one global key and survived logout. It is now stored per owner pubkey (like the sync state), reloaded when the account changes, and deleted on logout together with the anonymous list and the retired global key. The cross-tab `storage` handler matches the new key shape.

### Fixed: Level-gated notifications were burned and dedup eviction was not FIFO (`nostr-bbs-forum-client`)

A post or DM the notification level rejected was still recorded as seen, so loosening the level never announced it; it is now left unburned. The seen-id cap evicted an arbitrary element despite documenting FIFO; it is now an insertion-ordered set that evicts the oldest.

### Fixed: DM store: inflated unread badge, mixed-case keys, sender-controlled time (`nostr-bbs-forum-client`)

A re-streamed event bumped the unread count and rewrote the preview; only a first-seen message now updates the summary. Pubkeys are lowercased at ingestion and compared exactly, and a rumor's `created_at` is clamped to now.

### Fixed: Service worker cached stable-URL assets cache-first (`nostr-bbs-forum-client`)

Trunk `copy-file` / `copy-dir` assets such as `icons/` keep stable URLs but were served cache-first, pinning stale copies. Only fingerprinted (`-<16 hex>.`) or `snippets/` files are cache-first now; other static files are network-first with a cache fallback.

The fingerprint pattern also accepts the wasm binary's `-<16 hex>_bg.wasm` name, so the app's largest asset still loads offline.

### Fixed: live broadcast leaked protected kinds to kinds-less subscriptions (`nostr-bbs-relay-worker`)

REQ and COUNT decide protected reads from the kinds a filter names, so `{}` or `{"#p":[...]}` passed both gates
and was stored as a live subscription; `broadcast_event` then delivered every later moderation event (30910-30916,
plaintext reasons and targets) and legacy DM envelope (kinds 4, 13, 14) to it, authenticated or not. Broadcast now
applies `protected_read_permitted` per event and per session, exactly as REQ does per event.

### Fixed: DMs starting with `[coach]` or `[poker-coach]` were hidden and silenced from any sender (`nostr-bbs-forum-client`)

Table traffic was recognised by its text alone. A stranger's message that began with the tag vanished from the
recipient's inbox, thread, unread count and notifications, and a member sending one skipped their own NIP-17
copy and lost it from their history. Classification now also requires the other party to be the configured coach.

### Fixed: kind-42 zone write and read gates resolved the channel from a decoy first `e` tag (`nostr-bbs-relay-worker`)

The gates took the FIRST `e` tag as the channel while the client (and Web Push) place a message by its
`root`-marked `e`. A member could name a channel they may write to, or an unscoped one, first and a
zone-private channel as `root`: the relay authorised the decoy and every client rendered the post in the
private thread. Both gates now use `filter::channel_tag` (root marker, else first `e`).

### Added: content-free Web Push alerts for replies, DMs and new messages (`nostr-bbs-relay-worker`, `nostr-bbs-forum-client`, `nostr-bbs-core`)

An installed PWA can now be woken when it is closed. The relay sends an empty VAPID-signed push (RFC 8292,
ES256) after storing a reply or @-mention (kind 42 `p` tag), a DM wrap (kind 1059), or, for members who opt in,
a new topic (kind 40) or post (kind 42). The service worker then fetches only counters over HTTPS
(`POST /api/push/drain`) and shows a generic notification, so no message detail crosses Google, Apple or
Mozilla. Recipients pass the same zone read gate as live delivery; the sender's own NIP-17 copy never alerts.
Members choose categories and quiet hours in Settings (`/api/push/prefs`, shared `nostr_bbs_core::push`
types). Off by default: set `PUSH_ENABLED`, `VAPID_PUBLIC_KEY`, `VAPID_SUBJECT` and the `VAPID_PRIVATE_KEY`
secret (`cargo run -p nostr-bbs-relay-worker --example vapid_keygen`; SETUP.md section 10). Pushes are throttled per device and a cron trailing flush delivers what a burst held back. New D1 migration
`0010_push.sql`. ADR-2023.

### Added: DM arrival notifications and hidden-tab system alerts (`nostr-bbs-forum-client`)

A received DM now creates a `DM` notification (it never did), from anywhere in the app: a layout-level watcher
opens new gift wraps, gated on the account's sync baseline and de-duplicated per wrap. While the page is hidden
and permission is granted, addressed notifications (DMs, mentions, join and RSVP notices) are also raised as
generic system notifications through the service worker. Settings offers a "Browser alerts" permission control
even when the relay has Web Push off.

### Fixed: kind-1059 gift wraps no longer readable through a `kinds`-less REQ or COUNT (`nostr-bbs-relay-worker`)

The REQ/COUNT gate decided whether a filter read gift wraps from the filter's `kinds`. A filter with no
`kinds` (for example `{"authors":[...]}`) passed it, and the historical query could return other people's
wraps. Both read paths now drop any kind-1059 event whose `p` recipient is not the authenticated session
(`gift_wrap_readable_by`), whatever the filter said.

### Added: `[[ingress]]` recipients declared in config (`nostr-bbs-config`, `nostr-bbs-relay-worker`)

A pubkey listed under `[[ingress]]` in `forum.toml` is admitted as a gift-wrap (kind-1059) recipient
without a whitelist row, so contact, signup and chat forms keep working after `POST /api/admin/reset-db`.
The deploy renders the list into the relay's `INGRESS_RECIPIENTS` binding (`ingress_relay_var`); a missing
or malformed binding fails closed. `check-whitelist` reports `ingressRecipient`, and
`/api/agents/disclosure` names declared recipients that carry an `authorised_by`. No cohort, admin right or
zone key is granted. ADR-2022.

### Added: zone keys granted without the Encryption tab (`nostr-bbs-forum-client`)

Allocating a member a cohort that opens an encrypted zone now sends them
its key straight away (the Members table, section-request approval and
registration approval), and an admin's sign-in grants each held key to any
eligible member this device has no record of granting — members who joined
by invite or auto-approve included. Grants are still sealed in an admin's
browser under the Encryption tab's rules (`agent_keys`, history for late
joiners); an admin on a NIP-07 extension gets a count of waiting grants
instead of a sweep. ADR-2016 updated.

### Fixed: the poker table after a reload, and back-to-back payments (`nostr-bbs-forum-client`)

The relay replays the house's last minutes in no useful order, so after a
reload an opening hand state could cover a hand that had ended, and the
house answered "That is not a hand in play". A hand state now replaces the
shown one only if it is later in the same hand, or from a later hand, and
never once that hand has ended. A replayed hand end can no longer pay a hand
twice: the wallet first looks for a transfer already paying `hand:<root>`,
pending in this browser or on the chain.

Paying a hand while the last payment's change is unmined used to fail with
"you hold 0". The table now shows that change as "+N confirming" and queues
the payment, sending it by itself once the change lands. The producer
accepts no input that is not yet in a block, so nothing is ever spent from
an unconfirmed transfer and the house still credits only what the chain
shows.

### Fixed: the house seat survives a relay redeploy (`nostr-bbs-poker-citizen`, `nostr-bbs-forum-client`)

The house seat and the coach probe a relay connection that has been silent for
90 s with a REQ the relay must answer, and reconnect when it stays silent 20 s
past the probe. Before this, a relay-worker redeploy left their sockets open
and silent for hours, and the DREAM table showed "Reaching the house…" with an
empty stakes list. The table now repeats its hello every 8 s until the house
offers, and says the house is not answering rather than waiting silently.

### Fixed: topics open at the very bottom (`nostr-bbs-forum-client`)

Opening a topic pins the page to the bottom edge of the reply composer (the
newest post when signed out) and keeps it there while replies stream in and
images, embeds and link previews expand the posts above. The pin re-applies on
every reply and every body resize until the topic has been quiet for 2.5 s
(12 s ceiling), and any wheel, touch, key or pointer input ends it at once.
`?focus=` deep links still centre and flash their post. The old landing
listener was leaked and read a disposed `StoredValue`; it is now removed on
cleanup.

### Fixed: the poker table on phones (`nostr-bbs-forum-client`)

The action bar is a fixed three-column grid with 44 px buttons, so a long
"RAISE TO n" label no longer pushes a button onto its own row between streets.
A tap-lifted card group's clone layer takes the next tap, so putting the cards
down no longer folds, calls or raises through them; capture only turns on over
a clone that actually rose and is released when the layer empties. Buttons and
card groups set `touch-action: manipulation` (no iOS double-tap zoom), and the
keyboard-shortcut hints are hidden on touch-only devices.

### Changed: board assignees by nickname (`nostr-bbs-forum-client`)

Kanban cards show assignees by nickname, and the picker searches members by
name (the @mention search) instead of taking a hex key; a pasted hex key or
`npub` still works, and cards still store the pubkey. When members share a
nickname each gets a short key hint, grown until the keys differ.

## [1.0.0-beta.15] — 2026-10-05

### Changed: promote and demote carry the rationale rule (`nostr-bbs-core`)

`outcome_requires_rationale` now gates `promote` and `demote` like `approve`.
On an ontology case they are the decision itself, and a promote writes to the
corpus, so a 31403 published straight to the relay can no longer skip the
High/Critical rationale the governance UI already demands. Only `precedent`
stays ungated.

### Added: Promote / Demote on ontology cases in the governance view

An `ontology-governance` case (ADR-2013) could only be approved or rejected,
and an `approve` names no subject, so the agentbox applier had nothing to act
on. The decision card now offers Promote / Demote / Reject on such a case and
publishes `{"action":"promote"|"demote","iri":…}`, so the signed 31403 names
the page in its own bytes. The subject is the request's `iri` field, falling
back to a `urn:` `context_url` tag; a case with neither keeps Approve / Reject
(`governance_view::decision_controls`). The case is recognised by its
`a`/`panel` tag or by the panel the registry resolved it to. The rationale
gate, Amend and Delegate are unchanged. The relay already projected both
outcomes; a test now pins that they settle the case as approve does.

### Fixed: a re-posted ActionRequest moves its case, so decisions on it apply

`broker_cases` is keyed by the 31402 `d` tag and was written with
`INSERT OR IGNORE`, so a re-post (same `d`, new event) left the case on the
replaced or swept event. A 31403 is projected only when it cites the case's
`nostr_event_id`, so the decision on the live request was stored and never
applied — the owner's approval of the re-posted Fungible Token proposal
(16fd671f) hit this and needed a manual row repair. `CASE_UPSERT_SQL` now
follows a re-post when it is from the same author, the case is undecided, and
the new event is newer than the one the case cites (a missing event counts as
oldest). `created_at`, the calibration mark and the probe digest are kept.

### Fixed: the relay no longer accepts an event it will silently delete (NIP-40)

Admission ignored an `expiration` tag that was not unix seconds, but the
retention sweep selected `CAST(value AS INTEGER) < now`, which SQLite evaluates
as 2026 for `"2026-10-06T00:00:00Z"`. So an RFC 3339 expiration was `OK true`
and then deleted on the next cron tick — this is how the first ontology
proposal (a429e066, from `vault propose`) disappeared. Admission now refuses a
non-numeric `expiration` with `invalid: expiration must be unix seconds
(NIP-40)` (`filter::expiration_admission`), and the sweep only considers
all-digit values. The producer is fixed too (VisionClaw f1147d915).

### Fixed: ontology proposals reach the governance inbox

The forum client parsed every 31402 as `{"fields": …}` and silently dropped
anything else. The `ontology-governance` profile (ADR-2013) publishes a flat
`PatchProposal` (`level`, `iri`, `page`, `hypothesis`, `diff`, `stale_after`)
with no `fields` key, so a corpus proposal the relay kept would never have
been shown (none was kept — see the NIP-40 fix below). `panel_registry::parse_action_request` now reads an object
without `fields` as its own field set, with `hypothesis` as the reasoning; a
card without a `title` tag is titled from its `title`/`page` field rather than
its digest `d` tag. Client only.

### Changed: decided cases leave the governance inbox for an archive

The inbox lists open cases only. Decided cases, and cases a panel's
"Acknowledge all alerts" dismissed, move to a collapsed "Archive — N decided"
section, newest first, with the same decidability split (an admin can still
supersede from there). Delegated cases stay in the inbox for their delegatee.
"Pending Actions" counts open cases. Client only.

### Note: subscription replay is what spends the relay's D1 read budget

Every REQ without `since` replays history from D1, so the cost of a client is
its re-subscription rate. On 2026-10-05 the dreamlab relay was at 2-5M rows/day
of a 5M free tier: ~1.5M/day from an agentbox bridge re-issuing its
subscriptions every 15 s (a workaround for the hibernation deafness fixed here
in f709bf0; now hourly), and ~2M/day while one forum client reconnected every
~80 s, because `relay.rs` replays every subscription on reopen. Not yet done:
replay on reconnect with `since` = last EOSE minus a margin, exempting kind
1059 (gift wraps backdate `created_at` by up to two days).

### Added: `nostr-bbs-sidestr-admin`, the operator CLI for the pinned sidestr chains

The crates.io `sidestr-agent` 0.6.0 CLI cannot replay `sidestr:dreamlab-txbt4`:
its parent (txbt4) hands down `Blake2bV2` headers and every replay-backed
command fails with "data not consumed entirely". The new bin crate
`crates/nostr-bbs-sidestr-admin` replays with the house seat's two-family
replay and does what an operator needs on either chain:

- `assets` (plain sats, carrier sats, every asset held: id, ticker, units),
  `issue <TICKER> <SUPPLY> [--decimals N]` (SPEC 12: the whole supply on one
  carrier to the issuer), `send-asset <ID|TICKER> <RECIPIENT> <UNITS> [--memo]`
  and `send <RECIPIENT> <SATS>`.
- `--chain-id` picks the compiled pin; the producer's `/chain.json` must be
  that sealed document exactly or the tool refuses.
- Recipients are hex pubkeys or `npub1…`; the key is read from `--key-file`
  (hex or `nsec1…`), held in zeroizing memory, never printed.
- Nothing is posted without `--post`; the default prints the signed hex and
  txid, `--dry-run` prints neither hex nor anything postable.
- `nostr-bbs-poker-citizen::chain` gains `replay` / `Replayed` (state plus
  assets view under the document's header family); `scan` now runs on the
  same helper, with unchanged behaviour.

### Fixed: sealed rumors carry their NIP-01 `id`

A NIP-59 rumor is an unsigned event with an `id` and no `sig`. The core
sealed the bare unsigned template without `id`, so cross-implementation
readers that key on `rumor.id` (JunkieJarvis's dedup, nostr-tools users)
treated every kit-originated DM as a duplicate and dropped it: no forum
member's DM to JunkieJarvis was ever answered, and the practice-table coach
timed out on every hand. `gift_wrap::rumor_json_with_id` now serialises the
rumor with its computed id; readers ignore the extra field, so nothing else
changes on the wire.

### Fixed: leaving a table no longer kills the page — 2026-10-03

Two panics ("Tried to access a reactive value that has already been
disposed") left the table page dead.

- **Leaving the DREAM or BLAKES7 table.** Switching from a chain table to
  any other table, with the 3D table on or off, panicked. The table's
  cleanup sends the house a Leave from an async task, and that task read the
  live store (`LiveStore::send` → `citizen()`) after the table had been
  disposed. `send` now reads the house key, the signer and the relay before
  it spawns (`Outbox::read`, `poker/live.rs`), so the Leave is actually sent;
  before, it never was. Gift-wrap processing and paying the house also stop
  quietly when the table has gone. Seen in production as "3D off, then Deal":
  production opens on the DREAM table, so reaching Deal meant switching away
  from it first.
- **Leaving the practice table with the 3D table on.** The 3D table's cleanup
  wrote the page's `busy` signal while the page itself was being taken down,
  which woke the Deal button's binding on a disposed signal. The scene no
  longer writes to the page on cleanup; `TableSurface` frees the buttons
  whenever the scene is not shown (switched off or failed).

### Added: hover to inspect cards on the poker table, 3D and flat — 2026-10-03

Hovering the hero's hole cards, the board, or the other seat's cards once
shown at showdown lifts that group off the felt to a face-on row in front of
the camera (cubic ease-out, 700 ms); leaving drops it back to exactly its
resting pose (ease-in, 500 ms), and re-entering mid-drop reverses from where
the cards are. Face-down cards are never inspected; nothing else reacts.

- One flourish per inspection, chosen at random, all within the travel:
  flip with a glint, fan, slow spin, float with a gloss ramp, and a wave
  along the row. Reduced motion (the OS or the app preference) is a 140 ms
  crossfade with no travel.
- Touch: tap a group to inspect, tap elsewhere to drop. Keyboard: one tab
  stop per face-up group (`<button data-t3d-peek>` in `<Table3d>`), Enter or
  Space toggles, Escape or Tab away drops; its focus ring frames the cards.
- Seam: a new `peek` event (`{group, inspecting, cards}`), parsed as
  `Table3dEvent::Peek`; `<Table3d>` announces it in a polite live region
  ("Inspecting your hole cards: A♠ K♥", `table3d::peek_text`).
- The inspection never touches the seat view or the director's model: its
  pose is composed over the cards' resting poses at commit. A new frame
  drops the group before the next beat plays; the action buttons are held
  only while the director is busy, as before.
- New pure modules `js/table3d/inspect.js` and `js/table3d/peek-keys.js`,
  with node tests; the card material's spare fx channel now carries the
  inspection gloss and glint. No new dependencies.
- The flat table (the DOM table: 3D off, the CSS-only tier, the fallback)
  inspects too (`components/flat_peek.rs`, `<PeekSlot>`): hovering the hero's
  face-up hole cards or the board lays a fixed clone over the group in a
  layer under `<body>` and transitions it (CSS transforms only, from the
  group's own centre) to the viewport's centre, filling about 80% of the
  shorter side, above the page and below every modal; ease-out 450 ms up,
  ease-in 350 ms back onto the slot, which keeps its place (transparent, still
  hoverable) so nothing reflows. A small tilt of random sign and size settles
  as it arrives; reduced motion is a crossfade in place, no travel.
  `will-change` only while it moves. Touch taps, tab stops (Enter/Space,
  Escape, Tab away; each names its cards), a live region; a new frame, a
  scroll, a resize or the 3D table taking over drop it at once; the window
  listeners exist only while a group is up. The state is a pure machine
  (`PeekModel::next`) in a signal, with unit tests.
### Added: a beginner's poker coach at the practice table — 2026-10-03

On the practice table, each time it is your turn, the table asks a coach
agent about the decision in front of you and shows its advice in a **Coach**
box under the table. The DREAM and BLAKES7 tables are unchanged.

- Config: `[poker] coach_pubkey` (optional, 64-char lowercase hex,
  validated), projected into `POKER_CONFIG` as `coach_pubkey`, written last
  and only when set. A deployment without it projects exactly the JSON it
  did before. Absent, the coach is hidden entirely.
- Transport: an ordinary DM. The request is a kind-14 rumor, gift-wrapped to
  the coach and sent through the DM store over the primary relay. The table
  then waits for the coach's next message after the request. Nothing changes
  on the agent's side.
- Prompt (`poker/coach.rs`, `build_prompt`): starts `[poker-coach]`, and is
  built only from your own seat view, the engine's legal envelope and the
  hand log. It covers the rules of heads-up fixed-limit (blinds, streets,
  small/big bet, the four-bet cap), stakes, both stacks, the button, the
  street, your hole cards, the board, the pot, the amount to call, the legal
  actions with their prices, and this hand's betting by street. It asks for a
  reply under 600 characters starting `[coach]`. Nothing is built off your
  turn, so a showdown view that carries the bot's cards is never sent.
- Replies are paired with requests first in, first out (`Ledger`). A slow
  reply to an earlier decision is therefore dropped as stale rather than
  shown against the next one. A request is sent 300 ms after your turn
  starts (if it is still your turn), times out at 30 s and never touches the
  action buttons.
- The box shows one of: "Coach is ready", "Asking JunkieJarvis…" (spinner),
  the reply (plain text, line breaks kept), "No reply from the coach this
  time", or an error.
- Settings → Games: "Poker coach (asks JunkieJarvis for advice on the practice
  table)", preference `poker_coach`, on by default (also for preferences
  saved before it existed). Only offered when a coach is configured. Off
  means no requests and no box.
- DM inbox: a message starting `[poker-coach]` or `[coach]` is still stored,
  but is left out of the conversation list, the thread and unread counts.

### Added: click-to-copy on every abridged public key — 2026-10-03

Wherever the forum client shows a shortened key (`abcd12...ef56`,
`abcd1234…`, or the 8-char fallback name of a member with no profile),
clicking it copies the FULL key: hex as hex, npub as npub.

- One affordance, `components/copy_key.rs`: `<CopyKey full display />` is a
  `<button type="button">` styled as the inline text it replaces
  (`cursor: copy`, inherits colour and font), `title="Click to copy <key>"`,
  `aria-label="Copy public key <abridged>"`. The text swaps to "Copied" /
  "Copy failed" for 1.2 s under `aria-live="polite"`; a generation counter
  keeps a stale timer from cutting a later confirmation short. Clicks do not
  propagate to a wrapping row; inside a link it is rendered as a sibling
  (`icon` mode), never nested. `<KeyName pubkey />` shows a resolved name or,
  failing one, the copyable key. `KeyedText` carries a sentence naming a key
  from a store to its view (admin action banners, registration messages,
  notification bodies — `Notification.key`, serde-defaulted so stored
  notifications still load).
- Converted: admin banners, registrations, user table and its modals, agents
  roster, zone-encryption roster, mention chips and autocomplete, board
  assignees, wallet recipient/suggestions/agents, profile modal and page,
  "also posted as", DM list and DM header, governance signer/delegate/
  acknowledger, poker table names, settings (account, devices), setup,
  signup, the header identity chip, and admin-alert/join/post notifications.
  The DM list card is now a stretched link so the key can sit above it.
- Every rendered display-name fallback too: a member with no profile name
  shows `<KeyName>` (the copyable key) in post/reply/quote authors, note,
  pinned, thread-view, bookmark, event-card, calendar, birthday, report,
  audit-log, section-request, governance-agent, tip-popover, reactor-list,
  poker-seat, muted-user and profile headings (page, modal, popover). Where
  the name sits inside a link or a profile-opening control (message author,
  search results, `@username` mentions, "Now posts as", the agent pill's
  principal, `UserDisplay`) a `<KeyGlyph>` copy glyph is its sibling, shown
  only while the name is still the abridged key. The topic-list card is now
  a stretched link like the DM card. DM conversations store a name only when
  one resolved (`user_display::try_display_name`), never an abridged key.
- One clipboard writer, `utils/clipboard.rs`: the async Clipboard API reached
  through `Reflect` and awaited (a rejection is a failure, not assumed a
  success), falling back to a hidden-textarea `execCommand("copy")`. Replaces
  every inline writer (admin invites, NsecBackup, ProfileModal,
  ProfilePopover, profile page, note view, pod browser, settings, signup,
  wallet), most of which called web-sys `navigator.clipboard()` directly and
  threw through WASM where the API is absent. Toast-confirmed copies now report a failure instead of claiming
  success.
- One abbreviation: `utils::Abbrev` presets (`Pubkey`, `Long`, `Id`, `Chip`,
  `Wallet`, `Prefix`, `Name`) over a character-safe `utils::abbreviate`, each
  surface keeping its visible format. Deletes the byte slicers
  (`&pk[..8]`, `&pk[..6]…&pk[len-4..]`, `truncate_pubkey`, `shorten_mention`'s
  body, `short_id`'s body, the wallet's `short`), which panicked on short or
  non-ASCII input — the board's add-assignee row could blank the client.

### Added: two sidestr chains — the wallet and the poker table on sidestr:dreamlab and sidestr:dreamlab-txbt4 — 2026-10-03

ADR-2021. The member wallet and the poker asset tables work on two pinned
chains at once: `sidestr:dreamlab` (beside testnet4, DREAM) and
`sidestr:dreamlab-txbt4` (beside BLAKE2b testnet4, BLAKES7). With no new
configuration a deployment is unchanged.

- Chain locks (`wallet/chain.rs`): both sealed documents compiled in (`PINS`);
  `sidestr:dreamlab`'s pin unchanged; any document whose id, parent or genesis
  differs from its pin is refused. The replay follows the parent's header
  family: stock headers beside `tbtc4`, Knots' 164-byte v2 headers
  (sidestr-header `Blake2bV2`, already in the build through sidestr-agent)
  beside `txbt4`.
- Runtime config: `window.__ENV__.SIDESTR_CHAINS`, a JSON array of
  `{ "id", "mirror"?, "asset_id"?, "ticker"?, "label"?, "icon"?, "citizen_pubkey"?, "relays"? }`
  in offer order; entries naming an unpinned chain, and fields that do not
  read, are ignored with a console warning. Absent, `sidestr:dreamlab` alone,
  as before; `SIDESTR_MIRROR` / `SIDESTR_RELAYS` still apply to it.
  `sidestr:dreamlab-txbt4` has no compiled asset id: until `SIDESTR_CHAINS`
  names BLAKES7's it shows sats only and offers no poker table.
- One wallet store per chain (snapshot, pending, held coins, unlock); pending
  lists persist per chain (`sidestr.pending.<chain>.<owner>`, the old dreamlab
  key moved across once). `/wallet` has a chain switcher, remembered in
  preferences (`wallet_chain`), showing each chain's ticker and parent; faucet,
  send, tips, packs and extension signing use the chosen chain.
- Poker: `[poker] citizens = { "<chain id>" = "<hex>" }` (the scalar
  `citizen_pubkey` still means `sidestr:dreamlab`); `POKER_CONFIG` now always
  carries `"citizens":{…}` after `"citizen_pubkey"`. `/table` has one tab per
  asset table ("DREAM table", "BLAKES7 table"), each with its own live store
  bound to that chain's wallet and house seat, opened by `#sidestr-<name>`.
  Scheduled games carry a `chain` tag and the modal picks the chain; the events
  page links to that table.
- Tips on both chains: opening a post's tip control shows a token picker (one
  row per chain with an asset: its mark, ticker and your balance there; the
  wallet's chain highlighted), then the amounts for that token. Totals show per
  asset ("12 DREAM · 500 BLAKES7"). Marks come from the chain profile (a
  built-in mark per pin, or `"icon"` in `SIDESTR_CHAINS`). The control moved
  out of the reaction bar to the far right of each post's reply row (a thread
  reply without a reply box keeps it at the far right of its footer).
- `nostr-bbs-poker-citizen`: `--chain-id` (default `sidestr:dreamlab`),
  `--asset-id` (DREAM's by default there, required elsewhere), `--ticker`; the
  producer's `/chain.json` must equal the pinned document field for field. One
  instance per chain, each with its own key and `--state`.
- `nostr-bbs-core`: `CalendarEventSpec::extra_tags` (single-value tags; the
  builder's own names are skipped). `nostr-bbs-config`: `Poker::citizens`,
  `Poker::citizen_for`, `Poker::effective_citizens`, `LEGACY_CITIZEN_CHAIN`.
- Breaking for code that builds these structs literally: `CalendarEventSpec`
  gains `extra_tags`; `Poker` gains `citizens`; the house seat's
  `table::Config` gains `ticker` and `table::Balances` renames
  `hero_dream`/`house_dream` to `hero_asset`/`house_asset`.

### Added: the 3D poker table — 2026-10-03

The practice and DREAM tables can now be shown in 3D: a Three.js scene of the
same seat view and log the flat table renders, switched on per member with the
**3D table** toggle on the table page (`poker_table_3d` in the preferences
store, off by default). See `crates/nostr-bbs-forum-client/js/table3d/README.md`.

- Rendering: three.js 0.186.1 `WebGPURenderer`, on WebGPU where the app's render
  tier found it and on its WebGL 2 backend otherwise; the backend actually used
  is reported back and shown. Physically based felt (procedural, never tiles),
  lacquered racetrack and padded rail (Poly Haven CC0 maps), clear-coated cards
  from a 15-slot canvas atlas with Dmitry Fomin's CC0 English-pattern courts,
  instanced chips in casino denominations, a dealer button, a lamp with soft
  shadows (blob shadows on phones), studio reflections from RoomEnvironment.
- Animation: a pure director turns the log entries not yet shown into beats —
  deal, blinds, bets, folds to the muck, streets dealt down and turned, all-in
  run-outs with both hands shown first, the winning five lit, the pot pushed
  to the winner — and reconciles to the seat view after every batch. Reduced
  motion (app preference or OS) turns every beat into a short crossfade.
- The page waits for the scene: while it is still showing what happened, the
  action buttons, the deal/sit button and the keyboard shortcuts are held.
- Render on demand, adaptive pixel ratio (capped at 2, 1.5 on touch), pause on
  a hidden tab or a table scrolled away (queued beats fast-forward), device
  loss and init failure fall back to the flat table, which always stays in the
  page as the accessible text layer. Four-colour deck toggle; tap the pot, a
  stack, your cards or the other seat for a read-out; free look on touch.
- Nothing loads until the toggle is on: the wasm-bindgen snippet
  `js/table3d.js` dynamic-imports `<public-url>/table3d/index.js` relative to
  its own URL, which imports the vendored three.js
  (`assets/vendor/three-0.186.1/`, produced by `scripts/vendor-three.sh`, with
  the npm integrity and per-file SHA-256 in `VENDORED.md`).
- Tests: `node crates/nostr-bbs-forum-client/tools/table3d-test.mjs` drives the
  director with the engine's 160 recorded hands from both seats (and with two of
  every three frames dropped) and requires zero drift; it also covers the
  choreography, timeline, chip breakdown, card atlas, painter and picking. The
  CI test job runs it.

### Added: the DREAM table — a house seat that holds its own key, hands between members, scheduled games — 2026-10-03

ADR-2020. The poker table now plays for DREAM on `sidestr:dreamlab`, against a
house seat or against another member with the house dealing, and settles each
hand with one chain transfer carrying `hand:<root>`. Scheduled games are NIP-52
calendar events tagged `poker` with invited players, each invitee DM'd the time
and the table's link.

- `nostr-bbs-poker` (new, pure, wasm32 and native): the Libre Poker engine and
  bots ported to Rust and held byte-for-byte to the JavaScript on 160 recorded
  hands; the two-party committed shuffle; the settlement rules (moved from the
  client's `wallet::poker`); the HAND.md record; the member↔house protocol
  (gift-wrapped rumors of kind 20779); replay verification over an abstract
  engine.
- `nostr-bbs-poker-citizen` (new): the house seat. Pure table state machine
  and JSON ledger; a native service joining the forum relay (NIP-42), the
  chain's producer, and the clock. Presence, challenges between members, a
  daily payout cap, debts cleared only by the chain.
- Forum client: a DREAM table beside the practice one, offered where
  `POKER_CONFIG.citizen_pubkey` names a house; replay verification with the
  browser's own engine before any settlement; the wallet pays a lost hand at
  once; a "Schedule a game" modal (admins and moderators, as calendar events
  are) with member invitations; poker events on the events page link to the
  table. The client's engine types are now the shared crate's.
- `nostr-bbs-core`: gift wrap takes the rumor kind (`gift_wrap_kind`,
  `unwrap_gift_kind`, signer variants); `CalendarEventSpec` with participants
  and hashtags.

### Added: a practice poker table behind three gates — 2026-10-02

Heads-up limit hold'em against a house bot at `/table`, in practice chips:
no funds move. The operator switches it on with `[features] poker = true`
and a `[poker]` section (stakes, buy-in, bot profile; projected to the client
as `window.__ENV__.POKER` and `POKER_CONFIG`); the member wallet must be on;
and each member opts in under Settings → Games, off by default. Nothing about
poker is visible until all three hold. The deal is a committed shuffle (the
seed's SHA-256 shown before the hand, the seed after), the bot's play replays
from the seed, and the page renders only the hero's seat view.

- The Libre Poker engine (`libre-poker/engine` 564d4c3, AGPL-3.0) is vendored
  byte-for-byte under `crates/nostr-bbs-forum-client/js/librepoker/` behind a
  JSON-string shim; see `VENDORED.md` there.
- `wallet::poker` carries the pure settlement rules for the money phase
  (ported from `libre-poker/sats`), a hand root over RFC 8785 canonical JSON
  with the RFC's own vectors, and the `hand:<root>` memo. Not yet wired:
  money against a bot the browser drives is unsound; it waits for a citizen
  that holds its own key.
- No new event kinds (ADR-2012 holds).

### Security: `/pay/` credits only on chain evidence (ADR-2012 D6) — 2026-10-02

The pod-worker's pay routes are live in production (`PAY_ENABLED = "true"`),
and three of them moved sats without evidence. All three are closed; no
existing balance, receipt or issued deposit address is touched.

- **Removed: the `amount_sats` deposit.** `POST /pay/.deposit` with
  `{"amount_sats": n}` credited `n` sats to the caller on their say-so. It now
  answers 400. A deposit is credited only from a confirmed output whose
  scriptPubKey is the caller's own derived deposit script (`GET /pay/.address`);
  an output paying any other script answers 403. This is the teller's rule
  (solidpayorg/teller 7c00cea `credit`): a deposit credits its account once and
  the outpoint is the receipt.
- **Removed: `/pay/.withdraw` and `/pay/.buy`.** D1 holds no DREAM (or any
  token) balance, so `.withdraw` credited sats against a token nothing debited
  and `.buy` debited sats for a token nothing recorded. Both answer 410 and
  touch nothing; `/pay/.info` no longer advertises them, nor the unserved
  `/pay/.pool`. DREAM lives on its chain (ADR-2015), read-only here.
- **Receipts keep the chain.** The replay key is `txo:<chain>:<txid>:<vout>`
  with the txid lower-cased (a txid in capitals was a second key for the same
  outpoint), so one outpoint on two chains is two receipts. Deposits on a chain
  whose unit is not `sat` (testnet4, signet) are refused rather than credited
  as sats. Legacy chain-less `txo_deposits` rows still block a second credit,
  and the 90-day prune of that table, which reopened every pruned outpoint to
  a second credit, is gone. An unconfirmed output, or one with no status, is
  not credited.
- **Every credit names its evidence.** New table `pay_credits` (auth-worker
  migration `0004_pay_credits.sql`, mirrored by `ensure_payment_schema`;
  additive, existing rows untouched): a deposit row carries its chain and
  outpoint, a job-hold release row the NIP-98 event id of the request that
  released it, and a CHECK refuses a row with neither. The balance moves in the
  same D1 batch (one transaction) that writes the row, reading the account and
  amount back from it, so a credit without a row cannot happen and a row is
  applied once. Job settle, cancel and expiry release each hold once
  (`agent_jobs.release_ref`, additive column); job creation inserts the job and
  debits its hold in one transaction. `D1PaymentStore` and its evidence-free
  `write_ledger` / `credit_atomic` are removed.
- **`derive_deposit_address` frozen and ported.** Known answers for three
  `(MASTER_SECRET, user)` pairs (odd-y and even-y internal key) were captured
  from the k256 code before the port (`ce9cdda`) and pass unchanged on the
  rust-bitcoin / libsecp256k1 port in `deposit_address.rs`. The doc now says
  what it is: a raw additive tweak plus TapTweak on the unlifted key, not
  BIP 341 (a test shows the two differ for odd-y `Q`).
- The `/pay/` rules moved to `pay_ledger.rs` behind a `LedgerDb` seam; the
  tests drive the production dispatcher and SQL against a real SQLite
  (`rusqlite`, dev-only) with explorer fixtures.

### ADR-2014 phase 1 (slice): cohort grants merge; `whitelist` DDL checked in — 2026-10-02

- **Fixed: granting a cohort revoked every other.** Four writers replaced a
  member's cohort list wholesale: `/api/whitelist/add`,
  `/api/whitelist/update-cohorts`, `/api/admin/alias` with inherit, and
  `/api/governance/agents/provision`. Approving someone into one zone dropped
  them from the rest. All four now bind one statement,
  `nostr_bbs_core::whitelist_sql::WHITELIST_GRANT_COHORTS_SQL`, which merges
  inside D1, so concurrent grants cannot lose each other either.
- **`/api/whitelist/update-cohorts` takes a delta:** `{pubkey, add, remove}`.
  Removal names its cohorts (`WHITELIST_REVOKE_COHORTS_SQL`); a cohort in both
  lists is refused with 400. The old `cohorts` field is still accepted and read
  as a grant, never as the replacement set. The admin cohort editor sends only
  what the admin changed, so a grant made since the list loaded survives a save.
- **The `whitelist` table has checked-in DDL:** relay migration
  `0008_whitelist.sql`, which `ensure_schema()` mirrors. That function now
  creates the table on a fresh D1 and adds `expires_at`, which admission read
  but no DDL created. No manual D1 migration is needed: the worker applies both
  at startup.
- Tests run the grant and revoke SQL against a real SQLite (`rusqlite`,
  dev-only), and a tree-wide guard fails the build if any writer reintroduces a
  cohort-replacing upsert. Needs a kit-pin to reach the edge.

### ADR-2011 live; the forum UI's decisions now project — 2026-10-02

- **ADR-2011 is `live`.** New `nostr-bbs-governance-probe` (not published): the
  PRD-augmentation-conditions M4 probe suite. Eleven probes drive the live
  relay and auth API as a registered agent, never the owner, on a panel of
  their own, and write one receipt per probe. Run `20261002t132144z` passed
  11/11 against the deployed kit `49904f4`, including the stored effective tier
  (`high` over a declared `low`), the probe withheld from the projection and
  the tag index, `rationale_required` before storage, and the projection
  refusing a `system:` decider (receipt `projection-failed`). An earlier run
  that did not pass is kept. Receipts: `.claude/evidence/m4-2026-10-02/`.
- **Fixed: a 31403 from the forum UI never reached `broker_decisions`.** The
  relay correlated a response only by an `e` tag marked `request`, which no
  producer emits, so every UI decision came back `Uncorrelated` while the
  relay's OK said "accepted". It now falls back to the unmarked `e` tag; the
  projection still requires that id to be the case's own request
  (ADR-2010). Needs a kit-pin to reach the edge.
- The decision card adopts the relay's stored `broker_cases.effective_tier`
  where the case projection carries one (PRD FR3.2), so rules only the relay
  applies (the ADR-2013 ontology floor) reach the card.
- Found and recorded, not changed: the agent that raises dream-machine cases
  holds the admin flag, so it could decide its own case under ADR-2011's
  human test. Owner action, see ADR-2011's activation section.

### Changed — did:nostr parity model tracks nostrcg/did-nostr#145, 2026-10-01

- `nostr-bbs-core::did` now decodes Multikeys: `parse_multibase_schnorr`
  accepts both `fe70102…` and `fe70103…` and returns the same x-only key, as
  the reconciled spec requires of every verifier
  ([did-nostr#145](https://github.com/nostrcg/did-nostr/pull/145), closing
  [#144](https://github.com/nostrcg/did-nostr/issues/144)); the forum
  previously had no decoder of its own. `parse_multibase_sec1` returns the
  full point a document carries.
- New controller-published encoding: `render_did_document_published`,
  `format_multibase_public_key` and `format_multibase_sec1` take the full
  key and emit `0x03` for odd y. No forum route uses them yet — every
  `/.well-known/did/nostr/<hex>.json` route has only the identifier from D1,
  so it keeps emitting `0x02`, which is what the spec requires there.
- `NostrPubkey::from_public_key` / `to_even_public_key` convert between the
  identifier and points (an identifier denotes the `0x02` point). This agrees
  with `basePoint()` / `multikey()` in sidestr/spec PR #28; no key-arithmetic
  (tweak) API is added until that PR merges.
- Tests pin upstream `decode_even_parity` / `decode_odd_parity`
  (nostrcg/did-nostr@4ea80d8) and odd-y encode cases.
- Kit set moves to `1.0.0-beta.12` (core changed; config, mesh and
  rate-limit are version-only so the set stays coherent). `solid-pod-rs` pin
  moves to `=0.5.0-alpha.10`, which must be published first.

### Fixed — relay read cost no longer scales with delivered events, 2026-09-29

- The relay's Durable Object now memoises channel → zone, viewer cohorts and
  device-owner lookups for 60 s and decides zone membership from the viewer
  context it already holds, instead of two D1 queries per delivered event and
  three per REQ. The trust-ledger writes (`posts_read`, `last_active_at`,
  promotion check) are coalesced to one flush per pubkey per five minutes.
  On one instance the old shape consumed ~70% of D1's free-tier daily row
  reads with no humans present and exhausted it in one evening, after which
  the relay served nothing until midnight UTC. [ADR-2018](docs/adr/ADR-2018-relay-read-caches-and-activity-throttle.md).
- Operators: the relay restores subscriptions from DO storage after
  hibernation, so a client that re-sends its REQ every few seconds as a
  "keep-warm" is only spending D1; send WebSocket pings instead.

### Fixed — key grants and rotation use a fresh member roster, 2026-09-28

- **Admin › Encryption** re-reads the whitelist from the relay immediately
  before "Grant to members missing it" and "Rotate key". The panel previously
  used the roster loaded when the tab opened, so an admin tab left open across
  a cohort change could grant — or rotate — to a stale list, including handing
  the new epoch to an identity excluded since (seen in production: a key
  re-marked `agent` still received the rotated key). The buttons show busy
  while the roster refreshes and report if the refresh fails.

### Added — sealed-original history migration, 2026-09-27

- **Plaintext history in an encrypted zone can be sealed, keeping who wrote it.** Turning on zone
  encryption (ADR-2016) left older messages as plaintext in D1 and backups, and re-posting them as
  an admin would have forged their authorship. A *sealed original* (ADR-2017,
  `nostr_bbs_core::sealed`) is a zone-encrypted kind-42 from an admin with a
  `["sealed", <original id>, "1"]` tag whose ciphertext is the whole original signed event. A
  reader with the zone key opens it, checks six things — kind 42, the original's own signature,
  the id matches the tag, no nested `zk`, same channel, same `created_at` — and shows the original
  in place: same id, author, time and replies, so reactions and threads still attach. Anything that
  fails a check shows as undecryptable, never as partly trusted.
- **Relay.** A sealed kind-42 is exempt from the seven-day timestamp drift check, so it keeps the
  original's time, and is accepted only from an admin (`blocked: sealed originals are admin-only`)
  into a channel of an encrypted zone (`blocked: sealed originals belong to encrypted zones`); the
  existing zone-key ciphertext rule still applies. New `POST /api/admin/events/delete` (NIP-98
  admin, 1–200 ids, kind 42 only, audited as `events.delete`) removes rows **without** a kind-5:
  the forum client tombstones every kind-5 target, and those ids are the ones the envelopes
  restore.
- **Forum client and agentbox reader** substitute the opened original for the envelope; a
  placeholder shown before the key arrived turns into the original when it does, and a member's
  cached plaintext copy is deduplicated rather than shown twice. The retro BBS client shows the
  envelope as the encrypted placeholder, attributed to the migrating admin.
- **`nostr-bbs-zone-migrate`**, a new workspace crate and CLI: `plan` (dry run), `seal` (publish,
  read back, open, compare byte-for-byte), `verify`, `purge --yes` (only once every entry is
  verified) and `status`, over a resumable state file. The key comes only from
  `NOSTR_BBS_MIGRATE_KEY`, zone keys from a key file or the admin's own grants, and the
  channel-to-zone map only from an explicit file. Runbook:
  `docs/security/encrypted-zone-history-migration.md`. Pre-purge backups, members' caches and any
  search-index embeddings of zone messages are not touched; rotate the zone keys after the run.

### Fixed — zone-key grant record and resumed PWAs, 2026-09-27

- **Admin > Encryption no longer shows members who got the key as missing.** Relay acks for a
  batch of grants arrive together, and each was recorded with its own IndexedDB read → add one →
  write, so concurrent records overwrote each other and a random subset of accepted grants was
  never recorded; "Grant to members missing it" then kept offering them. The record is now an
  in-memory set that persists by rewriting the whole set until storage matches
  (`zone_crypto::grant_ledger`, ADR-2016), with a test that reproduces the old loss.
- **An installed app picks up a new deploy when it comes back to the foreground.** Phones resume a
  PWA rather than relaunch it, so neither the network-first page load nor the load-time
  `registration.update()` ran and a member could keep an old build for days. The client now calls
  `registration.update()` on `visibilitychange` (at most once a minute); a new deploy's worker then
  takes over and the existing `controllerchange` handler reloads the page once.

### Added — wallet spends signed in the browser extension, 2026-09-24

- **Members signed in with an extension can send and tip without pasting a key.** When the
  extension offers `window.nostr.sidestr.signTransaction` (sidestr spec
  `proposals/browser-signer.md`; Podkey is the reference signer), the wallet builds the spend
  unsigned, the extension shows it and asks the member, and the forum takes the answer back only
  if it is the same transaction with every input validly signed (ADR-2015 D8, sidestr-wallet
  0.4.1). The review step and the tip popover say where to confirm. The nsec unlock is now only
  the fallback for extensions without the method.
- **Transaction events come from a throwaway key** on every path (SPEC 11: the transaction
  authorises itself), so a member is asked once, for the spend.

### Fixed — forum member feedback, 2026-09-22

- **Text search finds a member's own post.** *"I did a post called Glastonbury.
  Searched for it and couldn't find it."* The 2026-09-15 search fix made the
  vector index *returnable*, but the index is only ever fed by the posting
  client's `/ingest` call, and `/ingest` is admin-gated (`search-worker/src/auth.rs`).
  For every non-admin member that call 403s silently (`let _ =`), so their posts
  never reach the index — the live index held 12 vectors, all from admins — and
  *both* search modes in the overlay queried that index. Message search now goes
  to the relay first, as a NIP-50 `search` REQ on kind-42 (`Filter.search` in
  `relay.rs`; the relay-worker has matched `content` case-insensitively since
  `a754468`), which holds every post regardless of who wrote it. The vector
  worker remains the semantic layer: consulted in semantic mode, or when the
  relay returns nothing, with hits the relay already returned de-duplicated by
  event id. Verified read-only against the live relay: the three Glastonbury
  posts come back on `{"kinds":[42],"search":"Glastonbury"}`.
- **Who reacted.** *"Long press to see a list of who left what emoji response."*
  A reaction pill now opens a small popover naming its reactors (profile-cache
  display name, else a shortened pubkey; the viewer as "You"): long press on
  touch, settled hover on a hover-capable pointer, and a visually-hidden "who"
  button after each pill for the keyboard (Enter/Space; Escape closes). Tap
  still toggles the reaction; a long press that opened the popover swallows the
  click that follows it on some browsers. `ReactionStore::reactors_for` exposes
  the attribution the store already held.

### Fixed — forum member feedback, September 2026

- **Search can return a result at all, and is reachable on a phone.** The client
  ingested every message with `public: false` hardcoded, and the worker
  fail-closes on that flag — so every vector ever indexed was filtered out of
  every response and `/search` could only ever return `[]`. `public` is now
  derived from the owning zone's read policy (`required_cohorts.is_empty()`),
  failing closed for any zone that cannot be resolved, because `/search` is
  unauthenticated and gated content must not become searchable. The worker's
  fail-closed default is kept, and `/ingest` now rejects an all-private batch
  rather than silently writing unreachable vectors. Alongside that: results were
  truncated to `k` *before* the visibility filter ran (now over-fetch then
  filter); `search_client.rs` defaulted its API base to `search.example.com`, an
  unresolvable reserved domain, and disagreed with `global_search.rs` (now one
  runtime-resolved base, with `SETUP.md`'s documented variable name reconciled
  with the code's); both clients sent `limit` where the worker reads `k`, locked
  in by a test asserting the wrong field; and a whitespace-only query produced
  an all-zero embedding that matched the entire index at score 0. Finally,
  mobile had **no** reachable search entry point — the nav button is
  desktop-only, the hamburger item is behind an auth gate, the bottom nav has
  none and Ctrl/Cmd+K does not exist on touch — so a search button now sits
  beside the hamburger, outside any auth gate.

- **A reply addressed to you now reaches you, and cannot be silenced forever.**
  Two defects, neither of them the obvious one (replies *do* carry the parent
  author's p-tag). First, unread is gated on a *per-channel* read position that
  render-time effects stamp to the channel's newest message — opening a
  section's topic-title list marked every reply in every topic of that section
  read, having shown the reader nothing but titles. A post that p-tags you now
  bypasses that gate: being addressed by name and "this channel is marked read"
  are different claims. Second, the producer wrote the event id into the
  *persisted* dedup set **before** testing notifiability, so anything evaluated
  during a transient bad state was burned in and could never notify again, on
  any future reload. Verdicts are now classified by durability, and only
  irreversible ones are recorded. Editing a reply also no longer drops the topic
  author's routing p-tag.

- **@-mentions render as links in posts.** The composer, the p-tag emission and
  the NIP-27 renderer were all already present — but `PostBody` passed the post
  text to `MentionText` *without its tags*, and tags are how a typed `@handle`
  resolves to a pubkey. A mention of anyone not already cached in the session
  degraded to plain grey text, which from a reader's seat is indistinguishable
  from mentions not working.

### Added — forum member feedback, September 2026

- **Your own reaction emoji.** The picker's set was a compile-time const of
  eight. A per-user list now persists to localStorage (capped, validated by
  length and shape rather than by an emoji whitelist, so flags, ZWJ sequences
  and skin-tone modifiers survive), with an add box and a per-entry remove
  control in the picker.
- **A conventional add-reaction affordance.** The literal `"+"` is replaced by
  Slack's smiley-with-plus icon, with a tooltip and proper ARIA. It stays
  permanently visible at low opacity rather than fading in on hover — a
  hover-only affordance is unreachable on touch, which is the trap the original
  was already close to.

- **The mobile compose bar no longer sits under the bottom nav, and threads are
  ~30% tighter.** The chat and DM columns sized themselves `100vh` minus the
  header only, reserving nothing for the *fixed* bottom nav, so the composer and
  the tail of the message list were covered by it. Ancestor padding could not
  compensate — the column's height is absolute, not content-driven, which is why
  the compensation *looked* present. A published `--forum-mobile-nav-h` token
  re-derives those heights from `100dvh` minus header, nav and safe-area inset;
  the notification drawer had the same defect and the same fix. Alongside it, a
  measured density pass below 639px on card padding, reply-stack gaps, meta
  gutters and composer margins, and nested-reply indentation reduced from 30px
  to 20px while keeping the left rule as the nesting signal. No tap target
  shrinks: the 32px send button gains a 44px hit expander.

- **DM history is viewable again, and senders keep their own copy.** Four
  independent defects, all of which had to be fixed for a conversation to load:
  - Gift-wrap (kind-1059) filters constrained `authors`. A wrap is signed by a
    throwaway key *by design*, so `authors: [anyone_real]` matched zero rows at
    the relay and `load_conversation_messages` — the only history source for
    `/dm/:pubkey` — returned nothing, for both parties, always. Gift-wrap
    filters are now keyed on `#p` alone and the conversation is selected
    client-side after unwrapping (a wrap exposes no relay-visible hint of which
    conversation it belongs to; that is the point of it).
  - Kinds 4 and 1059 shared a filter. The relay's DM privacy gate rewrites `#p`
    on any filter mentioning 1059, which clobbered the legacy kind-4 half and
    destroyed outbound kind-4 history as collateral damage. They are now
    separate filters.
  - Sending published only one wrap. NIP-17 requires two — one sealed to the
    recipient, one to yourself — because a single wrap is *write-only for its
    author*: encrypted to the recipient's key, authored by a throwaway key, so
    the sender can neither decrypt nor find it. The optimistic bubble was the
    only copy and died with the page. `gift_wrap_pair_with_signer` seals one
    rumor twice so both sides reconstruct an identical message, while the two
    wraps stay unlinkable on the wire.
  - Kind-4 DMs were decrypted with NIP-44. Kind 4 is NIP-04 (AES-256-CBC), so
    every legacy DM failed and was dropped with a console warning. Fixed at the
    call site *and* in the NIP-07 bridge, which had hard-wired `nip04_decrypt`
    to `window.nostr.nip44`.

  The rendered message list is now scoped to the open conversation: the inbound
  subscription is necessarily inbox-wide, so an unscoped view rendered a third
  party's DM inside whatever thread happened to be open.

- **The installed PWA has its own icon.** `manifest.webmanifest` pointed at
  `/community/bbs/icons/*` — the *retro BBS client's* black terminal mark — so
  the installed forum was indistinguishable from the installed BBS, and from
  every other dark tile on a home screen. It also 404'd outright on a deploy
  without the `bbs/` sub-app. The forum now ships its own set generated from an
  SVG source of record (`scripts/gen-pwa-icons.sh`, `--check` proves the
  committed rasters match): a dark diamond with an amber tick on an amber field,
  at 192/512 plus maskable variants sized for Android's adaptive-icon safe zone.
  `index.html` gains the `apple-touch-icon` it never had, without which iOS
  screenshots the page for the home-screen tile.


## [1.0.0-beta.14] — 2026-10-05

- Kit crates `nostr-bbs-core`, `-config`, `-mesh`, `-rate-limit` republished with the changes since beta.13: sealed rumors carry their NIP-01 `id` (both the key and signer seal paths), `CalendarEventSpec::extra_tags`, and the `[poker]` config with its per-chain `citizens` map. beta.13 is yanked: its seal drops the rumor id, so cross-implementation readers discard kit-originated DMs.

## [1.0.0-beta.13] — 2026-10-03

- Kit crates `nostr-bbs-core`, `-config`, `-mesh`, `-rate-limit` republished against solid-pod-rs `=0.5.0-alpha.12` (beta.12 pinned `=0.5.0-alpha.10`). Downstream workspaces that also pin solid-pod-rs alpha.12 — the VisionClaw host — can now depend on a published kit instead of a git patch. No API change in the kit crates.

## [1.0.0-beta.11] — 2026-09-14

Augmentation-conditions release: `nostr-bbs-core` and `nostr-bbs-mesh` move to
`1.0.0-beta.11`. The human–agent escalation boundary stops being the requesting
agent's own opinion of its work, the receipt ladder extends past projection to
whether the approved act actually happened, and the humans doing the reviewing
become measurable. Implements PRD-augmentation-conditions FR3, FR4, FR6 and FR7.2
against the six conditions of arXiv 2609.12482. **Not published and not deployed.**

### Forum client — the decision surface (PRD *Augmentation Conditions* FR2, FR4, FR6)

- **The proposed change is now on the decision card.** `ActionRow` renders
  `ActionRequest.fields` pretty-printed, in full and untruncated in a scrolling
  pane, `context_url` as a link, and the agent's own `reasoning` verbatim. The
  agent's declared tier, its confidence, the effective tier and the merged
  task-property triple render **below** the reviewer's controls, so the reviewer
  meets the proposal before they meet the agent's framing of it. The section order
  is data (`governance_view::card_sections`) and the ordering rule is a test.
- **The rationale is the human's.** A textarea collects it; for an effective tier of
  `high` or `critical` every control — Approve, Reject, Amend, Delegate — stays
  disabled until the trimmed text reaches 20 characters, and the published 31403
  `reasoning` is the typed text byte-for-byte, untrimmed. On `low`/`medium` a
  rationale is optional and an empty one publishes an empty `reasoning`. The
  fabricated `"Human {action} via governance UI"` template is **removed**, and a
  test asserts it has not grown back in any source that builds a 31403.
- **Suppression reads the effective tier, never `risk_tier`.** The client computes
  the ADR-2011 boundary with the same pure `nostr-bbs-core` functions the relay
  uses, resolving each request's panel by the same order, so both sides agree. An
  operator's `irreversible`/`critical`/`opaque` declaration now overrides an agent
  that tiered its own work `low`.
- **Calibration samples are shown, marked subtly.** A deterministically-sampled
  otherwise-suppressible case renders with a small "calibration" marker rather than
  being hidden (FR6.3).
- **Probes stay blind.** A `probe` tag on an undecided 31402 is never rendered
  anywhere; it may show in the chain once a 31403 exists. Tested against a fixture
  event carrying the tag, which is how it arrives over REQ — the relay cannot strip
  it without invalidating the signature.
- **Delegation (FR6.2).** An admin can publish `Delegate { to }` from the card with
  a validated 64-hex target; the delegatee — who is not an admin — then sees that
  one case as decidable and every other case read-only. The chain names the
  delegatee and keeps the delegating admin attributable. A delegation superseded by
  a later one withdraws the first delegatee's authority.
- **Ageing and receipts (FR4.1, FR4.3).** Every pending card shows its age from
  `created_at`, an `overdue` badge past the panel's `max_pending_hours`, and the
  relay's authoritative `escalated-on-age` badge where receipts are readable. The
  decision chain shows each decision's receipt stage through the application
  stages — `consumer-received`, `applied`, `not-applied`, `applied-manually` —
  with `escalated-on-age` and `expired` kept as side receipts that never become a
  stage. The pending list now sorts **oldest first**.
- **Calibration is relay-authoritative on the client.** Selection is HMAC'd
  under a relay-held secret (an agent chooses its own `d` tag, so unkeyed
  selection was grindable), so the client reads
  `broker_cases.calibration_sample` from `GET /api/governance/cases` —
  member-readable NIP-98, as FR6.3 requires — instead of computing it. A case
  the relay has said nothing about is not a sample.
- **NIP-33 replaceability enforced on ingest.** Kinds 31400-31405 are
  parameterized-replaceable, and the client did not enforce newest-`created_at`
  wins per `(pubkey, d)`. An agent could **replay its own earlier 31400** to roll
  the operator's task-property declaration back to a looser one — ADR-2011's
  boundary defeated by a replayed envelope rather than a forged one — and a
  republished 31402 accumulated beside its earlier version instead of replacing
  it, so one case showed twice and an agent's second, lower tier sat alongside
  its first. `supersedes_held` now gates panels, panel state, requests and
  retirement, with NIP-01's lowest-event-id tie-break so two clients never render
  different versions of one case.
- **Probe blinding in `event_tags` actually fires now.** The blinding was a
  second trigger watching `event_tags`, but `event_tags` is written only from
  inside another trigger, and SQLite runs trigger-inside-trigger only under
  `PRAGMA recursive_triggers = ON` — off by default and set nowhere here. The
  control read as enforcement and was inert, leaving seeded probes enumerable by
  a `{"#probe": [...]}` subscription. Filtering moved into the tag-writing
  trigger itself, where no recursion is involved; the watcher is kept for any
  other writer; and the one-time purge of already-indexed probe rows is now
  mirrored into `ensure_schema`, which it never was.
- **Agent registration canonicalises pubkey case.** `handle_register_agent` wrote
  `body.pubkey` verbatim while `is_registered_agent` looks up with
  `lower(pubkey)`, so an agent registered with uppercase hex was "registered" and
  then never matched — its governance events refused. The same stale-identity
  class this release fixed for `broker_roles`, left behind in its sibling path.
- **Fixed under the security gate, in the client's governance path.** Stored XSS
  through an unvalidated `ActionRequest.context_url` bound into an `href` — the
  governance subscription carries no `authors` filter, so that field is
  attacker-controlled; now scheme-validated at ingest *and* at render, with
  control-character-bearing values rejected outright. Panels and panel states
  are keyed by their NIP-33 address rather than by `d` tag alone, so one
  registered agent can no longer replace another operator's panel — which since
  ADR-2011 would have **lowered that operator's escalation boundary** — and a
  31405 can only retire its author's own panel. A card's decision chain is
  scoped to the decisions bound to that request's event id, so a 31403 with a
  colliding `d` tag can no longer make a case read as decided (revealing its
  probe) or offer a stranger the controls. `shorten_pubkey` and the chain's
  identifier shortening slice by character, not byte: the old byte-slice
  panicked on multi-byte input, and a panic in WASM blanks the whole client.
- Known limits recorded in ADR-2011's implementation notes: the receipts read is
  admin-only, so members and delegated reviewers see the chain without stages
  (never rendered as "not applied"); receipts are fetched per case, not subscribed;
  and the client publishes no 31400, so the task-property triple is documented for
  panel publishers in `README.md` rather than prompted for in a form that does not
  exist.

### Added

- **Task-property triple (core).** `TaskProperties {verifiability, reversibility,
  stakes}` on 31400 panels and 31402 requests as `tp-*` tags, with a
  tightening-only `merge` and a pure, total `effective_tier()`
  ([ADR-2011](docs/adr/ADR-2011-operator-task-properties-set-the-escalation-boundary.md)).
  `irreversible`/`critical` floors a case at `high`; `opaque` floors it at
  `medium` and is never member-suppressed; an unlabelled request folds to the
  relay's advertised `ESCALATION_DEFAULT_TIER`, making the NIP-11 advertisement
  load-bearing for the first time.
- **Panel policy (core).** `calibration-sample-rate` (default `0.1`),
  `max-pending-hours` (default `72`) and `probe-agent` tags, plus
  `is_calibration_sample()`, which selects on
  `HMAC-SHA256(CALIBRATION_SELECTION_KEY, request_id)` — deterministic, node-
  independent, and never keyed on the wall clock. **The HMAC key is not
  decoration:** the request id is the 31402's `d` tag, chosen freely by the
  requesting agent, so an unkeyed hash against a published rate would let an
  agent grind `d` tags until it found one sampling never selects. Set the key
  with `wrangler secret put CALIBRATION_SELECTION_KEY`; unset, the relay still
  samples and warns on every projection.
- **Application receipt stages (core).** `ReceiptStage` moves from the relay into
  core and gains `consumer-received`, `applied`, `not-applied`,
  `applied-manually`, and the `escalated-on-age` / `expired` side receipts, with
  `can_advance_stage()` enforcing monotonicity.
- **Effective tier on cases (relay-worker).** Migration `0006` adds the effective
  and declared tiers, the merged triple, the calibration mark, the probe digest
  and the ageing deadline to `broker_cases`, plus `case_side_receipts`,
  `case_delegations` and application-receipt provenance columns. The tier is
  computed once, at 31402 projection time.
- **Scoped delegation (relay-worker).** A `reviewer`-role pubkey may decide
  exactly the cases an admin has `Delegate`d to it; the delegating admin stays
  attributable on the row.
- **Escalation on age (relay-worker).** A cron emits one `escalated-on-age`
  receipt per case past its panel's `max_pending_hours`, idempotent by primary
  key rather than by remembering.
- **`POST /api/governance/receipts/{response_event_id}/application`
  (auth-worker).** NIP-98. The mutation owner reports what became of a decision;
  a registered agent may report on its own case, `applied-manually` is admin-only
  and requires a case already decided `Approve`. A stage regression is `409`.
- **`GET /api/governance/reviewers` (auth-worker).** Admin NIP-98. Per-reviewer
  decisions, median and p90 time-to-decision, override rate, superseded count and
  the calibration/probe columns.

### Changed

- **`broker_cases` REST responses** now expose the effective tier, the declared
  tier and the triple, and route through `case_json()`, which withholds the probe
  digest from any undecided case.
- **A high or critical case is resolved only by a human 31403**: a response whose
  `decided_by` names a `system:` actor is refused.
- **`probe` tags are kept out of `event_tags`**, so no client can enumerate seeded
  probes by subscription.

### Fixed

- **Cross-tenant receipt reporting (auth-worker).** Any active registered agent
  could advance any receipt, and so mark another agent's applied mutation
  `not-applied`. A non-admin caller must now be the case's `created_by`.
- **Silent revocation (auth-worker).** `handle_revoke_agent` and
  `handle_revoke_role` validated nothing, never read `changes()`, and reported
  success for a pubkey that matched no row — leaving a live credential or role
  behind. Both now normalise pubkey casing and return `404` when nothing was
  revoked. With FR6.2 making `reviewer` privilege-granting, this stopped being
  cosmetic.
- **Pubkey case handling** in the agent registry, broker roles and case
  delegations: hex is case-insensitive, so the same key could present as two
  principals.

#### Relay read-authorisation (security, pre-existing)

Both found by `deepsec-gate --diff` while scanning this change's blast radius.
Neither was introduced here; both are fixed here because the gate blocked on
them.

- **REQ subscriptions were stored before they were authorised, and stored raw.**
  `handle_req` inserted the client's un-gated filter into the session and
  persisted it *before* `protected_read_blocked` and `gate_kind_1059_filters`
  ran, keeping the gated filters in a shadowed local used only for the immediate
  query. A subscription refused with `CLOSED` stayed in the session, and
  `broadcast_event` matched every later event against the raw filter: the
  historical read was refused and the live stream was delivered anyway. Both
  gates now run before the insert, and the gated, `#p`-rewritten filter is what
  is stored.
- **A `kinds`-absent filter bypassed the protected-read gates entirely.** Both
  gates decide from the kinds a filter *names*; a filter omitting `kinds` matches
  every kind while naming none, so `REQ ["sub", {}]` returned sealed DMs,
  encrypted DMs and moderation events to an anonymous socket. `authorize_event`
  — which already guards the historical, COUNT and broadcast paths — now applies
  `nip42::protected_read_permitted` per event. Correspondence (4/13/14/1059)
  requires an authenticated author or `p`-tagged recipient and is
  mode-independent; admin is not an exemption. Moderation kinds (30910-30916)
  require only authentication, and only in `nip42` mode, so legacy `Allowlist`
  deployments keep their current read behaviour.

### Known limitations

- **Probe blindness is partial.** The `probe` tag is absent from the tag index and
  from every D1 projection of an undecided case, but remains on the raw signed
  31402 served over REQ: stripping it would invalidate the signature both clients
  verify strictly, and the probe would vanish rather than render blind. Tracked as
  ADR-2011's `review_trigger`.


## [1.0.0-beta.10] — 2026-09-06

Governance-receipts and identity release; every kit crate moves to
`1.0.0-beta.10`. The relay gains a durable receipt for every governance
event it accepts, the client gains bootstrap, freshness and reconcile paths,
and identity subkeys carry published test vectors. Registry crates
superseded by this release are yanked once the dreamlab deployment pins it.

### Added

- **Governance receipts (relay-worker).** Every accepted kind-3140x event is
  recorded in a new `governance_receipts` D1 table (`migrations/0005`) with
  its stage, projection outcome and replay count; the schema is applied
  idempotently by the worker at startup, so no manual `d1 migrations apply`
  is needed. Receipts migrate existing decisions forward (`486ec5a`).
- **Feature gate (core).** Operators enable forum features per deployment
  through a typed gate rather than ad-hoc config reads (`486ec5a`).
- **Identity subkey vectors (core).** Published derivation vectors for
  `derive_subkey`, pinned in `tests/identity_subkey_vectors.rs` (`486ec5a`).
- **Client bootstrap, freshness and reconcile (forum-client).** The client
  bootstraps from the relay's disclosure endpoint, tracks freshness per
  channel and reconciles local read positions against the relay (`486ec5a`).
- **Trust sweep (relay-worker).** A periodic sweep retires stale trust rows
  (`486ec5a`).
- **Indexed tag lookups (relay-worker).** A trigger-maintained `event_tags`
  table replaces JSON scans, the D1 free-tier fix the dreamlab deployment has
  pinned since 2026-08-25 (`a754468`).
- **`bench_keys` benchmark** (`f18b471`).

### Changed

- **bbs-client mobile refit T2**: wrapping post cards, button menu, legible
  images (`2730b7a`).
- **forum-client**: "Mark all read" and "Clear" stamp per-channel read
  positions (`93dcf05`).

### Fixed

- rustfmt applied across the beta.10 landing; the receipts projection row
  type is named (`FakeReceiptRow`); rustdoc links resolve through public
  re-exports (`7b2a126`).

### Documentation

- ADR corpus consolidated into a living ground truth with a thin ledger and
  the operative decision pack (`7795af5`, `6da33a7`); the beta.10 ADR pack
  lands with `486ec5a`.

## [1.0.0-beta.9] — 2026-08-20

Feature-parity and security-hardening release; every kit crate moves to
`1.0.0-beta.9`. The `nostr` dependency is pinned to an exact patch and the
`nostr-bbs-core` crypto shims track the current upstream error surface.

### Added

- **Owner-control ACL invariant (pod-worker).** Raw JSON-LD ACL `PUT`s now go
  through `preserves_owner_control`, guaranteeing the owner's `acl:Control`
  grant survives a caller-supplied ACL document (owner cannot be locked out of
  their own pod).
- **`futures-util`** added to the workspace dependency set.
- Security-audit tooling and records: `scripts/security-audit.sh`,
  `scripts/validate-forum-config.sh`, a `validate-forum-config` config binary,
  `docs/audit/2026-08-20-*`, and `docs/security/advisory-exceptions.md`.

### Changed

- **Pin `nostr` `0.44` → `0.44.7`** (exact patch) with the
  `nip04`/`nip44`/`nip59`/`nip98` features. The `nostr-bbs-core` crypto modules
  delegate to the rust-nostr NIP implementations.
- **NIP-98 canonical URL is now exact (auth-worker).** `canonical_url` returns
  the full request URL verbatim (query string preserved) when handed one,
  falling back to `origin + path` only for a bare origin; the request handler
  threads `url.to_string()` directly and the `request_origin` helper is removed.
  This makes NIP-98 verification of query-bearing admin routes
  (`?limit=…&before=…`) sign against the exact URL the client signed.
- Workspace-wide `rustfmt` normalisation.

### Fixed

- **nip44:** upstream `MessageTooLong` / `ErrorV2::MessageTooLong` now map to
  the kit's `Nip44Error::PlaintextTooLong` instead of a generic payload error.

### Removed

- **pod-worker: `pod_git_anchor.rs`.** Native Git anchoring is intentionally not
  implemented in the Worker crate; the dead module (and its 654 lines) is gone.

## [1.0.0-beta.8] — 2026-07-26

Hotfix release on top of `beta.7`, published the same day: moving off the
yanked `nostr 0.44.x` range surfaced two compile breaks in the published
crates. `beta.7` is yanked on crates.io (it only builds against yanked
`nostr` versions); consumers should move straight to `beta.8`.

### Fixed

- **`nostr` 0.44.2 → 0.44.6** — the entire `0.44.0–0.44.4` range is yanked
  on crates.io; the kit's lockfile was on `0.44.2`, and the freshly
  published `beta.7` crates could not compile in a downstream fresh resolve
  (which selects `0.44.6`). The two upstream error enums gained variants:
  `nip04::Error::InvalidIVLen` now maps into the kit's
  `Nip04Error::UpstreamCryptoError` (the kit's own wire pre-check already
  reports `InvalidIvLength(n)` with the real length before delegating), and
  `nip44::v2::ErrorV2::PayloadTooShort` maps to
  `Nip44Error::InvalidPayload("payload too short")`. Full workspace green
  on `0.44.6`.

## [1.0.0-beta.7] — 2026-07-26

Workspace release: every kit crate moves to `1.0.0-beta.7`; the six library
crates (`nostr-bbs-core`, `-config`, `-mesh`, `-rate-limit`, `-ascii`,
`-setup-skill`) are published to crates.io. Restores the registry == git-HEAD
invariant after the solid-pod-rs pin advanced on `main`.

### Changed

- **Adopt solid-pod-rs `0.5.0-alpha.7` — did:nostr CG spec 0.1.1** (pin
  `=0.5.0-alpha.4` → `=0.5.0-alpha.7`). DID documents now carry the
  three-context `@context` (`[did/v1, cid/v1, nostr/context]`, DID Core
  first as DID Core requires). Production rendering fully delegates to
  upstream; the tier1 tests, the did-doc-conformance fixture's positive
  vectors, and the context docstrings move to the three-context shape in
  lockstep. Both context forms expand identically under JSON-LD, so peers
  parsing (rather than byte-comparing) documents are unaffected.

## [1.0.0-beta.6] — 2026-07-19

Workspace release: every kit crate moves to `1.0.0-beta.6`; the four library
crates (`nostr-bbs-core`, `-config`, `-mesh`, `-rate-limit`) are published to
crates.io so consumers can pivot off the git-SHA pin.

### Security & hardening (full-stack audit remediation, two passes)

- **Device-key proof-of-possession** (auth-worker): device registration now
  requires a device-key-signed proof (kind-27236 committing to owner + short
  expiry, verified via the canonical Schnorr path) and rejects binding a key
  that is already a known principal — closing a latent silent admin-lockout /
  identity-hijack primitive.
- **NIP-42 AUTH across Durable Object hibernation** (relay): the per-session
  challenge is persisted to DO storage and restored on `recover_session`
  (previously a fresh challenge was minted that the client never saw, breaking
  AUTH permanently across the hibernation boundary).
- **Relay moderation/access**: ban gate widened from kinds 1/42 to all
  user-content kinds; new channels no longer default write-locked to admins;
  admin-status cache TTL cut 5 min → 30 s; `recover_session` no longer holds a
  `RefMut` across `.await`.
- **Publish hygiene**: the crate-wide `#![allow(dead_code)]` is removed from
  the worker crates and scoped to the wasm entry points, and the genuinely
  orphaned code it masked is deleted — so the published crates ship with the
  compiler's dead-code guard intact.
- **Client cleanup discipline**: a systemic `on_cleanup` sweep fixes leaked
  document listeners / timers / observers (modal keydown + scroll-lock,
  message-input draft/mention timers, link-preview observer, global-search
  debounce, offline-banner listeners, admin auto-dismiss) that fired against
  disposed reactive scopes after unmount.
- `solid-pod-rs` pinned exact (`=0.5.0-alpha.4`) so the crates.io pivot cannot
  silently forward-drift.

(Related `solid-pod-rs` criticals — an unverified deposit oracle and an SSRF
cluster — are fixed in that repository, not this kit.)


### Added

- **Zone URL slugs** (operator issue #45). Zones may carry a `slug` in
  operator config (validated: lowercase kebab, unique, no collision with
  another zone's id) — the URL segment decouples from the immutable zone id,
  so operators can rename addresses without orphaning channels. Short
  top-level routes (`/<zone>`, `/<zone>/<section>`, `/<zone>/<section>/<topic>`)
  alias the `/forums/*` tree (which keeps working for old links); pages
  resolve the param as slug-or-id, and every zone link now emits the short
  slug form (tiles, cards, breadcrumb targets, zone-first forwarding,
  mobile nav, home CTA).

### Fixed

- **Residual brand-amber accents on zone surfaces** (operator issue #43
  follow-up). Hover states (index card glow, section-card borders,
  breadcrumb links), "N new"/unread chips, message-count chips, New Topic
  affordances, form focus rings and spinners now follow `--zone-accent`
  via CSS custom-property utilities with a brand-amber fallback — a no-op
  outside zone scopes, so non-zone surfaces keep the site brand colour.

- **Admin new-joiner alerts.** A notification producer polls the whitelist
  (NIP-98, admin-gated) while an admin is signed in and raises a JoinRequest
  bell notification for each member holding no zone-gating cohort — i.e.
  joiners awaiting a zone grant when no `auto_approve` zone is configured.
  Alerts link to the admin panel, dedupe via a persisted seen-set, exclude
  agents/admins, and collapse bursts (>5 unseen) into one summary. Pairs
  with removing `auto_approve` from operator config: new joiners then get
  the public zone only, see other zones as locked tiles, and admins are
  alerted to grant access.

- **Post deletion — own posts for everyone, any post for admins** (operator
  issue #44 follow-up). NIP-09 kind-5 deletion end-to-end: the relay's
  `process_deletion` now honours the privilege its EVENT gate already
  admitted (admin/TL3+ may delete others' events — previously the SQL's
  author constraint made that a silent no-op; without the privilege the
  constraint remains, so a gate regression cannot widen deletion). The
  forum client subscribes to kind-5, folds deletions arrival-order
  independently via a tombstone set (a deletion seen before its target
  still suppresses it), and gains quiet author-or-admin trash affordances
  with confirm dialogs on thread roots (warns the whole topic disappears),
  replies, and chat bubbles, with optimistic removal on relay OK.

- **Straight-to-forums root + About page** (operator issue #42). `/` now
  redirects authenticated members to `/forums` (holding on the loading
  spinner until the session resolves, so neither branch flashes); the
  logged-out landing is unchanged at `/` and is always reachable at the new
  `/about` route. The header's zone-first "Forums" nav item is removed (the
  brand wordmark is the forums link) and a low-key "About" item joins the
  desktop and mobile navs.
- **Admin channel rename/describe via kind-41** (operator issue #44). The
  channel store now subscribes to kinds 40+41 and folds JSON
  `{name, about, picture}` metadata updates into channel state — last-write-
  wins by a metadata timestamp floored at the kind-40 `created_at`,
  pin/unpin kind-41s (empty content) ignored, 41-before-40 buffered.
  Admin-only pencil on section cards opens a shared-Modal edit dialog
  (name ≤80, about ≤280) publishing `["e", cid, "", "root"]` +
  `["section", …]`-tagged kind-41s; the relay's existing TL2-own/TL3-any
  gate is unchanged. Forum-index cards for single-channel sections now show
  the live channel name/description instead of a stale hardcoded map.

### Fixed

- **Forums index ignored configured zone colours** (operator issue #43). The
  index had a local zone-id-hash → arbitrary-Tailwind-palette picker, so
  tiles never reflected `[[zones]] accent_hex`. Zone accents are now
  resolved config-first (`resolved_accent_hex`) and drive the tile border,
  gradient wash, 4px accent edge stripe, heading colour, empty-zone CTA and
  every category card via inline `hex_rgba` styles — one colour per zone,
  index through drill-down, with the zone name text always present so
  colour is never the only signal.

## [1.0.0-beta.5] — 2026-07-18

Workspace release: every crate changed since its last version stamp moves to
`1.0.0-beta.5` (ascii, auth-worker, bbs-client, config, core, forum-client,
mesh, pod-worker, preview-worker, relay-worker); `rate-limit`,
`search-worker`, `setup-skill` and `upstream-canary` are unchanged and keep
their prior versions.

### Added

- **Zone-bound one-shot BBS PWA (ADR-109).** A single-locked-zone member can
  install their zone as a mobile app: a gated "Install mobile app" Settings
  section (forum-client) takes explicit consent with a lost-phone warning and
  bakes the key on-device (non-extractable AES-256-GCM wrap in IndexedDB +
  BootProfile); the BBS ships a manifest + maskable icons + a network-first
  service worker, boots one-shot via `?pwa=1` pinned to the bound zone, and
  handles iOS home-screen storage isolation with a one-time first-launch
  rebind. Shared contract in `nostr-bbs-core::boot_profile`; feature is gated
  on `window.__ENV__.BBS_PWA_ENABLED` (default off). Design trio:
  `docs/prd/prd-zone-bound-bbs-pwa.md`,
  `docs/archive/adr/ADR-109-zone-bound-bbs-pwa-install.md`,
  `docs/ddd/ddd-zone-bound-bbs-pwa.md`.
- **Quote-and-append topic replies** (forum-client). Every post in a topic
  carries a "Reply" that quotes that message and appends the reply at the
  bottom (flat, chronological, never nested); the card shows an inline quote
  and the quoted author is p-tagged. Threading stays correct by structure:
  the NIP-10 `reply` marker always targets the topic root, the quoted sibling
  rides a separate `quote` marker.
- **Per-zone auto-approval** (auth-worker + relay-worker + config). Zones gain
  an `auto_approve` flag; new joiners are additively granted an auto-approved
  zone's `required_cohorts` at username-claim time.

### Fixed

- **Avatar survives login** (forum-client): the auto-whitelist kind-0
  republish now consults the relay's existing profile and merges, instead of
  clobbering `picture`/`about`/`birthday` on every reconnect.
- **Media serves with its real MIME** (forum-client + pod-worker): uploads
  send the blob's type (extension fallback), and the pod-worker recovers
  `image/*` from the path for legacy `application/octet-stream` objects — so
  images render in `<img>` (nosniff) and reach the BBS ASCII transform.
- **Posted images no longer print their pod URL** (forum-client): embedded
  media URLs are stripped from the visible body; the embed carries a
  hover-revealed "open full" affordance instead.
- **BBS resolves author nyms** (bbs-client): board threads, chat, topic list,
  snippets and DM rows resolve kind-0 display names instead of raw truncated
  pubkeys.
- **Forum→BBS sash navigates** (forum-client): `rel="external"` + an explicit
  hard navigation so the Leptos router no longer intercepts the click into a
  404.
- **Photo upload 403** (forum-client): pod provisioning uses
  `POST /pods/{pubkey}/.provision` and the upload self-heals (provision +
  retry) on 403/404.
- **One-deep channel replies** (forum-client): a channel message that is
  itself a reply no longer offers a Reply affordance.
- **New-joiner signup race** (forum-client): kind-0 publish retries until the
  whitelist claim lands, and zone access refreshes after the claim; the forum
  service worker no longer intercepts `<base>/bbs/` navigations.


Soak-test fix sprint (2026-07-16) — 16 issues surfaced by a 10-persona browser
soak of `nostr-bbs-forum-client`; see the operator overlay's
`docs/sprint/soak-test-2026-07-16.md`. All changes are confined to
`nostr-bbs-forum-client`. Issue numbers below follow the in-code `#N` references.

### Fixed

- **Breadcrumb separators** unified to a styled `›` (was a bare `/`) across the
  Settings, Events, Glossary, Note and Pod-browser breadcrumbs, all now using
  the shared `.breadcrumb-separator` class.
- **Settings — Username section** no longer renders for accounts without a
  legacy handle. Onboarding captures a display name only, so the card is now
  reactive and appears solely to release a still-resolving legacy handle;
  everyone else manages their display name under Profile. (#6)
- **Settings — display-name length** is now stated honestly: a live `n/50`
  counter, helper copy, and an at-limit message, instead of clipping silently at
  50 characters. (#13)
- **Humanised error messages** for avatar/media upload, whitelist / zone-access
  lookup, and channel creation. The user sees a friendly, actionable message;
  the raw `JsValue` / fetch detail goes to the browser console rather than the
  UI. (#14/#16)
- **Avatar upload input-reset ordering** — the file `<input>` value is no longer
  cleared before the blob bytes are read (which invalidated the selected `File`
  in some browsers, surfacing `NotFoundError`). It is cleared only in early
  returns that never touch the blob and in the upload's terminal branch, still
  letting a re-select of the same file re-fire `change`. (#16)
- **Notifications — own join suppression**: never raise a "New member" alert for
  the signed-in user's own join. (#8)
- **Notifications — per-pubkey baseline**: the sync baseline and dedup set are
  now keyed per pubkey, so a recovery-key login (a different account on the same
  device) starts from a fresh `now()` floor and never inherits the previous
  user's history — the cause of the stale historical-join backlog. A one-time
  backlog snapshot records already-known members without notifying, while genuine
  post-baseline joins still notify (the dropped-join trap). (#10/#12/#15)
- **Notification drawer outside-click** is now a capture-phase document
  `pointerdown` listener instead of a full-viewport click-catcher `<div>`, which
  swallowed the first click on controls behind it — most visibly the header
  "Log Out" button. The underlying control now receives the same click. (#9)
- **nsec / local-key recovery login** rehydrates the account's kind-0 profile
  (display name + avatar) from the relay projection, so the header shows the real
  identity instead of a truncated pubkey until the user re-saves. Fire-and-forget,
  silent on failure, and never clobbers an in-session edit. (#11)
- **Forums welcome greeting** trims trailing whitespace and punctuation from the
  display name, so a name ending in a title suffix (e.g. "…, PhD,") no longer
  renders "Welcome, …,!".
- **Auto-whitelist for name-less users**: a brand-new user with no display name
  and no claimed handle now registers for auto-whitelist by publishing a minimal
  kind-0 — but only when the relay holds none, so an existing profile is never
  clobbered. Previously such a user could be authenticated yet permanently unable
  to post. (#5)

### Changed

- **Governance empty states** are now role-aware. Members see read-only "About
  governance" guidance; admins see the management-surface copy naming the
  Approve/Reject controls and a "Register an agent" affordance to get the first
  policy flowing.
- **Nav label** "Agents" renamed to "Governance" (desktop and mobile).
- **Empty zones** show admins a "Create a section" CTA that deep-links to the
  admin panel's Channels tab (`/admin?tab=channels`), where sections are actually
  created; members keep the informational copy and a link back to Forums.
- **Channel-creation pending state** now tracks the full async publish lifecycle
  (relay ack, rejection, or ~10 s timeout) via `AdminState.channel_creating`,
  with a one-shot guard so a late ack cannot overwrite a timeout error; the create
  button re-enables for retry.
- **Admin Settings "Default Zone"** options derive from the live `ZONE_CONFIG`
  rather than a hardcoded legacy zone list.

### Added

- **Zone-first landing and scoped navigation** ([ADR-107](docs/archive/adr/ADR-107-zone-first-landing-and-scoped-navigation.md)):
  a member authorised for exactly one locked zone now lands on that zone instead
  of the generic forums index. The home zone is derived client-side from
  `ZONE_CONFIG × cohorts` via `Zone::is_member` (`home_zone_for`) — exactly one
  accessible locked zone, admins exempt, no hardcoded zone ids. The `/forums`
  index auto-forwards to the zone root with replace navigation (so "back" skips
  the bare index); the header + mobile nav anchor is re-labelled to the zone and
  points at the zone root; and the zone-page breadcrumb re-roots to
  `Home › {Zone}` (dropping the global "Forums" crumb). Multi-zone members and
  admins are unchanged, deep links and the `returnTo` flow (ADR-090) are
  untouched, and the feature is dormant when no `ZONE_CONFIG` locked zone matches
  the member's cohorts.
- **Admin panel deep-linking**: `/admin?tab=<slug>` opens the panel on a named
  tab (channels, users, pending, sections, settings, reports, audit, pods…).
- **`dev-auth` cargo feature** (off by default): pre-provisioned deterministic
  dev identities (admin / user / jarvis), a floating identity picker, a
  zone-access bypass, and a local jarvis DM echo-bot for offline UI testing
  without touching the relay whitelist. Not compiled into release builds.

BBS mobile-first redesign — "split the difference" (2026-07); see
[ADR-108](docs/archive/adr/ADR-108-bbs-mobile-first-redesign.md) and the operator
overlay's `docs/sprint/bbs-redesign-2026-07.md`. Reimagines the retro BBS client
(`nostr-bbs-bbs-client`, served at `/community/bbs/`) after a live mobile UX
audit: the phosphor skin, ASCII image rendering, numbered menu and keyboard model
are kept, while the modem-era interaction grammar is replaced by the main forum's
proven patterns. Delivered in three tranches — **all shipped**: T1 (F1–F6),
T2 (F7, F10, F13–F15) and T3 (F8, F9, F11, F12). Feature-matched to the main
board and verified by mobile-emulated browser testing and an adversarial review
panel (which caught and fixed a cross-account DM leak before release).

### Added

- **BBS onboarding landing (F3)** — a logged-out newcomer now sees a
  plain-language "what is this / why join" hero with value-prop chips and three
  stacked ≥44 px CTAs (**Sign in** · **Create account** → `/community/` ·
  **Look around**) before the numbered menu, replacing the trope-soup landing
  that offered only a jargon menu and a buried `[0] Help`. The masthead is now a
  compact, config-driven `NODE_NAME` + `TAGLINE` text masthead
  (`window.__ENV__`) instead of box-glyph art, so it is legible at 360 px and
  carries operator branding without a fork. *(T1)*
- **BBS mobile sign-in sheet (F1/F2)** — the cramped single-line `.bbs-cmdline`
  sign-in row is rebuilt as a vertical stack of full-width, ≥44 px,
  nowrap-labelled options in priority order: extension (if a NIP-07 provider is
  present) → **Continue at `/community/`** (passkey/WebAuthn, session adopted
  back — the extension-free primary path) → paste nsec/hex → generate a throwaway
  key. The input gains an `id`/`name` for autofill. Fixes the broken 32 px
  buttons and the missing extension-free path on real iOS Safari / Android
  Chrome. *(T1)*
- **BBS zones-as-cards navigation (F4/F5)** — the flat, all-zones-at-once board
  list becomes a Zones → Boards → Threads → Thread drill-down: one accent card
  per configured zone, a left-side always-visible zone chip on board rows
  (replacing the clipped right-appended `@handle`), channel/profile names
  resolved before hex, a real tappable `← Back` control and a `Zone › Board`
  breadcrumb (replacing the dead `[ESC] back to boards` label), and top-anchored
  content with friendly empty states. Overflow drops from a measured 101–128 px
  to 0 px at 360/390. Depth is added via new `BbsState` signals, keeping the
  non-routed state machine (`leptos_router` deliberately not adopted). *(T1)*
- **BBS persistent bottom nav (F6)** — a skinned terminal bottom bar
  (Menu / Boards / DMs / Agents / You), auth-gated like the forum's, replaces the
  undocumented swipe-from-top return path (swipe kept as an accelerator). *(T1)*
- **BBS three-state status bar** — connected-but-unauthenticated now shows
  `◐ SIGN IN TO READ` (linking to the sign-in sheet) instead of an ambiguous
  `○ CONNECTING` that read as "node down". *(T1)*

### Changed

- **BBS hotkeys demoted to accelerators** — every hotkey now has a visible,
  tappable twin, and keyboard-centric in-content copy ("Keys: … ESC back",
  "Sign in ([9] Settings)") is reworded tap-first with the key hint as a
  parenthetical. The full keyboard model, four CRT themes and the UA 571-C sentry
  door game are retained unchanged. *(T1)*

### Fixed

- **BBS ASCII image render fallback (F10)** — a pod-hosted image whose direct
  `?format=ascii` fetch does not return an ASCII fragment (a local `solid-pod-rs`
  dev pod ignores the param and serves the raw image as
  `application/octet-stream`, failing the `text/html` gate; an owner-only `.acl`
  401s) no longer dead-ends at `[ image unavailable ]`. `AsciiImg` now tries an
  ordered candidate list — pod-direct first, then the preview-worker's `/ascii`
  route over the public pod URL — and injects the first `text/html` fragment,
  degrading to `[ image unavailable ]` only when every route fails. No raw
  `JsValue`, no WASM panic. *(T2)*

### Added (T2 / T3)

- **Threaded topics (F7)** — boards drill Zones → Boards → **Thread list**
  (root kind-42s with reply count + last activity) → **Thread view** (root +
  `e`-tagged replies, chronological); legacy unthreaded posts render as
  single-post threads. *(T2)*
- **In-composer image upload (F10)** — a `[ ▸ image ]` affordance validates
  (`is_accepted_image`, 5 MB cap) with friendly terminal errors, compresses
  client-side, uploads to the viewer's pod over **NIP-98 PUT**
  (`upload_to_pod_signer`), posts the URL, and renders it inline as phosphor
  ASCII. *(T2)*
- **Accessibility/density prefs (F13)** — Settings toggles for text size and
  reduced motion, persisted to `localStorage` and applied as root classes;
  reduced motion defaults to the OS `prefers-reduced-motion`. *(T2)*
- **nsec backup sheet (F14)** — a shown-once key backup (copy + written-it-down
  confirm, no-reset warning) after a throwaway key is generated and for any
  readable local key in Settings. *(T2)*
- **Profile detail (F15)** — member rows are tappable to a kind-0 profile panel
  (name / about / short-id / `did:nostr` WebID). *(T2)*
- **Encrypted DMs incl. Jarvis 1:1 (F8)** — a NIP-44/59 gift-wrapped DM screen
  (inbox → per-peer thread → composer) over a dedicated NIP-42-authenticated DM
  socket, with a one-tap "Message Jarvis" quick-start. Decrypted state is wiped
  on sign-out / account switch (app-root owner watcher). *(T3)*
- **Native passkey sign-in (F9)** — WebAuthn PRF → HKDF-derived Nostr key
  (byte-identical to the forum's derivation, so a BBS passkey resolves to the
  same identity as one made at `/community/`), adopted in-memory via the same
  install path as generate/paste; feature-detected and gracefully absent when
  unsupported. *(T3)*
- **Global search (F11)** — a phosphor search palette (Ctrl/Cmd+K accelerator +
  a `/search` command + a tappable affordance) over the search-worker, graceful
  when the worker is unreachable. *(T3)*
- **Notifications (F12)** — a bottom-bar unread badge for replies/mentions, with
  own-event suppression and a **per-pubkey first-seen baseline** so a fresh login
  never surfaces the historical backlog; visible items are scoped per pubkey so a
  new viewer on a shared device sees none of the prior owner's. *(T3)*

  T2/T3 close shared-crate reuse (`image_compress`, `pod_client`, `dm`,
  `search_client`, `auth/{passkey,webauthn}`) over the common `Signer` trait
  rather than new domain code.

## [1.0.0-beta.4] - 2026-07-08

### Changed

- **nostr-bbs-core** bumped to `1.0.0-beta.4` (did-doc canonicalisation gate,
  shared WAC/did:nostr policy from solid-pod-rs `0.5.0-alpha.4`). The other 13
  crates remain at `1.0.0-beta.3` per ADR-103 (only the changed crate bumps).
- **solid-pod-rs** dependency raised to `0.5.0-alpha.4`.

### Added

- **COM-13/F2** Agent disclosure badge — renders at all author sites; public
  `/api/agents/disclosure` endpoint for transparency.
- **F8** Admin Agents roster tab — wired to the nine `/api/governance/*`
  endpoints for operator-managed agent lifecycle.
- **F1** Member read-only view of agent roster.
- **COM-16/COM-17** Decision integrity and graduated escalation enforcement.
- **REC-6** Escalation-default projection for new operator deployments.
- **F6** Supersession authority aligned to canonical DDD §7a.
- **NIP-07** Browser-extension signing (PodKey/nos2x/Alby).
- Zone hero board grouping — boards interleaved under their zone hero banner.

### Fixed

- Closeout security audit remediation (shared WAC/did:nostr policy).
- DID-doc fixture converged to CID/v1 and ADR-125 canonical form.
- WoT registration gate fail-closed on settings-read D1 error.

## [ADR backfill] - 2026-06-11

### Added

- **ADR index / register** (`docs/adr/README.md`): canonical register of ADR-086
  onward, listing the three sprint-resident ADRs (090/091/092 under
  `docs/sprint/2026-05-17-ux-audit/`), noting ADR-102 as incoming (trust demotion),
  and recording the numbering-authority convention (sequential, unique, this dir
  canonical; ADRs 001–085 are the upstream/historical kit record, not filed here).
  Closes register gap **G6**.
- **ADR-100 — Key lifecycle** (`docs/adr/`): three-tier key model (root /
  purpose-subkey / device key); device keys absorb day-to-day exposure so root
  rotation stays a rare, identity-fatal last resort; compromise-response playbook
  by scope; ordering invariant **revoke → rotate → re-enrol**. Reconciles ADR-094's
  no-compromise-isolation disclaimer with ADR-099's `device_keys.revoked`.
- **ADR-101 — Multi-device NIP-17 DM delivery** (`docs/adr/`): the ADR-099 phase-2
  deferral. Our client multi-wraps each DM to the recipient's master **and** each
  registered non-revoked device key; graceful degradation when an outside client
  reaches only the master; relay admission unchanged (per ADR-104). Implementation
  deferred — `forum-client/src/dm/mod.rs` send-path expansion + auth-worker per-owner
  device lookup; relay untouched.
- **ADR-103 — Kit semver / publish / yank policy** (`docs/adr/`): defines
  API-breaking (removing any `pub` item — the `!` commits dropping `nip26`/`nip90`),
  `1.0.0-beta.N` line semantics (breaking bumps the beta counter, not major; betas
  don't auto-match), next publish is **1.0.0-beta.3**, yank-for-defect-only policy,
  and the SHA-pin downstream contract (downstream overlays pin by SHA). Codifies the R2/R4
  audit findings.
- **ADR-104 — NIP-59 gift-wrap recipient admission + relay gating** (`docs/adr/`):
  documents the implemented rule — the relay admits kind-1059 by **recipient `#p`
  whitelist membership**, never the ephemeral author, without decrypting. Privacy
  boundary (relay is a zero-knowledge router), device-key effective-pubkey
  attribution, and why DM `#p` is deliberately **not** rebound to the owner
  (`relay_do/nip_handlers.rs:649-657`). References `docs/diagrams/relay-event-admission.md` (removed
  2026-11-22; the admission diagrams are now VisionFlow NF-03 and NF-11).

> ADR-102 (trust demotion, anomaly O1) is reserved and owned by concurrent
> `relay-worker/src/trust.rs` work; it lands with that change.

## [Upstream kit features] - 2026-06-11

### Added

- **ADR-094 — Deterministic purpose-scoped subkey derivation** (`nostr-bbs-core`):
  `derive_subkey(root, tag)` = HMAC-SHA-256(root_sk, tag) → validated secp256k1
  `SecretKey`. One canonical primitive (native + wasm bridge) for rotatable,
  recoverable, purpose-scoped child keys; byte-for-byte parity with agentbox's
  JS mirror derivation, pinned by a known-answer vector (root `0x01`×32 + tag
  `agentbox-mirror-v1` → `2d07f2ce…695d`). Domain separation, not compromise
  isolation — revocable delegation is provided by device keys (ADR-099);
  NIP-26 was evaluated and rejected.
- **ADR-095 — Recovery & device-onboarding sheet** (`nostr-bbs-forum-client`):
  a `RecoverySheet` Leptos component renders a 100% client-side printable
  one-page sheet at signup (nsec/npub/relay QRs + metadata + restore steps +
  optional relay "sweep" block), Save-as-PDF via `window.print()`. Additive to
  `NsecBackup`; insist-with-override exit gate; target mobile client is 0xchat
  (NIP-17/28/42). The nsec never leaves WASM; ncryptsec/NIP-49 deferred.
- **ADR-096 — ACL container resolution + per-container delegation**
  (`nostr-bbs-pod-worker`): `find_effective_acl` now probes the per-container
  sidecar `<dir>/.acl` at every walk-up level (with correct `inherited` flags),
  fixing the previously-unreachable container ACL. Adds `build_delegation_acl`
  and an opt-in `PUT {"@delegation":{agent,modes}}` to `<container>/.acl`;
  `acl:Control` is never delegated and owner Control is always preserved.
  Retires the flat-sidecar workaround (migration is non-breaking).
- **ADR-097 — Consolidated agent identity provisioning** (`nostr-bbs-auth-worker`):
  `POST /api/governance/agents/provision` (NIP-98 admin) performs the whitelist
  upsert + `agent_registry` upsert atomically in one D1 `batch()`, replacing the
  four-call seed dance. Idempotent on `pubkey`; `/register` and
  `/api/whitelist/add` unchanged. The agent's kind-0/NIP-65 stay client-side.

## [3.0.0-rc11] - 2026-05-17

### Added

- **Native pod support**: `[native_pod]` config section in nostr-bbs-config; when
  `native_pod.enabled = true`, pod browser shows a second "Native pod" card probing
  the native server URL. Available → GitPanel + AppManifestPanel. Probing/Unavailable
  states handled gracefully.
- **Admin: Native Pods tab**: provision a native pod for any user pubkey via the admin
  control panel. Calls CF auth-worker `POST /api/native-pod/provision` → forwards to
  native server `/_admin/provision/{pubkey}` with PSK header.
- `NATIVE_POD_URL` build-time env wires the forum client to the native server URL.

## [3.0.0-rc10] - 2026-05-17

### Added

- **Git control panel** (`components/git_panel.rs`): VS Code–style Source
  Control panel for in-pod git repositories. Staged/unstaged/untracked file
  sections with per-file stage, unstage, discard, and inline diff viewer
  (green/red syntax colouring). Commit textarea + button. Lazy-loaded commit
  history. Busy guard prevents concurrent mutations. Shows "Git API not
  available" gracefully on CF Workers (HTTP 404/501).
- **App manifest panel** (JSS #464): `AppManifestPanel` below the git card;
  GET/PUT `{pod}/apps/manifest.json` with NIP-98 auth. Enables pods as
  first-class app distribution repositories.
- **Auto-probe on pod mount**: `pod_browser` fires a one-shot `Effect::new`
  when `pod_base_url` and signer are ready. No manual "Check Git" button.
  `Available` → git card + panels; `Unavailable` → compact note; `Probing` →
  spinner. CF Workers settle immediately to `Unavailable`.
- **solid-pod-rs pinned to alpha.14** (`rev = "4ac7670"`): nine `/_git/*`
  REST endpoints, `/.well-known/apps` discovery, GAP-ANALYSIS E.1 SHIPPED.

### Fixed

- **JSS v0.0.197 pod HTTP parity for the Worker tier**: Solid-compatible CORS
  envelope, `WWW-Authenticate` on 401 responses, notification discovery via
  `Updates-Via`, and authenticated `POST /.pods` returning `{ name, webId,
  podUri }`.
- **Provisioned media containers**: new pods now include `media/` and
  `media/public/`, matching the forum-client image upload destination.
- **Pod browser TypeIndex link** now points at
  `/settings/publicTypeIndex.jsonld`, matching the provisioned Solid document.

## [3.0.0-rc7] -- 2026-05-12

Agent Control Surface Protocol: governance types, relay integration, REST API,
forum UI, and D1 migration. The forum becomes a universal human-in-the-loop
control plane for any agent system.

### Added

- **Agent Control Surface Protocol** (kinds 31400-31405). Six new parameterized
  replaceable event kinds for agent-published control panels: PanelDefinition,
  PanelState, ActionRequest, ActionResponse, PanelUpdate, PanelRetired. Agents
  declare interactive panels via nostr events; the forum renders them as
  decision surfaces; humans respond with cryptographically signed events.
- **`nostr_bbs_core::governance` module** (1003 LOC, 19 tests). Full domain
  model: `PanelDefinition`, `ActionRequest`/`ActionResponse`, `BrokerCase`
  aggregate root with `DecisionOrchestrator`, `RegisteredAgent` types,
  tag-extraction helpers, governance kind-range constants. Ported from
  VisionClaw ADR-041/057 with framework-agnostic design.
- **`governance_api.rs`** in auth-worker. Seven NIP-98-gated REST endpoints:
  `GET/POST /api/governance/agents{,/register,/revoke}`,
  `GET /api/governance/cases{,:id}`,
  `POST /api/governance/roles/grant`, `GET /api/governance/roles`.
  Admin-only registration/revocation/role-grant; authenticated read for all.
- **Agent registry gate in relay-worker**. Governance events (kinds 31400-31405)
  from agent pubkeys are validated against the `agent_registry` D1 table at
  relay ingress. Unregistered agents are rejected. `ActionResponse` (kind 31403)
  from humans passes through standard NIP-98 auth.
- **Action request projection to `broker_cases`**. Kind 31402 events are
  projected into the `broker_cases` D1 table for queryable governance inbox.
- **`0002_governance.sql` migration** for relay-worker. Creates four D1 tables:
  `agent_registry`, `broker_cases`, `broker_decisions`, `broker_roles` with
  appropriate indexes. Idempotent (IF NOT EXISTS).
- **Governance D1 tables in auth-worker schema**. Inline DDL in `schema.rs`
  mirrors the relay migration for the auth-worker's D1 database.
- **`GovernancePage`** in forum-client. Reactive dashboard at `/governance`
  showing active panels, pending actions, and registered agent count. Includes
  `PanelCard` (renders agent panel definitions with action buttons) and
  `ActionRow` (renders action requests with approve/reject signing via the
  user's nostr key).
- **`PanelRegistry` reactive store** in forum-client. Ingests governance events
  from the relay subscription, maintains `HashMap<d_tag, PanelEntry>` for panels
  and `Vec<ActionEntry>` for pending actions. Provided as Leptos context from
  `app.rs`.
- **Governance relay subscription** in `app.rs`. Subscribes to kinds 31400-31405
  and feeds events into `PanelRegistry`.
- **`AgentGovernance` service endpoint** in `did:nostr` Tier-3 DID documents.
  `nostr_bbs_core::did` now accepts a governance API URL and emits an
  `AgentGovernance` service endpoint in the DID document.
- **Navigation entry** for `/governance` in the forum client sidebar with
  dedicated icon.
- **Value assessment document**: `docs/sprint/enterprise-lift-value-assessment.md`
  covering the ADR, DDD domain model, MCP tool surface design, and cross-repo
  SSO alignment plan.
- **NIP-98 SSO parity report**: `docs/sprint/milestone-0-sso-parity.md`
  documenting the Schnorr pre-hashing mismatch between nostr-bbs-core and
  solid-pod-rs, with fix instructions.

### Changed

- **`nostr-bbs-core`** gains `governance` module (behind default feature).
  `BrokerCase` domain model with invariants: no self-review, append-only
  history, terminal state idempotency, provenance chain.
- **Relay-worker `handle_event`** extended with agent-kind routing block
  (same pattern as NIP-29 admin kinds) for governance event validation.
- **Auth-worker `lib.rs`** routes 7 new `/api/governance/*` paths.
- **Forum-client `app.rs`** provides `PanelRegistry` context and subscribes
  to governance events on relay connect.

## [Security Audit Sprint] - 2026-05-11

An ecosystem-wide security audit. 12 fixes applied to nostr-rust-forum
covering P0 critical, P1 high, P2 medium, and P3 housekeeping findings.

### Security

- **P0-01**: PRF salt is now server-derived in webauthn.rs, preventing
  client-controlled salt injection in passkey registration flows
- **P0-02**: Admin model checks both members and whitelist in relay auth.rs,
  closing a privilege-escalation path where non-whitelisted members could
  bypass admin gates
- **P0-03**: Replay DB binding corrected to REPLAY_DB in relay wrangler.toml;
  the previous binding name silently created a second empty D1 database,
  leaving the replay cache ineffective
- **R2-P0-01**: /pay/.cleanup endpoint now requires NIP-98 auth guard in
  payments.rs, preventing unauthenticated callers from triggering cleanup

### Fixed

- **P1-18**: Job settle/cancel operations are now atomic via
  UPDATE...WHERE in payments.rs, eliminating TOCTOU races between
  concurrent settle and cancel on the same job
- **P1-19**: Job IDs generated via CSPRNG (getrandom) in payments.rs,
  replacing the previous sequential/predictable scheme
- **P1-20**: Deterministic invite code fallback removed in invites.rs;
  all invite codes are now CSPRNG-generated with no weak fallback path
- **P2-01**: DID pubkey validated as 64-character lowercase hex in
  payments.rs, rejecting malformed did:nostr identifiers at the boundary
- **P2-02**: NIP-26 delegation handler returns 501 Not Implemented in
  delegation.rs instead of silently accepting unverified delegations
- **P2-03**: Admin cache uses 5-minute TTL in relay auth.rs, bounding
  stale-admin-list exposure after revocation
- **P3-02**: Job expiry column added to payments schema, with orphan
  recovery sweep and /pay/.cleanup endpoint for operator-initiated GC

### Removed

- **P3-01**: KvPaymentStore dead code removed from payments.rs; the KV
  backend was superseded by D1 but never cleaned up

## [3.0.0-rc6] -- 2026-05-11

Payments, security hardening, and upstream alignment.

### Added

- **HTTP 402 payments** (`/pay/` routes in pod-worker). Web Ledgers spec
  implementation: `.info`, `.balance`, `.deposit`, metered resource access,
  multi-chain TXO verification, `/.well-known/webledgers/webledgers.json`
  discovery. All identities are `did:nostr:<pubkey>` — users and agents
  are indistinguishable at the protocol level.
- **`Nip98Token.event_id`** field: canonical event ID (recomputed by
  `verify_event_strict`) carried through to replay caches. Eliminates the
  redundant `compute_event_id_from_header` re-parse.
- **Wrangler.toml KV bindings**: `ADMIN_KV`, `ADMIN_KV_RO`, `NIP98_REPLAY`
  provisioned across all 4 workers.
- **`PAY_ENABLED` / `PAY_COST_SATS`** env vars in pod-worker wrangler.toml.

### Fixed

- **NIP-98 URL matching** (JSS alignment): removed trailing-slash
  normalisation; exact match only, per JSS source of truth.
- **Quota overflow**: `check_quota` uses `checked_add()` to prevent
  arithmetic overflow on projected usage.
- **admins.rs KV cache write**: `.execute().await` was missing — the
  future was dropped without awaiting. Cache writes now persist.
- **Whitelist `update_cohorts`**: added 64-char hex validation on pubkey
  input (was only checking non-empty).
- **NIP-19 proptest relay generator**: simplified to avoid generating
  invalid IDN labels (`xn--` prefixes). All 13 proptests pass.

### Changed

- **solid-pod-rs**: upgraded to 0.4.0-alpha.7 (payments, LWS-CID, CID v1
  WebID terms, NIP-98 WebID elevation).
- **`d1_helpers`** extracted to `nostr-bbs-core` (shared by auth-worker
  and relay-worker). Gated on `cfg(target_arch = "wasm32")`.

## [3.0-rc1] -- 2026-05-07

Phase 2 kit-extraction import. Brings critical security fixes, the F26 upstream
canary crate, L1 reference-vector test scaffolds, and Phase-1 substrate scripts
across from the legacy operator fork (where
they were authored during the mega-sprint Phase 0 + Phase 1 windows).

### Fixed (Critical)

- **C1 -- NIP-44 v2 conversation-key interop bug** in `crates/nostr-core/src/nip44.rs`.
  The previous implementation chained `HKDF-Extract -> HKDF-Expand` and produced
  `HMAC(PRK, 0x01)` instead of the PRK itself, breaking interoperability with
  every reference NIP-44 v2 implementation. Replaced with direct
  `HMAC-SHA256(salt="nip44-v2", ikm=shared_x)`. Validated against
  `paulmillr/nip44` test vectors (`docs/specs/fixtures/nip44-v2.json` in
  VisionClaw monorepo). Refs: ADR-076 D5, mega-sprint Phase 0.

- **C5 -- NIP-42 AUTH challenge CSPRNG** in
  `crates/relay-worker/src/relay_do/session.rs`. Replaced
  `js_sys::Math::random()` (non-cryptographic PRNG) with `getrandom::getrandom`,
  which on the Cloudflare Workers runtime delegates to `crypto.getRandomValues`
  (a CSPRNG). Predictable challenges allow a network attacker to forge an AUTH
  response, so this is the entire security property of the handshake. Added
  `getrandom = { workspace = true }` to `crates/relay-worker/Cargo.toml`.
  Refs: ADR-082, mega-sprint Phase 0.

### Added

- **F26 -- `nostr-upstream-canary` crate** (`crates/nostr-upstream-canary/`).
  Smoke-tests the upstream `nostr` 0.44.2 crate (without `nostr-sdk`) on the
  forum's WASM/Cloudflare Workers build matrix. Three smokes: keypair
  round-trip, NIP-44 v2 conversation-key derivation against
  `paulmillr/nip44` vector 0, NIP-19 npub bech32 round-trip. PASS unblocks
  ADR-076 D5 module absorption (Shape A); FAIL records a Shape C
  patch-in-place fallback. Crate is `publish = false` and not linked into the
  forum binary. Refs: ADR-076 D5, PRD-009.

- **L1 -- reference-vector test scaffolds**
  (`crates/nostr-core/tests/upstream_vectors/`). Loader at `mod.rs` resolves
  fixtures from `tests/fixtures/` (or `VISIONCLAW_FIXTURE_ROOT` env var) and
  asserts metadata blocks. `all_fixtures.rs` wires one test per fixture across
  13 files: NIP-01/04/19/26/44-v2/59/98, BIP-340, RFC 8785, multibase, DID-Doc
  conformance, IS-envelope v1, mesh-federation. Tests skip cleanly when the
  fixture is absent so the bring-up window stays green. Run
  `scripts/sync-fixtures.sh` first to populate. Refs: ADR-082 D5.

- **Phase-1 substrate scripts**:
  - `scripts/sync-fixtures.sh` -- pulls cross-substrate fixtures from VisionClaw's
    `docs/specs/fixtures/` into `tests/fixtures/`, writes `CHECKSUM.txt` for CI
    drift detection. Supports `--verify` mode for CI gates and
    `VISIONCLAW_FIXTURES_PATH` for offline / local-monorepo dev.
  - `scripts/anti-drift-lint.sh` -- ADR-077 P3 anti-drift lint. Rejects
    Operator-specific Schnorr verification suite identifiers
    (`NostrSchnorrKey2024`, `SchnorrSecp256k1VerificationKey2022`/`2025`/`2026`)
    in favour of the canonical `SchnorrSecp256k1VerificationKey2019`. Rejects
    hand-rolled DID-Document emitters outside `crates/pod-worker/src/did.rs`
    and `crates/nostr-core/`. Exit non-zero on drift.

### Changed

- **`Cargo.toml` workspace members** -- added `crates/nostr-upstream-canary` so
  the canary participates in `cargo check --workspace` runs.

### Notes

- This release does **not** include the full Sprint v9-v11 feature set authored
  in the legacy fork (NIP-98 replay store, profiles backfill, username
  reservations, mesh service-list, Tailwind CDN replacement, etc.). Those land
  incrementally in Phase 3+.
- Crate renaming to a `nostr-bbs-*` prefix and the new `nostr-bbs-config`,
  `nostr-bbs-mesh`, `nostr-bbs-setup-skill` crates remain deferred.
- The `admin-cli` crate is operator-specific and stays in the legacy fork.

### Provenance

- Charter: RuVector key
  `project-state/mega-sprint-phase-2-kit-extraction-charter`.
- Final report: RuVector key
  `mega-sprint-2026-05-07/phase-2-kit-extraction-final-report`.
- Prior sprint reports: `mega-sprint-2026-05-07/phase-0-final-report`,
  `mega-sprint-2026-05-07/phase-1-final-report`.

## [2.0] -- 2026-04-06

Complete Rust rewrite (pre-existing kit baseline, see commit `ab4b403`).

[Unreleased]: https://github.com/DreamLab-AI/nostr-rust-forum/compare/v3.0.0-rc7...HEAD
[3.0.0-rc7]: https://github.com/DreamLab-AI/nostr-rust-forum/compare/v3.0.0-rc6...v3.0.0-rc7
[3.0.0-rc6]: https://github.com/DreamLab-AI/nostr-rust-forum/compare/v3.0-rc1...v3.0.0-rc6
[3.0-rc1]: https://github.com/DreamLab-AI/nostr-rust-forum/compare/v2.0...v3.0-rc1
[2.0]: https://github.com/DreamLab-AI/nostr-rust-forum/releases/tag/v2.0
