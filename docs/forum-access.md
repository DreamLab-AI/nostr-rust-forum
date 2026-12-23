# Member access and private sign-in

## Join a zone

Open the invite and sign in with your existing account if you have one.
Creating an account generates a different key even if you enter the same name.

For a new account, enter a display name and save the private sign-in link in a
password manager. Anyone with that link can use the account. Never put it in
chat, support tickets, logs or screenshots. The forum reads the key from the
URL fragment and clears it. Copying the link is optional. Continue returns you
to the invitation. The browser retains its existing sign-in preference.

## Manage member keys

In **Admin → Members → Active Users**, expand **Linked keys** to see earlier
keys that still have whitelist entries. Public aliases come from the relay.
Tick two or more accounts, choose the **Primary account** that should stay
visible and press **Merge selected**. Only the selected keys are grouped.
When adding accounts to an existing group, tick its primary account too.
That group keeps its primary account. Select at most one existing group at a
time. Expand **Linked keys** and use **Remove from group** to undo a private
link. Public aliases remain separate from these admin-only links.

Grouping leaves authorship, permissions and decryption keys unchanged.
Review access on each key separately. An identical name alone never links
two keys. The server applies the whole selection together. If another admin
has already grouped a selected key, refresh the list and review your choices.

The member list loads over signed HTTP even when the chat socket is offline.
A transient failure retries the affected page once with a fresh signature.
If loading still fails, the panel shows an error beside **Refresh** and keeps
any previously loaded rows. Pending approvals require a complete list.

## Deliver encrypted access

An admin creates a zone invite in **Members → Invites**. Treat it as a bearer
link. Use one redemption per recipient. The auth worker reserves one use and
records membership in a transaction. Both registration and signed redemption
use this path. A failed whitelist merge leaves a reservation that the same
account can retry while the invite remains valid.

The issuing admin's browser checks the auth worker for completed redemptions
on sign-in and every minute while connected. It checks current membership,
agent eligibility, key history limits, and rotation exclusions before sending
encrypted grants. A local signer sends automatically. With a signing extension
use **Send keys to invitees** and approve the signing requests. The issuer must
hold the key. When offline, delivery waits. A different authorised key holder
can verify the recipient in **Admin → Encryption** and use **Approve & send key**.
Use this for pre-upgrade redemptions too. Revoking the invite stops future
redemptions. To withdraw existing access, remove membership and rotate the key.

## Deployment

Deploy the auth worker first, then the forum client. On first use the worker
creates two additive tables, `invite_fulfilment` and `admin_user_groups`.
It batches setup and retries unsuccessful bootstraps. CORS preflight skips
database setup. No zone secret is stored by the worker. For rollback restore
the previous client and worker, leaving the additional tables in place.

## Read progress across sessions

Sign in with the same Nostr key on each browser. The forum and retro BBS share
topic progress, channel positions and recent post acknowledgements. Opening a
section list leaves replies unread. Opening a topic records readable posts on
the displayed page, including the replies shown beneath them. The forum index
and both notification centres share **Mark all read**. The subscriptions
panel still limits its action to followed topics.

The bell distinguishes a delivered alert from a read post. A second device
can keep an unread indicator without interrupting you again. A read on one
device dismisses matching post alerts on the others after sync. This covers
in-app post alerts and mentions. Separate Web Push delivery, DMs and
administrative notices retain their own handling. Two sessions that see a
new event simultaneously can both alert before either copy reaches the relay.

### Storage and recovery

- Each browser imports its existing account-specific topic and channel marks
  and post notices. It keeps the local copy for offline use. Clearing browser
  data removes that device's cache only. An unrelated key or a private admin
  grouping cannot read another identity's progress.
- Both clients publish a signed NIP-78 event of kind 30078 with the sole tag
  `d=nostr-bbs/read-state/v1`. NIP-44 encrypts the document to the signer.
  The payload contains identifiers, timestamps and read flags. It omits
  titles, post bodies, usernames and private keys. The relay can see the
  account, application tag, update time and approximate size. As with
  follows, access requests themselves can reveal reading activity.
- Exact receipts expire from the active set after seven days. The local
  cache holds up to 2,000 receipts, 500 topic positions and 500 channel
  positions. A relay snapshot fits 460 entries within 40 KiB of plaintext.
  It reserves up to 32 channel positions and 280 recent receipts, gives
  remaining space to topics and uses spare capacity for receipts. Older
  progress beyond those bounds can remain specific to a device. Expiry
  is logical, with the ciphertext replaced on a subsequent write.
- Local signers batch dirty updates every 45 seconds and attempt to flush
  on hide and sign-out. Extension signers can prompt and use a longer
  interval. Without NIP-44, or when the signer declines, local reading
  continues. Keep both devices online for a sync cycle when testing.
- A client fetches before writing and merges per-key progress by maximum
  timestamp. A read wins over an alert. The client checks the winning event
  again after publishing and merges concurrent updates on reconnect. A
  timeout or an unreadable document cannot authorise an overwrite. Offline
  startup releases the notification queue after a bounded wait.

### Recent section visitors

Sharing is on by default for new and existing signed-in members. To opt out,
untick **Settings → Section privacy → Show my nickname in recent visitors**.
This choice applies to the current account in this browser, including its
other tabs. Repeat on each device. Clearing site data resets the choice.
The earlier opt-in list had no record of explicit refusals, so anyone who
previously turned sharing off needs to untick the new setting.

A visible section or
topic visit reports only its parent section. The forum refreshes a visible
section once a minute. Only a new visit, returning to a visible tab or
interaction renews arrival time. Disabling sharing stops future updates.
Visits already reported age out after 30 minutes. The list excludes the
viewer, hides unresolved names and expands after five names.

The relay advertises `nostr_bbs.section_visitors` in NIP-11. A signed-in
forum member sends `["SECTION-VISITORS",id,{"channel":hex,"share":true}]`
on the authenticated socket. Omit sharing or send false for a list only.
The relay checks membership, a known zone binding and the section's normal
read permission before returning up to 64 other member public keys. The
client resolves nicknames from profiles. The relay sees the section and
account on every query, including list-only requests. Other authorised
members can associate a shared visit with a public key. The response has
no topic IDs, post IDs or visit times. Encrypted reading progress stays
separate.

The relay keeps at most 4,096 recent section and member pairs in memory.
Expired pairs are pruned on access. A restart or eviction can clear visits
early. There is no database migration or published presence event. Clients
skip this feature when the relay does not advertise it.

## Merge topics

In a forum section, administrators can open **Merge topics** and tick two to
eight topics. **Suggest duplicates** compares titles locally. Choosing a
suggestion fills the selection for review. Check the discussions, choose the
main topic, optionally enter a new heading, then use
**Merge selected threads**.

The main topic supplies the URL, default title and destination for new replies.
All posts, including opening posts, appear in date order. Posts from the same
second sort by stored event ID. This also applies to existing merges.
Old links lead to the combined discussion. Each signed post retains
its own author, attachments and original thread. Read progress stays tied to
the originals. Members following a source can receive new main-topic replies.

**Undo merge** followed by **Confirm undo** restores the original listings.
Replies made on the main topic stay there. To change a group, undo it first.
If another admin changed the list, refresh and review the selection again.

Deploy the relay before the forum. Clients request `groups: true` and
`chronological: true` on `TOPIC-PAGE` to include the main post in date order.
Older clients with group support still receive the main post first.
The relay advertises `TOPIC-GROUPS` in
NIP-11 and stores one revisioned index per section in Durable Object storage
(up to 32 groups or 48 KiB). Reads require section access. Writes require a
current administrator authenticated via NIP-42. The client encrypts replacement
headings in encrypted zones. The relay sees the group membership, administrator
and timestamp. Clients that omit the `groups` option on `TOPIC-PAGE` still
receive the original pages. No database migration or new secret is needed.
