# Running the agent signer

How the owner installs a forum agent's key, starts the signer, authorises a client, approves posts and revokes access.
The decision and its limits are in [ADR-2053](../adr/ADR-2053-a-forum-agent-signs-through-a-policy-enforcing-remote-signer.md).

**Do steps 1 to 3 yourself, on a terminal.** Never paste the private key into a chat, an agent's session, a file or a
command line. `init` refuses to run without a terminal, but it cannot tell whether an agent is driving one.

## Checklist before a real key

Tick every line before you run `init` with a real key.

- [ ] **Its own user.** The signer runs as a user of its own, and no agent can become it: not by `sudo`, a container
      runtime, a shared password or a shared SSH key.
- [ ] **You install the key yourself**, with `init`, on a terminal, with no agent driving it. The passphrase is several
      random words.
- [ ] **You have tried the whole flow with a throwaway key first**: `init`, the service, a client, a post approved, one
      denied, `audit`, `client revoke`. Then you deleted that state directory and policy and began again.
- [ ] **Your window tells its true size** (`stty size` prints rows and columns). You read every page, do not hold Enter
      down, and deny a short post with a large number of rows.
- [ ] **Approval stays manual**, and the relay that carries the requests is one you control.
- [ ] **Swap is encrypted or off** (`swapon --show` lists it). The unit keeps the service out of swap; it does not cover
      `init`, `approve` or a signer you start by hand, nor a machine that hibernates.
- [ ] **You accept what is left.** Letters that look alike are shown as they are, so read addresses with care. Root, and
      anyone who can act as the signer's user, can approve requests. Older copies of the key elsewhere are as good as this
      one.

## Before you start

- **A separate user on the host**, here `agent-signer`. No agent may run as it, or use `sudo` to become it. This is what
  keeps the key away from the agents: any process of that user can approve posts.

  ```bash
  sudo useradd --system --home-dir /var/lib/agent-signer --shell /usr/sbin/nologin agent-signer
  ```

- **What the program checks.** It refuses to run as root, or if others can write the user's home. It refuses the policy,
  the state directory or any file in it if another user owns it, group or others can write to it, or it is a link. The
  directories above are checked too. **What it cannot check:** who can become that user through `sudo`, a container
  runtime or a shared password, and what root does. Check `sudo -l` for the agents' users yourself.
- **The program**, built from this repository and installed where agents cannot replace it:

  ```bash
  cargo build --release -p nostr-bbs-agent-signer
  sudo install -m 755 target/release/nostr-bbs-agent-signer /usr/local/bin/
  ```

- **A relay for the requests** that both the signer and the agents can reach, and that accepts kind 24133 from any key.
  The forum's own relay does not. Use one meant for remote signing, or a small relay of your own. The requests are
  encrypted; the relay still sees which keys talk and when.
- The agent's **public key**, and the **id of each section** it may reply in.

## 1. Install the key

```bash
sudo install -d -m 755 -o agent-signer /etc/agent-signer
sudo install -d -m 700 -o agent-signer /var/lib/agent-signer
sudo -u agent-signer nostr-bbs-agent-signer init \
  --policy /etc/agent-signer/policy.toml \
  --state /var/lib/agent-signer/state \
  --agent-pubkey <agent public key> \
  --transport-relay wss://<request relay> \
  --forum-relay wss://<forum relay> \
  --zone support=<section id>
```

`init` asks for the private key and
then twice for a new passphrase of at least 15 characters. It shows neither. It refuses
all digits, a few characters repeated and the best-known phrases, but it cannot tell a strong passphrase from a weak one:
use several random words. A private key that does not match
`--agent-pubkey` is refused and nothing is written.

Read `/etc/agent-signer/policy.toml`. It allows replies only, in the sections you named, and every post waits for you.
Agents may read this file; only you may change it. Restart the signer after an edit.

When the signer works, remove any older plain copy of the key. If you think an older copy was exposed, the key itself is
compromised and needs replacing; the signer cannot repair that.

## 2. Start the signer

```bash
sudo -u agent-signer nostr-bbs-agent-signer serve \
  --policy /etc/agent-signer/policy.toml --state /var/lib/agent-signer/state
```

It asks for the passphrase and runs until Ctrl-C. To run it as a service instead, let the service manager supply the
passphrase. With systemd, encrypt it once:

```bash
systemd-ask-password -n "Signer passphrase:" | sudo systemd-creds encrypt --name=passphrase - /etc/agent-signer/passphrase.cred
```

Then install the unit from this repository, which reads that credential:

```bash
sudo install -m 644 crates/nostr-bbs-agent-signer/agent-signer.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now agent-signer
sudo systemctl status agent-signer
systemd-analyze security agent-signer
```

The signer accepts a passphrase file only if it belongs to its own user or root and nobody else can read it. What the unit
sets, and why:

| Settings | Why |
|---|---|
| `LimitCORE=0`, `MemorySwapMax=0` | The key is in this process's memory. It must reach the disk neither in a core file nor in swap. The program turns core files off as well |
| `MemoryMax=512M` | A bound on what a hostile relay can take from the machine. Opening the key needs 256 MiB for a moment, before the signer connects. After that each relay in the policy can make it hold 34 MiB of messages, and up to 60 MiB more while it reads one built to be large. That leaves room for five hostile relays at once. Beyond the bound the kernel ends the signer and systemd starts it again. Raise it if you name more relays |
| `ProtectSystem=strict`, `ReadWritePaths`, `PrivateTmp`, `PrivateDevices`, `UMask=0077` | It writes to its state directory and nowhere else |
| `ProtectHome=yes` | It needs nobody's home. See below for its own |
| `NoNewPrivileges`, empty `CapabilityBoundingSet`, `RestrictSUIDSGID`, `RestrictNamespaces` | It needs no privilege, and a flaw in it should not gain one |
| `ProtectProc`, `ProcSubset`, `ProtectKernel*`, `ProtectClock`, `ProtectHostname`, `ProtectControlGroups` | It has no business with other processes or the machine's settings |
| `SystemCallFilter=@system-service` without `@privileged` and `@resources` | systemd's list for ordinary services. A call outside it fails |
| `RestrictAddressFamilies` | IP for the relays; local sockets because name lookup may use them |
| `MemoryDenyWriteExecute`, `LockPersonality`, `RestrictRealtime`, `SystemCallArchitectures=native` | It never makes code at run time |
| `LogRateLimit*` | A second limit on the journal. The program already prints at most ten short lines a minute for each relay |

`PrivateUsers=yes` is left out on purpose: it makes files of other users look like nobody's, and the program's owner checks
rely on seeing them.

**The signer's user needs a home outside `/home`, or none.** `ProtectHome=yes` hides `/home`, `/root` and `/run/user`. The
program checks that nobody else can write its user's home, and it does not start if it cannot look. The user made under
"Before you start" has `/var/lib/agent-signer`.

CI installs this unit on a throwaway machine with a published test key: it checks that the signer starts, connects,
signs a post within its memory bound, looks up names, stops cleanly and refuses a home under `/home`
([`agent-signer-unit.sh`](../../scripts/tests/agent-signer-unit.sh)). It has not been run on a real host.

## 3. Authorise a client

The agent makes its own key and tells you the public half:

```bash
nostr-bbs-agent-signer agent-key --client ~/.agent-signer-client
```

You add it. Give `--zone`, `--kind` or `--days` to limit it:

```bash
sudo -u agent-signer nostr-bbs-agent-signer client add --name drafts --pubkey <its public key> \
  --policy /etc/agent-signer/policy.toml --state /var/lib/agent-signer/state
```

This prints a `bunker://` address once. It works once, within an hour, and only for that key, so it may be handed to
the agent, which pastes it into:

```bash
nostr-bbs-agent-signer connect --client ~/.agent-signer-client
```

If you use `--kind`, name `22242` as well when the forum relay needs a sign-in to publish.

## 4. Posting and approving

The agent checks a draft, then asks for it:

```bash
nostr-bbs-agent-signer post --client ~/.agent-signer-client --draft reply.toml --dry-run --policy /etc/agent-signer/policy.toml
nostr-bbs-agent-signer post --client ~/.agent-signer-client --draft reply.toml --relay wss://<forum relay>
```

You read the waiting posts in full and answer each one:

```bash
sudo -u agent-signer nostr-bbs-agent-signer pending --state /var/lib/agent-signer/state
sudo -u agent-signer nostr-bbs-agent-signer approve --state /var/lib/agent-signer/state <id>
sudo -u agent-signer nostr-bbs-agent-signer deny --state /var/lib/agent-signer/state <id>
```

`approve` shows the post as it will be signed: each line numbered, every tag whole, the size, the date and the event id. A
character that cannot be seen is written out, such as `\r` or `\u{202e}`; a real backslash is shown doubled. Type the first
8 characters of the event id to approve. The id differs from the one in `pending` because approving dates the post.

A request that does not fit the window comes in pages. Enter shows the next one, and anything else stops without approving.
The question comes only after the last page. The number of rows stands before and after the text. If it is large for a
short post, the post is mostly line breaks: read the first page with care, or deny it.

Both commands need a window at least 76 columns wide, and `approve` 11 rows. In a narrower one, text from a post could look
like a line of the program, so they refuse. They also refuse if the terminal gives no size, as some serial and container
consoles do. Set the real size there, for example with `stty cols 80 rows 24`; a wrong one defeats the check.
`pending` can also be piped or written to a file, in the same rows of at most 76 columns: read that in a window as wide.
It does not stop between pages, so use `approve` for the reading that counts. `pending` never changes the
terminal's mode.

`approve` puts the terminal into its ordinary line mode first and puts back what was there at the end, also after Ctrl-C.
Only `kill -9` can leave the mode changed. At the passphrase question that means a terminal that no longer shows what you
type. So can Ctrl-C at a passphrase question of `init` or `serve`. Type `stty sane` and press Enter to put it right.

**To be asked for the passphrase at each approval**, set `approve_with_passphrase = true` in the policy and restart. The
signer then honours no approval made without it. This helps against a program that runs as the signer's user and writes
the approval file itself. It is an extra step and not a boundary: such a program could still change the policy and wait for
a restart, or watch your terminal. It adds nothing where the passphrase is in a file that user can read, and the service's
credential is one. So it is for a signer you start by hand.
**Type the id, wait for the passphrase question, then type the passphrase.** If you paste both together, the passphrase
arrives while the terminal still shows what is typed, and it stands on your screen.

- The signer must be running. If it is not, `approve` says so and approves nothing.
- The signer acts within seconds. If it cannot, for example because of the rate limit, the approval lapses after 15 minutes
  (`approval_valid_secs`) and the request waits for you again. So does an approval found when the signer starts.
- **After a crash or a kill, expect to approve again.** An approval the signer had not acted on is dropped when it starts,
  and the request waits.
- **The signer posts nothing itself.** It gives the signed event to the client, and the client posts it. An approval is
  therefore no proof of a post: if the client has stopped, nothing reaches the forum until it asks again. Check the forum.
- If the signer was killed just after signing, `pending` says `Already signed` and `approve` refuses. When the signer runs
  again it gives that same event to the client, and `audit` shows `recovered`. If the client has gone by then, nothing is
  posted until it asks again. There is no second event. This holds for a day (`duplicate_window_secs`).
- **Changed your mind about such a request? `deny` it.** The program says `Signed but not yet delivered: event … is now
  withdrawn`. The only copy is destroyed and the client is told `denied`. If the client was given the event first, `deny`
  changes nothing and says that it is already signed: check the forum, and if the post is there, a delete request is the
  only way back. After a day the signer has forgotten the event, and `deny` says only that nothing is waiting.
- If the signer does not start and names a file under `signed/`, that stored event was changed or damaged. Look on the
  forum for the post, then remove the file.
- If `audit` shows a request as `signed` and yet `pending` offers it as usual, the kill came before the event was stored.
  The event never left the signer, so approving again makes the only post. To be sure, look on the forum for the post first.
- A denial holds for a day: the same post is refused under any date, from any client, and after a restart.

`post` waits up to an hour (`--wait`), then publishes. If it stopped waiting, run it again with the same draft: it joins
the waiting request, or gets the event already signed. It never makes a second post within a day. A request nobody
answers ends after a day.

To let allowed posts go out without you, set `approval = "automatic"` in the policy and restart. Do that only once the
drafts have earned it: nothing then checks what a post says.

### Example: an agent that asks for decisions on kanban cards

This agent posts nothing. When it has finished work on a card, it asks a person to decide, with a kind 31402 request that
says how the result should move the card. This is its whole policy. Anything left out keeps its strict default:

```toml
version = 1
agent_pubkey = "<agent public key>"
transport_relays = ["wss://<request relay>"]
auth_relays = ["wss://<forum relay>"]
extra_kinds = [31402]
refuse_unclear_requests = true

[limits]
max_tags = 12
max_tag_value_bytes = 1024
max_content_bytes = 8000
past_secs = 1800
```

| Setting | Default | Why it is set |
|---|---|---|
| `extra_kinds = [31402]` | none | The request's kind. It waits for you every time, even with `approval = "automatic"` |
| `refuse_unclear_requests = true` | false | Refuses a request in which a `k`, `a`, `board`, `card_d`, `target_col`, `card_text`, `zone`, `d` or `e` tag is repeated or has no value, or the card, board or column is missing. Of two columns you might read one and the forum the other |
| `max_tags = 12` | 8 | Such a request has 10 or 11 tags: the card, its board, the target column, a digest of the card's text and so on |
| `max_tag_value_bytes = 1024` | 256 | A reference to the result may be that long. 1,024 is the most the program accepts |
| `max_content_bytes = 8000` | 4000 | For the text of the result. Leave this line out if 4,000 bytes are enough; the most is 65,536 |
| `past_secs = 1800` | 300 | Only for an agent that dates its request before it starts work. Set it to the longest run, at most 3,600; leave it out if the agent dates the request when it asks |

- `max_tag_values`, the number of values in one tag, stays at 16: these tags have two each.
- There is no `[[zone]]`, so this signer can sign no reply at all. If you add one, the raised limits loosen nothing for
  replies in tags: those hold only `e` and `p` tags of a fixed form. They would allow longer and older replies, so prefer
  one signer for each task.
- Name the kind for the client as well. `22242` lets it sign in to the forum relay:

  ```bash
  sudo -u agent-signer nostr-bbs-agent-signer client add --name cards --pubkey <its public key> --kind 31402 --kind 22242 \
    --policy /etc/agent-signer/policy.toml --state /var/lib/agent-signer/state
  ```

- `approve` shows such a request like any other: each tag whole, as JSON behind the `tag |` margin, then the text. A
  value of 1,024 bytes takes 16 rows. Eleven tags that long are 176 rows, or nine pages of a window 24 rows high; the
  usual request fits on one or two.
- Beside the question stands again which card moves where: `card |`, `board |` and `to |`, from the tags that are signed.
  A board is `30301:<its owner's key>:<its name>` and takes two rows, so its name stands on the second. A space at either
  end of a value is written `\u{20}`.
- **An ordinary request has no `WARNING` line.** `WARNING: repeated`, `no value` or `cut here` names the tags concerned.
  `cut here` means the value is longer than its rows (a board's name over 65 characters, for example): read the whole tag
  above. Deny a request with either of the other two.

**What the signer cannot tell you about such a request.** Check these yourself:

- **Whether the column belongs to that board.** It knows no boards. A column of another board, or one that does not
  exist, is shown as written. The same goes for the card.
- **Whether the text agrees with the tags.** The text may name another card or column. The forum goes by the tags.
- **Whether a name looks like another.** `\u{20}` marks a space at the end of a value in the summary. In the tags further
  up, the closing quotation mark shows it.

## 5. Look at the record

```bash
sudo -u agent-signer nostr-bbs-agent-signer status --policy /etc/agent-signer/policy.toml --state /var/lib/agent-signer/state
sudo -u agent-signer nostr-bbs-agent-signer audit --state /var/lib/agent-signer/state --last 20
```

A sign-in line names the relay. The log moves to `audit.1.jsonl` at 8 MiB and seven older files are kept. If the oldest
still holds entries from the last day, the signer stops signing instead of dropping them. Do not set `chattr +a` on the
log: it stops the move, and then nothing is signed. For a copy the signer's user cannot change, send the lines to another
host or user.

## 6. Revoke

```bash
sudo -u agent-signer nostr-bbs-agent-signer client revoke --name drafts --state /var/lib/agent-signer/state
```

Its next request is refused and its waiting requests are deleted. Adding the same key again brings none of them back. No
restart is needed.

**Revoking does not end a forum relay session the client already opened as the agent.** Such a session cannot post, since
every post needs a signature, but it can go on reading what the relay shows the agent. To end that:

1. Remove the agent's key from the relay's whitelist. The relay looks this up again within a minute, so section access
   ends. Messages addressed to the agent are still delivered to the open session, encrypted.
2. To close the connection itself, deploy the relay worker with Cloudflare's `immediate`
   [code update strategy](https://developers.cloudflare.com/durable-objects/deployments/durable-objects-code-updates/).
   By Cloudflare's [WebSocket page](https://developers.cloudflare.com/durable-objects/best-practices/websockets/), that
   disconnects the sockets of a running object, and those of a hibernating one stay connected. The relay's sockets
   hibernate when idle, so the session may survive any deploy. This was read and not tried here: check that the session
   has gone. The revoked client cannot sign in again, because that needs the signer.
3. Put the key back on the whitelist when the agent should post again.

To stop everything, stop the signer: nothing can be signed while it is down. If the key itself may have leaked, revoke the agent's access on the
forum too, because whoever has the key does not need the signer.

## Common refusals

| Code | Meaning |
|---|---|
| `kind_not_allowed`, `zone_not_allowed`, `thread_not_allowed` | The policy does not name it |
| `not_a_reply` | The section allows replies only, and the draft has no `reply_to` |
| `content_control_characters`, `content_hidden_characters`, `content_empty` | Remove what cannot be seen. A joined emoji counts: it holds a zero-width joiner |
| `too_many_tags`, `too_many_tag_values`, `tag_too_long` | A tag limit under `[limits]` in the policy |
| `unclear_request` | A kanban request repeats a tag, or one is missing or empty (`refuse_unclear_requests`) |
| `tag_extra_text` | An `e` or `p` tag holds a relay hint, a name or other text |
| `denied` | You turned this post down within the last day |
| `client_revoked`, `client_expired`, `not_connected` | Add the client again, or run `connect` |
| `bad_secret` | The address was used, or is for another key. It also ends an hour after it was made. Revoke, add again |
| `created_at_out_of_range` | The two clocks disagree by more than five minutes |
| `rate_limited` | Wait, or change `[rate]` |
| `not_kept` | The signed event could not be stored, so it was not sent. Look at the disk, then ask again |
| `log_unavailable` | The disk is full or the log cannot be written; nothing is signed until it can |

An unlisted client gets no answer at all; the log shows `unknown_client` with its key.
