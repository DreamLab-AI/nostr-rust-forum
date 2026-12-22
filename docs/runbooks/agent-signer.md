# Running the agent signer

How the owner installs a forum agent's key, starts the signer, authorises a client, approves posts and revokes access.
The decision and its limits are in [ADR-2053](../adr/ADR-2053-a-forum-agent-signs-through-a-policy-enforcing-remote-signer.md).

**Do steps 1 to 3 yourself, on a terminal.** Never paste the private key into a chat, an agent's session, a file or a
command line. `init` refuses to run without a terminal, but it cannot tell whether an agent is driving one.

## Before you start

- **A separate user on the host**, here `agent-signer`. No agent may run as it, or use `sudo` to become it. This is what
  keeps the key away from the agents.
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
then twice for a new passphrase of at least 12 characters. It shows neither. A private key that does not match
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

```ini
[Service]
User=agent-signer
LoadCredentialEncrypted=passphrase:/etc/agent-signer/passphrase.cred
ExecStart=/usr/local/bin/nostr-bbs-agent-signer serve --policy /etc/agent-signer/policy.toml --state /var/lib/agent-signer/state --passphrase-file %d/passphrase
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/agent-signer
```

The signer accepts a passphrase file only if it belongs to its own user or root and nobody else can read it. This unit
has not been run.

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

This prints a `bunker://` address once. It works once, and only for that key, so it may be handed to the agent, which
pastes it into:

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

`post` waits up to an hour (`--wait`), then publishes. If it stopped waiting, run it again with the same draft: it joins
the waiting request, or gets the event already signed. It never makes a second post within a day. A request nobody
answers lapses after a day.

To let allowed posts go out without you, set `approval = "automatic"` in the policy and restart. Do that only once the
drafts have earned it: nothing then checks what a post says.

## 5. Look at the record

```bash
sudo -u agent-signer nostr-bbs-agent-signer status --policy /etc/agent-signer/policy.toml --state /var/lib/agent-signer/state
sudo -u agent-signer nostr-bbs-agent-signer audit --state /var/lib/agent-signer/state --last 20
```

On a file system that supports it, `sudo chattr +a /var/lib/agent-signer/state/audit.jsonl` makes the log append-only
for the signer's own user too.

## 6. Revoke

```bash
sudo -u agent-signer nostr-bbs-agent-signer client revoke --name drafts --state /var/lib/agent-signer/state
```

Its next request is refused, and so is anything of its that was waiting. No restart is needed. To stop everything, stop
the signer: nothing can be signed while it is down. If the key itself may have leaked, revoke the agent's access on the
forum too, because whoever has the key does not need the signer.

## Common refusals

| Code | Meaning |
|---|---|
| `kind_not_allowed`, `zone_not_allowed`, `thread_not_allowed` | The policy does not name it |
| `not_a_reply` | The section allows replies only, and the draft has no `reply_to` |
| `client_revoked`, `client_expired`, `not_connected` | Add the client again, or run `connect` |
| `bad_secret` | The address was used, or is for another key. Revoke, add again |
| `created_at_out_of_range` | The two clocks disagree by more than five minutes |
| `rate_limited` | Wait, or change `[rate]` |
| `log_unavailable` | The disk is full or the log cannot be written; nothing is signed until it can |

An unlisted client gets no answer at all; the log shows `unknown_client` with its key.
