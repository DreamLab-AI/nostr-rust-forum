# nostr-bbs-agent-signer

A remote signer (NIP-46) for a forum agent. It holds the agent's key, signs only what a written policy allows, and
writes every request to a log. The agents that draft posts never see the key.

Decision record: [ADR-2053](../../docs/adr/ADR-2053-a-forum-agent-signs-through-a-policy-enforcing-remote-signer.md).
Operator steps: [runbook](../../docs/runbooks/agent-signer.md).

## Commands

| Who | Command | What it does |
|---|---|---|
| Operator | `init` | Asks for the agent's private key on a terminal, encrypts it (NIP-49), writes a policy |
| Operator | `serve` | Runs the signer |
| Operator | `status`, `audit` | Shows the policy, clients and log |
| Operator | `pending`, `approve`, `deny` | Reads and answers waiting requests, page by page, in a terminal at least 76 columns wide |
| Operator | `client add`, `client list`, `client revoke` | Says who may ask |
| Agent | `agent-key`, `connect` | Makes the client's own key and connects once |
| Agent | `post` | Has a draft signed and publishes it; `--dry-run` shows the event and the verdict |

## Policy

```toml
version = 1
agent_pubkey = "<64 hex>"
transport_relays = ["wss://relay.example"]   # carries the signing requests
auth_relays = ["wss://forum-relay.example"]  # the agent may sign in here
approval = "manual"                          # or "automatic"
approval_timeout_secs = 86400                # an unanswered request ends after a day
approval_valid_secs = 900                    # an approval not acted on lapses
approve_with_passphrase = false              # if true, each approval needs the passphrase
allow_hidden_characters = false              # if true, approval writes them out
extra_kinds = []                             # each always waits for the owner
refuse_unclear_requests = false              # if true, no kanban request with a repeated or empty tag

[limits]
max_content_bytes = 4000
max_mentions = 2
max_tags = 8
max_tag_values = 16      # in one tag, its name included
max_tag_value_bytes = 256

[rate]
per_minute = 3
per_hour = 20
per_day = 60

[[zone]]
name = "support"
channel = "<section id>"
kinds = [42]          # any of 1, 7 and 42; 7 (reactions) needs threads
threads = []          # if not empty, only replies to these
replies_only = true
```

The file and the directories above it must be writable by nobody but the signer's user and root.

Anything not named is refused. An unknown field stops the file from loading. Kind 31403 (governance decisions) and kind
24133 (signing messages) are never signed.

## Draft

```toml
channel = "<section id>"
reply_to = "<id of the topic's opening post>"
mentions = ["<public key of the person answered>"]
content = """
Thanks for the report. Which browser is it?
"""
```

## As a library

`policy::Policy::evaluate` judges a draft with no I/O. `engine::Engine` is the signer with no network: one encrypted
event in, at most one out. `server::serve` puts it on relays, and `client::RemoteSigner` is the other end. Any NIP-46
client can connect; the tests use one built from the message types of the `nostr` crate. `show` is the only way the
program prints.

Unix only. Licence: AGPL-3.0-only. Not published.
