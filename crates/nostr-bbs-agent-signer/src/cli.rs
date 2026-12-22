//! Command-line handling.

use std::io::{IsTerminal, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};
use nostr_bbs_core::event::compute_event_id;
use nostr_bbs_core::UnsignedEvent;
use zeroize::Zeroizing;

use nostr_bbs_agent_signer::approvals::{self, Decision, Waiting};
use nostr_bbs_agent_signer::client::{self, Connection, RemoteSigner, CLIENT_KEY_FILE};
use nostr_bbs_agent_signer::draft::DraftFile;
use nostr_bbs_agent_signer::engine::{Engine, RUNNING_LOCK};
use nostr_bbs_agent_signer::files::{self, Lock};
use nostr_bbs_agent_signer::keys::{self, AgentKeys, TransportKey};
use nostr_bbs_agent_signer::policy::{
    Approval, Draft, Grant, Limits, Permit, Policy, Rate, Zone, POLICY_VERSION,
};
use nostr_bbs_agent_signer::server::{self, now_secs};
use nostr_bbs_agent_signer::{audit, clients, Error};

/// Holds a forum agent's key and signs only what a written policy allows.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Operator: write the policy and encrypt the agent's key, on a terminal.
    Init(Init),
    /// Operator: run the signer.
    Serve(Serve),
    /// Operator: show the policy, the clients and whether the signer runs.
    Status(Operator),
    /// Operator: read the audit log.
    Audit(Audit),
    /// Operator: show the requests waiting for you, in full.
    Pending(State),
    /// Operator: approve a waiting request, on a terminal.
    Approve(Decide),
    /// Operator: turn down a waiting request.
    Deny(Decide),
    /// Operator: authorise, list and revoke clients.
    #[command(subcommand)]
    Client(ClientCommand),
    /// Agent: make this client's own key and print its public half.
    AgentKey(ClientDir),
    /// Agent: connect once, with the address read from standard input.
    Connect(ClientDir),
    /// Agent: have a draft signed, and publish it.
    Post(Post),
}

#[derive(Args)]
struct State {
    /// The signer's private directory.
    #[arg(long)]
    state: PathBuf,
}

#[derive(Args)]
struct Operator {
    /// The policy file.
    #[arg(long)]
    policy: PathBuf,
    #[command(flatten)]
    state: State,
}

#[derive(Clone, Copy, ValueEnum)]
enum ApprovalArg {
    Manual,
    Automatic,
}

#[derive(Args)]
struct Init {
    #[command(flatten)]
    at: Operator,
    /// The agent's public key (64 hex characters). A key that does not match
    /// is refused.
    #[arg(long)]
    agent_pubkey: Option<String>,
    /// A relay to carry signing requests. Repeat for more.
    #[arg(long = "transport-relay")]
    transport_relays: Vec<String>,
    /// A forum relay the agent may sign in to. Repeat for more.
    #[arg(long = "forum-relay")]
    forum_relays: Vec<String>,
    /// A section the agent may reply in, as NAME=CHANNEL_ID. Repeat for more.
    #[arg(long = "zone")]
    zones: Vec<String>,
    /// Whether each post waits for you.
    #[arg(long, value_enum, default_value = "manual")]
    approval: ApprovalArg,
}

#[derive(Args)]
struct Serve {
    #[command(flatten)]
    at: Operator,
    /// Read the passphrase from this file, for a service manager's credential
    /// store. Without it the passphrase is asked for on the terminal.
    #[arg(long)]
    passphrase_file: Option<PathBuf>,
}

#[derive(Args)]
struct Audit {
    #[command(flatten)]
    state: State,
    /// Show only the last entries.
    #[arg(long, default_value_t = 50)]
    last: usize,
    /// Show only this client, by name or key.
    #[arg(long)]
    client: Option<String>,
    /// Print the raw JSON lines.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct Decide {
    #[command(flatten)]
    state: State,
    /// The id shown by `pending`, or its first 8 or more characters.
    id: String,
}

#[derive(Subcommand)]
enum ClientCommand {
    /// Authorise a client's public key and print its connection address once.
    Add {
        #[command(flatten)]
        at: Operator,
        /// A short name for it.
        #[arg(long)]
        name: String,
        /// The public key its `agent-key` command printed.
        #[arg(long)]
        pubkey: String,
        /// Limit it to this zone. Repeat for more. Default: every zone.
        #[arg(long = "zone")]
        zones: Vec<String>,
        /// Limit it to this kind. Repeat for more. Name 22242 too if it must
        /// sign in to the forum relay.
        #[arg(long = "kind")]
        kinds: Vec<u64>,
        /// End its permission after this many days.
        #[arg(long)]
        days: Option<u64>,
    },
    /// List the clients.
    List(State),
    /// Revoke a client. Takes effect at its next request.
    Revoke {
        #[command(flatten)]
        state: State,
        /// The client's name.
        #[arg(long)]
        name: String,
    },
}

#[derive(Args)]
struct ClientDir {
    /// This client's private directory.
    #[arg(long)]
    client: PathBuf,
}

#[derive(Args)]
struct Post {
    #[command(flatten)]
    client: ClientDir,
    /// The draft file (TOML).
    #[arg(long)]
    draft: PathBuf,
    /// The relay to publish to.
    #[arg(long, required_unless_present = "dry_run")]
    relay: Option<String>,
    /// Print the unsigned event and the policy's verdict. Contacts nobody.
    #[arg(long)]
    dry_run: bool,
    /// The policy file to judge a dry run with.
    #[arg(long)]
    policy: Option<PathBuf>,
    /// Seconds to wait for the signature, which may need the owner.
    #[arg(long, default_value_t = 3600)]
    wait: u64,
}

pub(crate) fn main() -> ExitCode {
    // No core dumps, and no debugger or /proc/<pid>/mem from the same user.
    #[cfg(target_os = "linux")]
    if let Err(e) =
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
    {
        eprintln!("could not turn off core dumps: {e}");
        return ExitCode::from(2);
    }
    match run(Cli::parse().command) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}

fn run(command: Command) -> Result<ExitCode, Error> {
    match command {
        Command::Init(args) => init(&args),
        Command::Serve(args) => serve(&args),
        Command::Status(args) => status(&args),
        Command::Audit(args) => show_audit(&args),
        Command::Pending(args) => pending(&args.state),
        Command::Approve(args) => approve(&args),
        Command::Deny(args) => {
            let item = find_waiting(&args.state.state, &args.id)?;
            approvals::decide(&args.state.state, &item.id, Decision::Deny)?;
            println!("Turned down {}.", item.id);
            Ok(())
        }
        Command::Client(command) => client_command(command),
        Command::AgentKey(args) => agent_key(&args.client),
        Command::Connect(args) => runtime()?.block_on(connect(&args.client)),
        Command::Post(args) => return post(&args),
    }?;
    Ok(ExitCode::SUCCESS)
}

fn runtime() -> Result<tokio::runtime::Runtime, Error> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| Error::Io(format!("runtime: {e}")))
}

fn require_terminal(what: &str) -> Result<(), Error> {
    if std::io::stdin().is_terminal() && std::io::stderr().is_terminal() {
        Ok(())
    } else {
        Err(Error::Invalid(format!(
            "{what} must be run by a person on a terminal"
        )))
    }
}

/// Ask on the terminal, without echo.
fn ask_secret(prompt: &str) -> Result<Zeroizing<String>, Error> {
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|e| Error::Io(format!("terminal: {e}")))
}

fn load_policy(path: &Path) -> Result<Policy, Error> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| Error::Io(format!("could not read {}: {e}", path.display())))?;
    Policy::parse(&text)
}

fn init(args: &Init) -> Result<(), Error> {
    require_terminal("init")?;
    let existing = args.at.policy.exists();
    let policy = if existing {
        if !(args.transport_relays.is_empty()
            && args.zones.is_empty()
            && args.forum_relays.is_empty())
        {
            return Err(Error::Invalid(format!(
                "{} exists; edit it, or leave out the relay and zone options",
                args.at.policy.display()
            )));
        }
        let policy = load_policy(&args.at.policy)?;
        if args
            .agent_pubkey
            .as_ref()
            .is_some_and(|k| *k != policy.agent_pubkey)
        {
            return Err(Error::Invalid("the policy names another agent key".into()));
        }
        policy
    } else {
        new_policy(args)?
    };
    files::create_private_dir(&args.at.state.state)?;

    eprintln!("Agent public key: {}", policy.agent_pubkey);
    let typed = ask_secret("Agent's private key (nsec or hex; not shown): ")?;
    let secret = keys::parse_secret(&typed)?;
    drop(typed);
    if keys::public_key_of(&secret) != policy.agent_pubkey {
        return Err(Error::Key(
            "that private key belongs to another public key; nothing was written".into(),
        ));
    }
    let passphrase = ask_secret("New passphrase for the key file (not shown): ")?;
    if *passphrase != *ask_secret("The same passphrase again: ")? {
        return Err(Error::Key(
            "the passphrases differ; nothing was written".into(),
        ));
    }
    let transport = keys::install(
        &args.at.state.state,
        &secret,
        &passphrase,
        keys::DEFAULT_LOG_N,
    )?;
    if !existing {
        write_policy(&args.at.policy, &policy)?;
        println!(
            "Policy written to {}. Read it now.",
            args.at.policy.display()
        );
    }
    println!("The key is encrypted in {}.", args.at.state.state.display());
    println!("Signer's transport key: {transport}");
    Ok(())
}

fn new_policy(args: &Init) -> Result<Policy, Error> {
    let zones = args
        .zones
        .iter()
        .map(|z| {
            let (name, channel) = z
                .split_once('=')
                .ok_or_else(|| Error::Invalid(format!("--zone {z}: write NAME=CHANNEL_ID")))?;
            Ok(Zone {
                name: name.to_owned(),
                channel: channel.to_owned(),
                kinds: vec![42],
                threads: Vec::new(),
                replies_only: true,
            })
        })
        .collect::<Result<_, Error>>()?;
    let policy = Policy {
        version: POLICY_VERSION,
        agent_pubkey: args
            .agent_pubkey
            .clone()
            .ok_or_else(|| Error::Invalid("--agent-pubkey is needed for a new policy".into()))?,
        transport_relays: args.transport_relays.clone(),
        auth_relays: args.forum_relays.clone(),
        approval: match args.approval {
            ApprovalArg::Manual => Approval::Manual,
            ApprovalArg::Automatic => Approval::Automatic,
        },
        approval_timeout_secs: 86_400,
        extra_kinds: Vec::new(),
        limits: Limits::default(),
        rate: Rate::default(),
        zones,
    };
    // Through text and back, so what is written is known to load.
    Policy::parse(&policy_text(&policy)?)
}

fn policy_text(policy: &Policy) -> Result<String, Error> {
    let body = toml::to_string(policy).map_err(|e| Error::Invalid(format!("policy: {e}")))?;
    Ok(format!(
        "# What the signer may sign. Anything not named here is refused.\n\
         # The signer reads this file when it starts; restart it after an edit.\n\n{body}"
    ))
}

/// The policy is not secret, so an agent may read it for a dry run.
fn write_policy(path: &Path, policy: &Policy) -> Result<(), Error> {
    files::create_private(path, &policy_text(policy)?)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| Error::Io(format!("{}: {e}", path.display())))
}

fn serve(args: &Serve) -> Result<(), Error> {
    let policy = load_policy(&args.at.policy)?;
    let state = &args.at.state.state;
    files::check_private_dir(state)?;
    let passphrase = match &args.passphrase_file {
        Some(path) => {
            let text = files::read_private(path)?;
            Zeroizing::new(text.trim_end_matches(['\r', '\n']).to_owned())
        }
        None => {
            require_terminal("serve without --passphrase-file")?;
            ask_secret("Passphrase for the key file (not shown): ")?
        }
    };
    let keys = AgentKeys::open(state, &passphrase)?;
    drop(passphrase);
    let engine = Engine::start(state, policy, keys, now_secs())?;
    runtime()?.block_on(async {
        use tokio::signal::unix::{signal, SignalKind};
        let fail = |e| Error::Io(format!("signals: {e}"));
        let mut term = signal(SignalKind::terminate()).map_err(fail)?;
        let mut int = signal(SignalKind::interrupt()).map_err(fail)?;
        eprintln!(
            "Signing for {} by policy {}. Stop with Ctrl-C.",
            engine.policy().agent_pubkey,
            args.at.policy.display()
        );
        server::serve(engine, async move {
            tokio::select! { _ = term.recv() => {}, _ = int.recv() => {} }
        })
        .await
    })
}

fn status(args: &Operator) -> Result<(), Error> {
    let policy = load_policy(&args.policy)?;
    let state = &args.state.state;
    files::check_private_dir(state)?;
    let now = now_secs();
    let running = Lock::attempt(&state.join(RUNNING_LOCK))?.is_none();
    println!("Signer:    {}", if running { "running" } else { "stopped" });
    println!("Agent:     {}", policy.agent_pubkey);
    println!(
        "Key file:  {}",
        if state.join(keys::AGENT_KEY_FILE).exists() {
            "installed"
        } else {
            "missing; run init"
        }
    );
    println!("Requests:  {}", policy.transport_relays.join(", "));
    println!("Sign-in:   {}", or_none(&policy.auth_relays.join(", ")));
    println!(
        "Approval:  {}",
        match policy.approval {
            Approval::Manual => "manual: every post waits for you",
            Approval::Automatic => "automatic: allowed posts are signed at once",
        }
    );
    for zone in &policy.zones {
        println!(
            "Zone:      {} kinds {:?}, {}{}",
            zone.name,
            zone.kinds,
            if zone.replies_only {
                "replies only"
            } else {
                "may open topics"
            },
            if zone.threads.is_empty() {
                String::new()
            } else {
                format!(", {} named threads", zone.threads.len())
            }
        );
    }
    if !policy.extra_kinds.is_empty() {
        println!(
            "Extra:     kinds {:?}, each waits for you",
            policy.extra_kinds
        );
    }
    let list = clients::load(state)?;
    for client in &list {
        println!("Client:    {} ({})", client.name, client.state(now));
    }
    if list.is_empty() {
        println!("Client:    none");
    }
    println!("Waiting:   {}", approvals::list(state)?.len());
    let (entries, unreadable) = audit::read(state)?;
    println!(
        "Log:       {} entries, {unreadable} unreadable",
        entries.len()
    );
    Ok(())
}

fn or_none(s: &str) -> &str {
    if s.is_empty() {
        "none"
    } else {
        s
    }
}

fn show_audit(args: &Audit) -> Result<(), Error> {
    let state = &args.state.state;
    files::check_private_dir(state)?;
    let (entries, unreadable) = audit::read(state)?;
    let wanted: Vec<_> = entries
        .iter()
        .filter(|e| {
            args.client
                .as_ref()
                .is_none_or(|c| e.client.as_ref() == Some(c) || e.client_name.as_ref() == Some(c))
        })
        .collect();
    for entry in &wanted[wanted.len().saturating_sub(args.last)..] {
        if args.json {
            let line = serde_json::to_string(entry)
                .map_err(|e| Error::Invalid(format!("audit entry: {e}")))?;
            println!("{line}");
            continue;
        }
        let text = |v: &Option<String>| v.clone().unwrap_or_else(|| "-".into());
        println!(
            "{} {:<9} {} {} kind {} zone {} event {}{}",
            entry.at,
            format!("{:?}", entry.verdict).to_lowercase(),
            entry
                .client_name
                .clone()
                .or_else(|| entry.client.clone())
                .unwrap_or_else(|| "-".into()),
            text(&entry.method),
            entry.kind.map_or_else(|| "-".into(), |k| k.to_string()),
            text(&entry.zone),
            text(&entry.event_id),
            entry
                .reason
                .as_ref()
                .map(|r| format!(" ({r})"))
                .unwrap_or_default(),
        );
    }
    if unreadable > 0 {
        eprintln!("{unreadable} lines could not be read");
    }
    Ok(())
}

fn show_waiting(state: &Path, item: &Waiting) -> Result<(), Error> {
    let name = clients::load(state)?
        .into_iter()
        .find(|c| c.pubkey == item.client)
        .map_or_else(|| "unknown".into(), |c| c.name);
    println!("Request {}", item.id);
    println!(
        "  from {name}, kind {}, zone {}, queued at {}",
        item.draft.kind,
        item.zone.as_deref().unwrap_or("none"),
        item.queued_at
    );
    for tag in &item.draft.tags {
        println!("  tag {tag:?}");
    }
    for line in item.draft.content.lines() {
        println!("  | {line}");
    }
    Ok(())
}

fn pending(state: &Path) -> Result<(), Error> {
    files::check_private_dir(state)?;
    let items = approvals::list(state)?;
    for item in &items {
        show_waiting(state, item)?;
        println!();
    }
    println!("{} waiting", items.len());
    Ok(())
}

fn find_waiting(state: &Path, prefix: &str) -> Result<Waiting, Error> {
    files::check_private_dir(state)?;
    if prefix.len() < 8 {
        return Err(Error::Invalid(
            "give at least 8 characters of the id".into(),
        ));
    }
    let mut found = approvals::list(state)?
        .into_iter()
        .filter(|w| w.id.starts_with(prefix));
    match (found.next(), found.next()) {
        (Some(item), None) => Ok(item),
        (None, _) => Err(Error::Invalid(format!("nothing is waiting under {prefix}"))),
        _ => Err(Error::Invalid("more than one request matches".into())),
    }
}

fn approve(args: &Decide) -> Result<(), Error> {
    require_terminal("approve")?;
    let state = &args.state.state;
    let item = find_waiting(state, &args.id)?;
    show_waiting(state, &item)?;
    eprint!("Sign this as the agent? Type yes: ");
    std::io::stderr().flush().ok();
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|e| Error::Io(format!("terminal: {e}")))?;
    if answer.trim() != "yes" {
        println!("Not approved. It is still waiting.");
        return Ok(());
    }
    approvals::decide(state, &item.id, Decision::Approve)?;
    println!("Approved. The running signer signs it within a few seconds.");
    Ok(())
}

fn client_command(command: ClientCommand) -> Result<(), Error> {
    match command {
        ClientCommand::Add {
            at,
            name,
            pubkey,
            zones,
            kinds,
            days,
        } => {
            let policy = load_policy(&at.policy)?;
            let state = &at.state.state;
            files::check_private_dir(state)?;
            let now = now_secs();
            let some = |empty: bool| (!empty).then_some(());
            let uri = clients::add(
                state,
                &policy,
                &keys::transport_pubkey(state)?,
                clients::NewClient {
                    name,
                    pubkey,
                    grant: Grant {
                        zones: some(zones.is_empty()).map(|()| zones),
                        kinds: some(kinds.is_empty()).map(|()| kinds),
                    },
                    expires_at: days.map(|d| now.saturating_add(d.saturating_mul(86_400))),
                },
                now,
            )?;
            eprintln!("Connection address, shown once. It works once, for that key only:");
            println!("{uri}");
            Ok(())
        }
        ClientCommand::List(args) => {
            files::check_private_dir(&args.state)?;
            for c in clients::load(&args.state)? {
                let zones = c.grant.zones.as_ref().map_or("all".into(), |z| z.join(","));
                let kinds = c
                    .grant
                    .kinds
                    .as_ref()
                    .map_or("all".into(), |k| format!("{k:?}"));
                println!(
                    "{} {} {} zones {zones} kinds {kinds}",
                    c.name,
                    c.pubkey,
                    c.state(now_secs())
                );
            }
            Ok(())
        }
        ClientCommand::Revoke { state, name } => {
            files::check_private_dir(&state.state)?;
            clients::revoke(&state.state, &name, now_secs())?;
            println!("Revoked {name}. Its next request is refused.");
            Ok(())
        }
    }
}

fn agent_key(dir: &Path) -> Result<(), Error> {
    files::create_private_dir(dir)?;
    let path = dir.join(CLIENT_KEY_FILE);
    let key = if path.exists() {
        TransportKey::load(&path)?
    } else {
        let key = TransportKey::generate()?;
        key.store(&path)?;
        key
    };
    println!("{}", key.pubkey());
    Ok(())
}

async fn connect(dir: &Path) -> Result<(), Error> {
    let key = TransportKey::load(&dir.join(CLIENT_KEY_FILE))?;
    // Standard input keeps the secret out of the process list.
    eprintln!("Paste the bunker:// address, then press Enter:");
    let mut uri = Zeroizing::new(String::new());
    std::io::stdin()
        .read_line(&mut uri)
        .map_err(|e| Error::Io(format!("standard input: {e}")))?;
    let (remote, connection) = RemoteSigner::connect(key, &uri).await?;
    connection.save(dir)?;
    remote.close().await;
    println!("Connected. The signer signs for {}.", connection.agent);
    Ok(())
}

fn read_draft(path: &Path) -> Result<Draft, Error> {
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(1024 * 1024).read_to_string(&mut text))
        .map_err(|e| Error::Io(format!("could not read {}: {e}", path.display())))?;
    Ok(DraftFile::parse(&text)?.to_draft(now_secs()))
}

fn post(args: &Post) -> Result<ExitCode, Error> {
    let draft = read_draft(&args.draft)?;
    if args.dry_run {
        return dry_run(args, &draft);
    }
    let relay = args.relay.clone().unwrap_or_default();
    let dir = &args.client.client;
    let connection = Connection::load(dir)?;
    let key = TransportKey::load(&dir.join(CLIENT_KEY_FILE))?;
    runtime()?.block_on(async {
        let remote =
            Arc::new(RemoteSigner::open(key, &connection.signer, &connection.relays).await?);
        eprintln!("Asked for a signature. If the owner must approve, this waits.");
        let event = remote
            .sign(&draft, &connection.agent, Duration::from_secs(args.wait))
            .await?;
        client::publish(&event, &relay, Arc::clone(&remote)).await?;
        remote.close().await;
        println!("Published {}", event.id);
        Ok(ExitCode::SUCCESS)
    })
}

fn dry_run(args: &Post, draft: &Draft) -> Result<ExitCode, Error> {
    let policy = args.policy.as_deref().map(load_policy).transpose()?;
    let agent = match &policy {
        Some(policy) => policy.agent_pubkey.clone(),
        None => Connection::load(&args.client.client)?.agent,
    };
    let unsigned = UnsignedEvent {
        pubkey: agent,
        created_at: draft.created_at,
        kind: draft.kind,
        tags: draft.tags.clone(),
        content: draft.content.clone(),
    };
    let text = serde_json::to_string_pretty(&unsigned)
        .map_err(|e| Error::Invalid(format!("event: {e}")))?;
    println!("{text}");
    println!("Event id: {}", hex::encode(compute_event_id(&unsigned)));
    let Some(policy) = policy else {
        println!("Verdict: unknown. Give --policy to judge it.");
        return Ok(ExitCode::SUCCESS);
    };
    // The client's own grant is the signer's to know, so this judges the policy.
    let grant = Grant {
        zones: None,
        kinds: policy
            .extra_kinds
            .contains(&draft.kind)
            .then(|| vec![draft.kind]),
    };
    Ok(match policy.evaluate(draft, &grant, now_secs()) {
        Ok(permit) => {
            let place = match &permit {
                Permit::Post { zone, .. } => format!(" in zone {zone}"),
                _ => String::new(),
            };
            let then = if permit.needs_approval() {
                "after the owner approves it"
            } else {
                "at once"
            };
            println!("Verdict: allowed{place}, signed {then}.");
            println!("Not checked: this client's own limits, rate limits and duplicates.");
            ExitCode::SUCCESS
        }
        Err(refusal) => {
            println!("Verdict: refused, {refusal}.");
            ExitCode::from(1)
        }
    })
}
