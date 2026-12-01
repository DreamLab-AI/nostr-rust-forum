//! Drive several members through one group table on a live house seat,
//! end to end: join, play, verify, bind, pay on the chain, and see the house
//! clear every debt (forum ADR-2041). A test harness for operators, not part
//! of the service.
//!
//! ```text
//! cargo run -p nostr-bbs-poker-citizen --example group_members -- \
//!   --relay wss://… --citizen <hex> --keys a.key,b.key,c.key \
//!   [--producer http://127.0.0.1:3450] [--bb 2] [--open] [--seats 6] \
//!   [--late-payer 1] [--timeout-secs 900]
//! ```
//!
//! Every member checks or calls (a showdown, so chips move between several
//! players). Member 0 opens a table with `--open` when none is listed; the
//! others join the first table with room. `--seats N` makes the members wait
//! until the listed table already holds `N − (number of keys)` players (a
//! browser member, say) before they join, so the table fills to `N`.
//! `--late-payer i` makes member `i` hold its payments back at first and try
//! to open another table, which the house must refuse while it owes; then it
//! pays. The run passes when every member's `Done` verified and bound, every
//! payment it owed was sent with `hand:<root>` and `from:<payer>`, and every
//! member's next offer shows nothing owed. Keys are read from files, never
//! printed.

use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use nostr_bbs_core::gift_wrap::{gift_wrap_kind, unwrap_gift_kind};
use nostr_bbs_poker::fair;
use nostr_bbs_poker::group::{self, AgreedGroup, ReportedGroup};
use nostr_bbs_poker::protocol::{GroupTable, ToCitizen, ToHero, RUMOR_KIND, VERSION};
use nostr_bbs_poker::verify::{verify, Claim, RustEngine};
use nostr_bbs_poker_citizen::chain::{self, Facts};
use nostr_bbs_poker_citizen::ledger::TxOnChain;
use nostr_bbs_poker_citizen::net::{now_secs, Frame, Relay};
use sidestr_agent::AgentKey;
use sidestr_core::document::ChainDocument;
use tokio::time::{sleep, timeout, Instant};
use zeroize::Zeroizing;

#[derive(Parser, Debug, Clone)]
struct Cli {
    /// The forum relay.
    #[arg(long)]
    relay: String,
    /// The house seat's pubkey.
    #[arg(long)]
    citizen: String,
    /// The members' key files, comma-separated.
    #[arg(long)]
    keys: String,
    /// The chain's producer.
    #[arg(long, default_value = "http://127.0.0.1:3450")]
    producer: String,
    /// The pinned chain.
    #[arg(long, default_value = "sidestr:dreamlab")]
    chain_id: String,
    /// The big blind of the table to open.
    #[arg(long, default_value_t = 2)]
    bb: u64,
    /// Member 0 opens a table when none is listed.
    #[arg(long)]
    open: bool,
    /// Join only once the listed table holds this many minus our own count.
    #[arg(long)]
    seats: Option<usize>,
    /// A member that holds its payments back and must be refused a table first.
    #[arg(long)]
    late_payer: Option<usize>,
    /// Give up after this long.
    #[arg(long, default_value_t = 900)]
    timeout_secs: u64,
}

fn read_key(path: &PathBuf) -> Result<(AgentKey, Zeroizing<[u8; 32]>), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let key = AgentKey::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes = hex::decode(text.trim()).map_err(|_| "the key file is not hex".to_string())?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "the key is not 32 bytes".to_string())?;
    Ok((key, Zeroizing::new(arr)))
}

/// What one member saw and did.
#[derive(Debug, Default)]
struct Report {
    pubkey: String,
    seat: Option<u32>,
    seats: usize,
    root: String,
    net: i128,
    paid: Vec<(String, u64, String)>,
    owed_by_others: u64,
    refused_while_owing: bool,
    cleared: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Phase {
    Lobby,
    Joined,
    /// Hand over; payments (if any) to make.
    Settling,
    /// Waiting for the house to show nothing owed.
    Clearing,
}

struct Ctx {
    cli: Cli,
    doc: ChainDocument,
    asset: bitcoin::Txid,
    http: reqwest::Client,
    others: usize,
}

async fn facts(ctx: &Ctx) -> Result<Facts, String> {
    let url = format!(
        "{}/blocks.dat?t={}",
        ctx.cli.producer.trim_end_matches('/'),
        now_secs()
    );
    let dat = ctx
        .http
        .get(url)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .bytes()
        .await
        .map_err(|e| e.to_string())?;
    chain::scan(ctx.doc.clone(), ctx.asset, &dat, Some(now_secs() as u32))
}

/// Pay `amount` to `payee` for hand `root` from `key`, tagged as `payer`'s
/// debt, once any earlier transfer `after` is on the chain (its change is
/// then spendable). Returns the txid.
async fn pay_one(
    ctx: &Ctx,
    key: &AgentKey,
    payer: &str,
    payee: &str,
    amount: u64,
    root: &str,
    after: Option<&str>,
) -> Result<String, String> {
    let deadline = Instant::now() + Duration::from_secs(600);
    loop {
        let f = facts(ctx).await?;
        if after.is_none_or(|t| f.tx_state(t) == TxOnChain::Valid) {
            let memos = vec![
                nostr_bbs_poker::rules::hand_memo(root),
                group::from_memo(payer),
            ];
            let p = chain::build_payment_with(key, &f, &[], payee, amount, &memos, now_secs())?;
            let r = ctx
                .http
                .post(format!("{}/tx", ctx.cli.producer.trim_end_matches('/')))
                .body(p.spend.hex.clone())
                .send()
                .await
                .map_err(|e| e.to_string())?
                .text()
                .await
                .map_err(|e| e.to_string())?;
            sidestr_wallet::deliver::parse_tx_response(&r)
                .map_err(|e| format!("the producer refused: {e}"))?;
            return Ok(p.spend.txid.to_string());
        }
        if Instant::now() > deadline {
            return Err("the earlier transfer never landed".into());
        }
        sleep(Duration::from_secs(10)).await;
    }
}

async fn send(relay: &mut Relay, sk: &[u8; 32], me: &str, to: &str, msg: &ToCitizen) {
    match gift_wrap_kind(sk, me, to, RUMOR_KIND, &msg.to_json()) {
        Ok(w) => {
            if let Err(e) = relay.publish(&w).await {
                eprintln!("{}… publish: {e}", &me[..8]);
            }
        }
        Err(e) => eprintln!("{}… wrap: {e}", &me[..8]),
    }
}

/// Our signed join proof for table `commit` with `nonce`.
fn signed_join(
    sk: &[u8; 32],
    me: &str,
    citizen: &str,
    commit: &str,
    nonce: &str,
) -> Result<group::SignedJoin, String> {
    let key = nostr_bbs_core::keys::signing_key_from_bytes(sk).map_err(|e| e.to_string())?;
    let ev = nostr_bbs_core::event::sign_event(
        nostr_bbs_core::event::UnsignedEvent {
            pubkey: me.to_string(),
            created_at: now_secs(),
            kind: group::JOIN_PROOF_KIND,
            tags: vec![vec!["p".into(), citizen.to_string()]],
            content: group::join_proof_content(commit, nonce),
        },
        &key,
    )
    .map_err(|e| e.to_string())?;
    serde_json::from_value(serde_json::to_value(ev).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())
}

fn nonce() -> String {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).expect("an OS random source");
    hex::encode(b)
}

#[allow(clippy::too_many_lines)]
async fn member(ctx: &Ctx, idx: usize, path: PathBuf) -> Result<Report, String> {
    let (key, sk) = read_key(&path)?;
    let me = hex::encode(key.pubkey().serialize());
    let tag = format!("[m{idx} {}…]", &me[..8]);
    let cli = &ctx.cli;
    let late = cli.late_payer == Some(idx);
    let mut relay = Relay::connect(&cli.relay, &sk, &me).await?;
    relay
        .subscribe_inbox(now_secs().saturating_sub(2 * 86_400 + 3_600))
        .await?;
    let mut rep = Report {
        pubkey: me.clone(),
        ..Report::default()
    };
    let mut phase = Phase::Lobby;
    let mut joined: Option<(String, String, AgreedGroup)> = None; // commit, nonce, agreed
    let mut owe: Vec<(String, u64)> = Vec::new();
    let mut last_hello = Instant::now() - Duration::from_secs(60);
    let mut seen = std::collections::HashSet::new();
    let started = now_secs();
    let mut tried_while_owing = false;
    loop {
        if last_hello.elapsed() > Duration::from_secs(if phase == Phase::Clearing { 20 } else { 8 })
        {
            if phase != Phase::Joined {
                send(
                    &mut relay,
                    &sk,
                    &me,
                    &cli.citizen,
                    &ToCitizen::Hello { v: VERSION },
                )
                .await;
            }
            last_hello = Instant::now();
        }
        let frame = match timeout(Duration::from_secs(5), relay.next()).await {
            Ok(f) => f,
            Err(_) => continue,
        };
        let ev = match frame {
            Frame::Event(ev) => ev,
            Frame::Disconnected => return Err(format!("{tag} relay disconnected")),
            Frame::Ok {
                accepted: false,
                message,
                ..
            } => {
                eprintln!("{tag} relay refused: {message}");
                continue;
            }
            _ => continue,
        };
        if !seen.insert(ev.id.clone()) {
            continue;
        }
        let Ok(u) = unwrap_gift_kind(&ev, &sk, RUMOR_KIND) else {
            continue;
        };
        if u.sender_pubkey != cli.citizen || u.rumor.created_at + 5 < started {
            continue;
        }
        let Ok(msg) = ToHero::parse(&u.rumor.content) else {
            continue;
        };
        match msg {
            ToHero::Offer {
                commit,
                tables,
                groups,
                group_max,
                owed,
                ..
            } => match phase {
                Phase::Lobby => {
                    if group_max < group::MIN_SEATS {
                        return Err(format!("{tag} the house deals no group tables"));
                    }
                    let room = |g: &&GroupTable| {
                        g.players.len() < g.max as usize && !g.players.contains(&me)
                    };
                    let pick = groups
                        .iter()
                        .find(room)
                        .filter(|g| cli.seats.is_none_or(|n| g.players.len() + ctx.others >= n));
                    let (c, bb, max) = match pick {
                        Some(g) => (g.commit.clone(), g.bb, g.max.min(group_max)),
                        None if idx == 0 && cli.open && groups.iter().find(room).is_none() => {
                            (commit.clone(), cli.bb, group_max)
                        }
                        None => continue,
                    };
                    let Some(t) = tables.iter().find(|t| t.bb == bb) else {
                        return Err(format!("{tag} no table at {bb}"));
                    };
                    let n = nonce();
                    send(
                        &mut relay,
                        &sk,
                        &me,
                        &cli.citizen,
                        &ToCitizen::Join {
                            v: VERSION,
                            commit: c.clone(),
                            bb,
                            nonce: n.clone(),
                            proof: Some(signed_join(&sk, &me, &cli.citizen, &c, &n)?),
                        },
                    )
                    .await;
                    println!("{tag} joins {}… at {}/{}", &c[..12], t.sb, t.bb);
                    joined = Some((
                        c,
                        n,
                        AgreedGroup {
                            bb: t.bb,
                            sb: t.sb,
                            buyin: t.buyin,
                            max,
                        },
                    ));
                    phase = Phase::Joined;
                }
                Phase::Settling if late && !tried_while_owing => {
                    // owing, try to open another table: the house must refuse
                    tried_while_owing = true;
                    println!("{tag} tries to open a table while owing {}", owed.len());
                    send(&mut relay, &sk, &me, &cli.citizen, &{
                        let n = nonce();
                        let proof = Some(signed_join(&sk, &me, &cli.citizen, &commit, &n)?);
                        ToCitizen::Join {
                            v: VERSION,
                            commit,
                            bb: cli.bb,
                            nonce: n,
                            proof,
                        }
                    })
                    .await;
                }
                Phase::Clearing => {
                    let mine: u64 = owed.iter().map(|d| d.amount).sum();
                    println!("{tag} offer: owes {} debts ({mine})", owed.len());
                    if owed.is_empty() {
                        rep.cleared = true;
                        return Ok(rep);
                    }
                }
                _ => {}
            },
            ToHero::Group { table } => {
                println!(
                    "{tag} table {}…: {}/{} {}",
                    &table.commit[..12],
                    table.players.len(),
                    table.max,
                    if table.deal_at.is_some() {
                        "(dealing soon)"
                    } else {
                        ""
                    }
                );
            }
            ToHero::Declined { commit, by } => {
                println!("{tag} table {}… closed by {}…", &commit[..12], &by[..8]);
                if joined.as_ref().is_some_and(|(c, _, _)| *c == commit) {
                    joined = None;
                    phase = Phase::Lobby;
                }
            }
            ToHero::Error { message, .. } => {
                println!("{tag} house: {message}");
                if late && tried_while_owing && message.contains("owe") {
                    rep.refused_while_owing = true;
                    // now pay
                    let mut prev: Option<String> = None;
                    for (payee, amount) in owe.clone() {
                        let txid =
                            pay_one(ctx, &key, &me, &payee, amount, &rep.root, prev.as_deref())
                                .await?;
                        println!("{tag} paid {amount} to {}… tx {txid}", &payee[..8]);
                        send(
                            &mut relay,
                            &sk,
                            &me,
                            &cli.citizen,
                            &ToCitizen::Paid {
                                root: rep.root.clone(),
                                txid: txid.clone(),
                                to: Some(payee.clone()),
                            },
                        )
                        .await;
                        rep.paid.push((payee, amount, txid.clone()));
                        prev = Some(txid);
                    }
                    phase = Phase::Clearing;
                }
            }
            ToHero::State {
                commit,
                seat,
                view,
                log,
                players,
                ..
            } => {
                if joined.as_ref().is_none_or(|(c, _, _)| *c != commit) {
                    continue;
                }
                rep.seat = Some(seat);
                rep.seats = players.len();
                if view.phase == "act" && view.to_act == seat as i32 {
                    let s = &view.seats[seat as usize];
                    let call = view.current_bet.saturating_sub(s.street_commit);
                    let action = if call == 0 { "check" } else { "call" };
                    send(
                        &mut relay,
                        &sk,
                        &me,
                        &cli.citizen,
                        &ToCitizen::Act {
                            commit,
                            action: nostr_bbs_poker::engine::Action {
                                seat,
                                action: action.into(),
                                amount: None,
                            },
                            log_len: Some(log.len()),
                        },
                    )
                    .await;
                }
            }
            ToHero::Done {
                commit,
                seat,
                secret,
                nonces,
                seed,
                record,
                root,
                buyin,
                players,
                transfers,
                proofs,
                ..
            } => {
                let Some((c, n, agreed)) = joined.clone() else {
                    continue;
                };
                if c != commit || phase != Phase::Joined {
                    continue;
                }
                if nonces.get(seat as usize) != Some(&n) {
                    return Err(format!("{tag} the house did not deal from our nonce"));
                }
                if !fair::check_commit(&secret, &commit) {
                    return Err(format!("{tag} the secret does not open the commitment"));
                }
                let hand = verify(
                    &RustEngine,
                    &Claim {
                        commit: &commit,
                        secret: &secret,
                        nonces: nonces.clone(),
                        seed: &seed,
                        record: &record,
                        house_seat: None,
                        profile: "tag",
                    },
                )
                .map_err(|e| format!("{tag} replay: {e}"))?;
                let b = group::bind_group(
                    &hand,
                    &record,
                    &me,
                    &cli.citizen,
                    &agreed,
                    &ReportedGroup {
                        commit: &commit,
                        nonces: &nonces,
                        proofs: &proofs,
                        seat,
                        players: &players,
                        buyin,
                        root: &root,
                        transfers: &transfers,
                    },
                    &nostr_bbs_poker_citizen::table::proof_signed,
                )
                .map_err(|e| format!("{tag} bind: {e}"))?;
                rep.root = root.clone();
                rep.net = i128::from(hand.seats[seat as usize].stack) - i128::from(buyin);
                rep.owed_by_others = b.receive.iter().map(|(_, a)| a).sum();
                println!(
                    "{tag} done: seat {seat} of {}, net {}, pays {:?}, is paid {:?} — verified and bound",
                    players.len(),
                    rep.net,
                    b.pay.iter().map(|(p, a)| (format!("{}…", &p[..8]), *a)).collect::<Vec<_>>(),
                    b.receive.iter().map(|(p, a)| (format!("{}…", &p[..8]), *a)).collect::<Vec<_>>()
                );
                owe = b.pay.clone();
                if owe.is_empty() {
                    phase = Phase::Clearing;
                } else if late {
                    phase = Phase::Settling;
                    last_hello = Instant::now() - Duration::from_secs(60);
                } else {
                    let mut prev: Option<String> = None;
                    for (payee, amount) in owe.clone() {
                        let txid =
                            pay_one(ctx, &key, &me, &payee, amount, &root, prev.as_deref()).await?;
                        println!("{tag} paid {amount} to {}… tx {txid}", &payee[..8]);
                        send(
                            &mut relay,
                            &sk,
                            &me,
                            &cli.citizen,
                            &ToCitizen::Paid {
                                root: root.clone(),
                                txid: txid.clone(),
                                to: Some(payee.clone()),
                            },
                        )
                        .await;
                        rep.paid.push((payee, amount, txid.clone()));
                        prev = Some(txid);
                    }
                    phase = Phase::Clearing;
                }
            }
            _ => {}
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), String> {
    let cli = Cli::parse();
    let served = chain::select(&cli.chain_id, None, None)?;
    let http = reqwest::Client::new();
    let doc_json = http
        .get(format!("{}/chain.json", cli.producer.trim_end_matches('/')))
        .send()
        .await
        .map_err(|e| e.to_string())?
        .text()
        .await
        .map_err(|e| e.to_string())?;
    let doc = chain::check_document(served.pin, &doc_json)?;
    let keys: Vec<PathBuf> = cli.keys.split(',').map(PathBuf::from).collect();
    let ctx = std::rc::Rc::new(Ctx {
        others: keys.len(),
        cli: cli.clone(),
        doc,
        asset: served.asset,
        http,
    });
    let local = tokio::task::LocalSet::new();
    let reports = local.run_until(async {
        let mut tasks = Vec::new();
        for (i, k) in keys.into_iter().enumerate() {
            let ctx = ctx.clone();
            tasks.push(tokio::task::spawn_local(async move {
                // stagger, so member 0 opens before the rest look
                sleep(Duration::from_millis(1_500 * i as u64)).await;
                member(&ctx, i, k).await
            }));
        }
        let mut out = Vec::new();
        for t in tasks {
            out.push(t.await.map_err(|e| e.to_string()));
        }
        out
    });
    let reports = timeout(Duration::from_secs(cli.timeout_secs), reports)
        .await
        .map_err(|_| "FAIL: timed out".to_string())?;
    let mut ok = true;
    let mut net = 0i128;
    for r in reports {
        match r {
            Ok(Ok(r)) => {
                net += r.net;
                println!(
                    "member {}…: seat {:?}/{} net {} paid {} transfers, owed by others {}, refused while owing {}, cleared {}",
                    &r.pubkey[..8], r.seat, r.seats, r.net, r.paid.len(), r.owed_by_others,
                    r.refused_while_owing, r.cleared
                );
                if !r.cleared
                    || (cli.late_payer.is_some()
                        && r.paid.is_empty()
                        && r.net < 0
                        && !r.refused_while_owing)
                {
                    ok = false;
                }
            }
            Ok(Err(e)) | Err(e) => {
                println!("member failed: {e}");
                ok = false;
            }
        }
    }
    println!("sum of scripted members' nets: {net}");
    if ok {
        println!("PASS");
        Ok(())
    } else {
        Err("FAIL".into())
    }
}
