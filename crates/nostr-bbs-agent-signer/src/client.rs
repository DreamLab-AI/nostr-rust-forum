//! The agent's side: ask the signer for a signature, then publish the event.
//!
//! A client holds its own key and never the agent's. It checks what comes
//! back: the signature, the author, and that the kind, tags and content are
//! the ones it asked for.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use nostr::nips::nip46::NostrConnectURI;
use nostr::signer::{NostrSigner, SignerBackend, SignerError};
use nostr::util::BoxedFuture;
use nostr::{Event, PublicKey};
use nostr_bbs_core::{verify_event_strict, NostrEvent};
use nostr_relay_pool::{RelayOptions, RelayPool, RelayPoolNotification};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast::error::RecvError;

use crate::files;
use crate::keys::TransportKey;
use crate::policy::{is_hex32, Draft};
use crate::protocol::{self, Request, Response};
use crate::server::{join, now_secs, send};
use crate::Error;

/// The client's key file inside its directory.
pub const CLIENT_KEY_FILE: &str = "client.key";
const CONNECTION_FILE: &str = "connection.json";
/// A request nobody answered is sent again with the same id after this long.
const RESEND_EVERY: Duration = Duration::from_secs(20);
const QUICK: Duration = Duration::from_secs(30);

/// Where a client's signer is. Holds no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connection {
    /// The signer's transport public key.
    pub signer: String,
    /// The relays that carry requests.
    pub relays: Vec<String>,
    /// The agent's public key, as the signer gave it.
    pub agent: String,
}

impl Connection {
    /// Load it from a client's directory.
    ///
    /// # Errors
    ///
    /// If the client has not connected yet.
    pub fn load(client_dir: &Path) -> Result<Self, Error> {
        let path = client_dir.join(CONNECTION_FILE);
        if !path.exists() {
            return Err(Error::Invalid(
                "this client is not connected; run connect first".into(),
            ));
        }
        serde_json::from_str(&files::read_private(&path)?)
            .map_err(|e| Error::Invalid(format!("{}: {e}", path.display())))
    }

    /// Save it in a client's directory.
    ///
    /// # Errors
    ///
    /// If it cannot be written.
    pub fn save(&self, client_dir: &Path) -> Result<(), Error> {
        let text = serde_json::to_string_pretty(self)
            .map_err(|e| Error::Invalid(format!("connection: {e}")))?;
        files::replace_private(&client_dir.join(CONNECTION_FILE), &text)
    }
}

/// A connection to a remote signer.
#[derive(Debug)]
pub struct RemoteSigner {
    key: TransportKey,
    signer: String,
    pool: RelayPool,
}

impl RemoteSigner {
    /// Join the relays a known signer listens on.
    ///
    /// # Errors
    ///
    /// If a relay address is unusable.
    pub async fn open(key: TransportKey, signer: &str, relays: &[String]) -> Result<Self, Error> {
        if !is_hex32(signer) {
            return Err(Error::Invalid(
                "the signer key is not lower-case hex".into(),
            ));
        }
        let pool = join(&key, relays).await?;
        Ok(Self {
            key,
            signer: signer.to_owned(),
            pool,
        })
    }

    /// Use a `bunker://` address once: connect, then ask whom the signer
    /// signs for.
    ///
    /// # Errors
    ///
    /// If the address is malformed or the signer refuses.
    pub async fn connect(key: TransportKey, bunker: &str) -> Result<(Self, Connection), Error> {
        let malformed = || Error::Invalid("that is not a bunker:// address".into());
        let uri = NostrConnectURI::parse(bunker.trim()).map_err(|_| malformed())?;
        if !uri.is_bunker() {
            return Err(malformed());
        }
        let signer = uri
            .remote_signer_public_key()
            .ok_or_else(malformed)?
            .to_hex();
        let relays: Vec<String> = uri.relays().iter().map(ToString::to_string).collect();
        let remote = Self::open(key, &signer, &relays).await?;
        let mut params = vec![signer.clone()];
        params.extend(uri.secret().map(str::to_owned));
        remote.request("connect", params, QUICK).await?;
        let agent = remote.request("get_public_key", vec![], QUICK).await?;
        if !is_hex32(&agent) {
            return Err(Error::Refused("the signer gave no usable key".into()));
        }
        Ok((
            remote,
            Connection {
                signer,
                relays,
                agent,
            },
        ))
    }

    /// Send one request and wait up to `wait` for its answer.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] with the signer's reason, or [`Error::Network`] if
    /// no answer came.
    pub async fn request(
        &self,
        method: &str,
        params: Vec<String>,
        wait: Duration,
    ) -> Result<String, Error> {
        let mut id = [0u8; 16];
        getrandom::getrandom(&mut id).map_err(|e| Error::Key(format!("randomness: {e}")))?;
        let request = Request {
            id: hex::encode(id),
            method: method.to_owned(),
            params,
        };
        let mut incoming = self.pool.notifications();
        let mut resend = tokio::time::interval(RESEND_EVERY);
        let deadline = tokio::time::sleep(wait);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                () = &mut deadline => {
                    return Err(Error::Network(format!(
                        "no answer to {method} in {} seconds", wait.as_secs()
                    )));
                }
                _ = resend.tick() => {
                    let event =
                        protocol::seal(&request, &self.signer, &self.key, now_secs())?;
                    if let Err(e) = send(&self.pool, &event).await {
                        eprintln!("request not delivered, trying again: {e}");
                    }
                }
                notification = incoming.recv() => match notification {
                    Ok(RelayPoolNotification::Event { event, .. }) => {
                        if let Some(answer) = self.read(&event, &request.id) {
                            return match (answer.result, answer.error) {
                                (_, Some(error)) => Err(Error::Refused(error)),
                                (Some(result), None) => Ok(result),
                                (None, None) => Err(Error::Refused("an empty answer".into())),
                            };
                        }
                    }
                    Ok(RelayPoolNotification::Shutdown) | Err(RecvError::Closed) => {
                        return Err(Error::Network("the relay connection closed".into()));
                    }
                    Ok(_) | Err(RecvError::Lagged(_)) => {}
                }
            }
        }
    }

    fn read(&self, event: &Event, id: &str) -> Option<Response> {
        let event = NostrEvent::from_upstream(event);
        if event.pubkey != self.signer {
            return None;
        }
        protocol::check_envelope(&event, self.key.pubkey(), now_secs()).ok()?;
        protocol::open::<Response>(&event, &self.key)
            .ok()
            .filter(|r| r.id == id)
    }

    /// Ask for `draft` to be signed as `agent`, and check the result. The
    /// signer may date an approved draft later than asked, never earlier.
    ///
    /// # Errors
    ///
    /// As [`RemoteSigner::request`], or if the event is not the one asked for.
    pub async fn sign(
        &self,
        draft: &Draft,
        agent: &str,
        wait: Duration,
    ) -> Result<NostrEvent, Error> {
        let template =
            serde_json::to_string(draft).map_err(|e| Error::Invalid(format!("draft: {e}")))?;
        let answer = self.request("sign_event", vec![template], wait).await?;
        let event: NostrEvent = serde_json::from_str(&answer)
            .map_err(|_| Error::Refused("the answer is not an event".into()))?;
        verify_event_strict(&event).map_err(|e| Error::Refused(e.to_string()))?;
        if event.pubkey != agent
            || event.kind != draft.kind
            || event.tags != draft.tags
            || event.content != draft.content
        {
            return Err(Error::Refused(
                "the signer returned a different event".into(),
            ));
        }
        Ok(event)
    }

    /// Leave the relays.
    pub async fn close(&self) {
        self.pool.shutdown().await;
    }
}

/// Lets the relay pool sign in to a relay as the agent, through the signer.
/// Offers signing only.
#[derive(Debug)]
struct SignIn {
    remote: Arc<RemoteSigner>,
    agent: String,
}

fn not_offered<'a>() -> BoxedFuture<'a, Result<String, SignerError>> {
    Box::pin(async { Err(SignerError::from("not offered by this signer")) })
}

impl NostrSigner for SignIn {
    fn backend(&self) -> SignerBackend<'_> {
        SignerBackend::NostrConnect
    }

    fn get_public_key(&self) -> BoxedFuture<'_, Result<PublicKey, SignerError>> {
        Box::pin(async { PublicKey::from_hex(&self.agent).map_err(SignerError::backend) })
    }

    fn sign_event(
        &self,
        unsigned: nostr::UnsignedEvent,
    ) -> BoxedFuture<'_, Result<Event, SignerError>> {
        Box::pin(async move {
            let draft = Draft {
                kind: u64::from(unsigned.kind.as_u16()),
                created_at: unsigned.created_at.as_secs(),
                tags: unsigned
                    .tags
                    .iter()
                    .map(|t| t.as_slice().to_vec())
                    .collect(),
                content: unsigned.content,
            };
            self.remote
                .sign(&draft, &self.agent, QUICK)
                .await
                .map_err(SignerError::backend)?
                .to_upstream()
                .map_err(SignerError::backend)
        })
    }

    fn nip04_encrypt<'a>(
        &'a self,
        _: &'a PublicKey,
        _: &'a str,
    ) -> BoxedFuture<'a, Result<String, SignerError>> {
        not_offered()
    }

    fn nip04_decrypt<'a>(
        &'a self,
        _: &'a PublicKey,
        _: &'a str,
    ) -> BoxedFuture<'a, Result<String, SignerError>> {
        not_offered()
    }

    fn nip44_encrypt<'a>(
        &'a self,
        _: &'a PublicKey,
        _: &'a str,
    ) -> BoxedFuture<'a, Result<String, SignerError>> {
        not_offered()
    }

    fn nip44_decrypt<'a>(
        &'a self,
        _: &'a PublicKey,
        _: &'a str,
    ) -> BoxedFuture<'a, Result<String, SignerError>> {
        not_offered()
    }
}

/// Publish a signed event to one relay. If the relay asks for a sign-in, the
/// signer is asked for one, and its policy decides.
///
/// # Errors
///
/// If the relay cannot be reached or refuses the event.
pub async fn publish(
    event: &NostrEvent,
    relay: &str,
    remote: Arc<RemoteSigner>,
) -> Result<(), Error> {
    let net = |e: &dyn std::fmt::Display| Error::Network(e.to_string());
    let pool = RelayPool::new();
    pool.state()
        .set_signer(Arc::new(SignIn {
            remote,
            agent: event.pubkey.clone(),
        }) as Arc<dyn NostrSigner>)
        .await;
    pool.add_relay(relay, RelayOptions::default())
        .await
        .map_err(|e| net(&e))?;
    pool.try_connect_relay(relay, Duration::from_secs(10))
        .await
        .map_err(|e| net(&e))?;
    let event = event.to_upstream().map_err(|e| net(&e))?;
    let mut last = String::new();
    // The sign-in can finish either side of the first attempt.
    for _ in 0..3 {
        let output = pool.send_event(&event).await.map_err(|e| net(&e))?;
        if !output.success.is_empty() {
            pool.shutdown().await;
            return Ok(());
        }
        last = output
            .failed
            .into_values()
            .next()
            .unwrap_or_else(|| "no answer".into());
        if !last.to_lowercase().contains("auth") {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    pool.shutdown().await;
    Err(Error::Network(format!("{relay} did not take it: {last}")))
}
