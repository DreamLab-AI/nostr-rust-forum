//! The agent's side: ask the signer for a signature, then publish the event.
//!
//! A client holds its own key and never the agent's. It checks what comes
//! back: the signature, the author, and that the kind, tags and content are
//! the ones it asked for.

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use nostr::nips::nip46::NostrConnectURI;
use nostr_bbs_core::{verify_event_strict, NostrEvent};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast::error::RecvError;

use crate::files;
use crate::keys::TransportKey;
use crate::policy::{is_hex32, Draft, KIND_RELAY_AUTH};
use crate::protocol::{self, Request, Response};
use crate::relay::{Relays, SignIn};
use crate::server::{join, now_secs, sign_in_tags};
use crate::{show, Error};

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
    key: Arc<TransportKey>,
    signer: String,
    relays: Arc<Relays>,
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
        let key = Arc::new(key);
        let relays = join(&key, relays).await;
        Ok(Self {
            key,
            signer: signer.to_owned(),
            relays,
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
        let mut incoming = self.relays.messages();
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
                    if let Err(e) = self.relays.send(&event).await {
                        show::note(&format!("request not delivered, trying again: {e}"));
                    }
                }
                notification = incoming.recv() => match notification {
                    Ok(event) => {
                        if let Some(answer) = self.read(&event, &request.id) {
                            return match (answer.result, answer.error) {
                                (_, Some(error)) => Err(Error::Refused(error)),
                                (Some(result), None) => Ok(result),
                                (None, None) => Err(Error::Refused("an empty answer".into())),
                            };
                        }
                    }
                    Err(RecvError::Closed) => {
                        return Err(Error::Network("the relay connection closed".into()));
                    }
                    Err(RecvError::Lagged(_)) => {}
                }
            }
        }
    }

    fn read(&self, event: &NostrEvent, id: &str) -> Option<Response> {
        if event.pubkey != self.signer {
            return None;
        }
        protocol::check_envelope(event, self.key.pubkey(), now_secs()).ok()?;
        protocol::open::<Response>(event, &self.key)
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
    pub fn close(&self) {
        self.relays.close();
    }
}

/// Signs in to a relay as the agent, through the signer.
struct AsAgent {
    remote: Arc<RemoteSigner>,
    agent: String,
}

impl SignIn for AsAgent {
    fn sign_in(
        &self,
        relay: String,
        challenge: String,
    ) -> Pin<Box<dyn Future<Output = Result<NostrEvent, Error>> + Send + '_>> {
        Box::pin(async move {
            let draft = Draft {
                kind: KIND_RELAY_AUTH,
                created_at: now_secs(),
                tags: sign_in_tags(relay, challenge),
                content: String::new(),
            };
            self.remote.sign(&draft, &self.agent, QUICK).await
        })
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
    let agent = event.pubkey.clone();
    let relays = Relays::open(
        &[relay.to_owned()],
        None,
        Arc::new(AsAgent { remote, agent }),
    );
    relays
        .send(event)
        .await
        .map_err(|e| Error::Network(format!("{relay}: {e}")))
}
