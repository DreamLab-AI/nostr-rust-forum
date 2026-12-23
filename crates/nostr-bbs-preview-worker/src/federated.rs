//! Encrypted request/reply with the operator's public-only metadata fetcher.
use crate::parse::OgCachePayload;
use futures_util::{
    future::{select, Either},
    StreamExt,
};
use nostr::prelude::{
    Event, EventBuilder, Keys, Kind, PublicKey, RelayUrl, Tag, Timestamp, UnwrappedGift,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;
use worker::{
    ws_events::WebsocketEvent, Delay, Env, Error, Method, Request, Result, Url, WebSocket,
};

const TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Deserialize)]
struct Reply {
    v: u8,
    id: String,
    status: String,
    title: Option<String>,
    description: Option<String>,
    site_name: Option<String>,
}

fn matching_reply(gift: &UnwrappedGift, peer: PublicKey, id: &str) -> Option<Reply> {
    if gift.sender != peer || gift.rumor.kind != Kind::PrivateDirectMessage {
        return None;
    }
    let reply: Reply = serde_json::from_str(&gift.rumor.content).ok()?;
    (reply.id == id && reply.v == 1).then_some(reply)
}

pub(crate) async fn fetch(env: &Env, url: &str) -> Result<OgCachePayload> {
    let request = Box::pin(exchange(env, url));
    match select(request, Box::pin(Delay::from(TIMEOUT))).await {
        Either::Left((result, _)) => result,
        Either::Right(_) => Err(Error::from("Preview service timed out")),
    }
}

struct Connection(WebSocket);
impl Drop for Connection {
    fn drop(&mut self) {
        let _ = self.0.close(Some(1000), Some("done"));
    }
}

async fn exchange(env: &Env, url: &str) -> Result<OgCachePayload> {
    let relay = RelayUrl::parse(&env.var("PREVIEW_RELAY_URL")?.to_string())
        .map_err(|_| Error::from("Invalid preview relay"))?;
    let keys = Keys::parse(&env.secret("PREVIEW_SERVICE_KEY")?.to_string())
        .map_err(|_| Error::from("Invalid preview identity"))?;
    let peer = PublicKey::parse(&env.var("PREVIEW_FETCHER_PUBKEY")?.to_string())
        .map_err(|_| Error::from("Invalid preview peer"))?;
    let mut nonce = [0u8; 32];
    getrandom::getrandom(&mut nonce).map_err(|_| Error::from("Randomness unavailable"))?;
    let id = nonce.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let deadline = Timestamp::now().as_secs() + TIMEOUT.as_secs();
    let content = json!({"v":1,"id":id,"url":url,"deadline":deadline}).to_string();
    let rumor = EventBuilder::private_msg_rumor(peer, content).build(keys.public_key());
    let wrap = EventBuilder::gift_wrap(
        &keys,
        &peer,
        rumor,
        [Tag::expiration(Timestamp::from(deadline))],
    )
    .await
    .map_err(|_| Error::from("Cannot seal preview request"))?;
    let mut endpoint = Url::parse(relay.as_str())?;
    endpoint
        .set_scheme("https")
        .map_err(|_| Error::from("Invalid relay endpoint"))?;
    let mut req = Request::new(endpoint.as_str(), Method::Get)?;
    req.headers_mut()?.set("Upgrade", "websocket")?;
    let response = env.service("PREVIEW_RELAY")?.fetch_request(req).await?;
    let socket = Connection(response.websocket().ok_or("Preview relay unavailable")?);
    let mut events = socket.0.events()?;
    socket.0.accept()?;
    let mut auth_id = None;
    let mut subscribed = false;
    while let Some(event) = events.next().await {
        let WebsocketEvent::Message(msg) = event? else {
            break;
        };
        let Some(text) = msg.text().filter(|s| s.len() <= 65536) else {
            continue;
        };
        let frame: Value = serde_json::from_str(&text)?;
        match frame[0].as_str() {
            Some("AUTH") if auth_id.is_none() => {
                let challenge = frame[1].as_str().ok_or("Missing relay challenge")?;
                let auth = EventBuilder::auth(challenge, relay.clone())
                    .sign_with_keys(&keys)
                    .map_err(|_| Error::from("Cannot authenticate preview identity"))?;
                auth_id = Some(auth.id.to_hex());
                socket.0.send(&json!(["AUTH", auth]))?;
            }
            Some("OK") if frame[2] == false => return Err("Preview relay refused request".into()),
            Some("OK") if !subscribed && auth_id.as_deref().is_some_and(|a| frame[1] == a) => {
                socket.0.send(&json!(["REQ","reply",{"kinds":[1059],"#p":[keys.public_key().to_hex()],"limit":0}]))?;
                subscribed = true;
            }
            Some("EOSE") if frame[1] == "reply" && subscribed => {
                socket.0.send(&json!(["EVENT", wrap]))?;
            }
            Some("CLOSED") => return Err("Preview subscription closed".into()),
            Some("EVENT") if frame[1] == "reply" && subscribed => {
                let Ok(event) = serde_json::from_value::<Event>(frame[2].clone()) else {
                    continue;
                };
                if event.verify().is_err() {
                    continue;
                }
                let Ok(gift) = UnwrappedGift::from_gift_wrap(&keys, &event).await else {
                    continue;
                };
                let Some(reply) = matching_reply(&gift, peer, &id) else {
                    continue;
                };
                if reply.status != "ok" {
                    return Err("Metadata unavailable".into());
                }
                return Ok(OgCachePayload {
                    r#type: "opengraph".into(),
                    url: url.into(),
                    domain: Url::parse(url)?.host_str().unwrap_or_default().into(),
                    favicon: String::new(),
                    image: None,
                    title: reply.title,
                    description: reply.description,
                    site_name: reply.site_name,
                });
            }
            _ => {}
        }
    }
    Err("Preview relay disconnected".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_expected_sender_kind_version_and_request_can_complete_a_job() {
        let peer = Keys::generate().public_key();
        let other = Keys::generate().public_key();
        let make = |kind, version| UnwrappedGift {
            sender: peer,
            rumor: EventBuilder::new(
                kind,
                json!({"v":version,"id":"this","status":"ok","title":"Example Domain"}).to_string(),
            )
            .build(peer),
        };
        let reply = make(Kind::PrivateDirectMessage, 1);
        assert_eq!(
            matching_reply(&reply, peer, "this")
                .unwrap()
                .title
                .as_deref(),
            Some("Example Domain")
        );
        assert!(matching_reply(&reply, other, "this").is_none());
        assert!(matching_reply(&reply, peer, "different").is_none());
        assert!(matching_reply(&make(Kind::TextNote, 1), peer, "this").is_none());
        assert!(matching_reply(&make(Kind::PrivateDirectMessage, 2), peer, "this").is_none());
    }
}
