//! Browser interactive session attach client for Stratum workspaces (D28).
//!
//! Two-step handshake against any federated Stratum node:
//! 1. `POST https://<node>/api/v1/sessions/attach` (NIP-98 signed,
//!    redirect-refused) -> single-use 30-second [`SessionAttachTicket`].
//! 2. `wss://<node>/api/v1/sessions/stream` with `Sec-WebSocket-Protocol`:
//!    `["stratum.attach.v1", "stratum.ticket.<64-hex>"]`.

#[cfg(target_arch = "wasm32")]
use nostr_bbs_config::stratum::StratumNode;
#[cfg(target_arch = "wasm32")]
use nostr_bbs_core::signer::Signer;
use serde::{Deserialize, Serialize};

use super::mesh::MeshNode;
use super::StratumUrl;
#[cfg(target_arch = "wasm32")]
use super::{Budget, StratumRequest};

/// WebSocket subprotocol negotiated with `stratum-gate` / `stratum-controller`.
pub const ATTACH_WS_SUBPROTOCOL: &str = "stratum.attach.v1";

/// Prefix of the second `Sec-WebSocket-Protocol` token carrying the ticket.
pub const ATTACH_WS_TICKET_PREFIX: &str = "stratum.ticket.";

/// Request body of `POST /api/v1/sessions/attach`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionAttachRequest {
    /// Initial terminal width in columns.
    pub cols: u16,
    /// Initial terminal height in rows.
    pub rows: u16,
    /// Private tmux session name (defaults to `"main"`).
    pub session: String,
}

/// Response body of `POST /api/v1/sessions/attach`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionAttachTicket {
    /// Single-use 64 lower-case hex attach ticket.
    pub ticket: String,
    /// Assigned workspace slot name.
    pub slot: String,
    /// Tmux session name.
    pub session: String,
    /// Expiry timestamp (Unix seconds).
    pub expires_at: u64,
    /// Whether an existing worker container was reused.
    #[serde(default)]
    pub reused: Option<bool>,
    /// The gate advertised speech for this member at attach time. Requests still require authorization.
    #[serde(default)]
    pub voice: bool,
}

/// Text-frame control message sent from client to server over the WebSocket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SessionControl {
    /// Terminal resize notification.
    Resize {
        /// New width in columns.
        cols: u16,
        /// New height in rows.
        rows: u16,
    },
}

/// Returns `true` when `ticket` is 64 lower-case hexadecimal digits.
pub fn is_valid_ticket_hex(ticket: &str) -> bool {
    ticket.len() == 64
        && ticket
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Builds the two-element `Sec-WebSocket-Protocol` list for browser attach.
pub fn browser_ws_protocols(ticket: &str) -> Option<[String; 2]> {
    if !is_valid_ticket_hex(ticket) {
        return None;
    }
    Some([
        ATTACH_WS_SUBPROTOCOL.to_owned(),
        format!("{ATTACH_WS_TICKET_PREFIX}{ticket}"),
    ])
}

/// Serializes a resize control message to JSON text for `WebSocket::send_with_str`.
pub fn resize_control_json(cols: u16, rows: u16) -> String {
    serde_json::to_string(&SessionControl::Resize {
        cols: cols.clamp(10, 1000),
        rows: rows.clamp(4, 1000),
    })
    .unwrap_or_else(|_| r#"{"type":"resize","cols":80,"rows":24}"#.to_owned())
}

/// Builds the exact signed URL for `POST /api/v1/sessions/attach` on `node`.
pub fn attach_url(node: &MeshNode) -> StratumUrl {
    StratumUrl::from_trusted_raw(node.session_attach_url())
}

#[cfg(any(target_arch = "wasm32", test))]
fn attach_failure(error: super::Failure) -> String {
    use super::Failure;
    match error {
        Failure::OriginNotAllowed => "The node responds, but the browser could not read the session response. Ask the operator to check node.session_browser_origins for this site. Storage access is separate.".to_owned(),
        Failure::Unreachable => "The session node is unreachable. Check your connection.".to_owned(),
        Failure::TimedOut => "The session request timed out. Try again.".to_owned(),
        Failure::Redirected => "The node redirected a signed session request. Check the configured node address.".to_owned(),
        other => other.describe(),
    }
}

/// Requests a single-use browser attach ticket from `node` via NIP-98 signed
/// `POST /api/v1/sessions/attach`.
#[cfg(target_arch = "wasm32")]
pub async fn request_attach_ticket(
    signer: &dyn Signer,
    node: &MeshNode,
    cols: u16,
    rows: u16,
) -> Result<SessionAttachTicket, String> {
    let stratum_node = StratumNode::new(&node.origin, &node.node)
        .map_err(|e| format!("invalid Stratum node config: {e}"))?;
    let payload = SessionAttachRequest {
        cols: cols.clamp(10, 1000),
        rows: rows.clamp(4, 1000),
        session: node.session.clone(),
    };
    let body =
        serde_json::to_vec(&payload).map_err(|_| "failed to encode attach request".to_owned())?;
    let url = attach_url(node);
    let request = StratumRequest::PostJson { body };
    let reply = super::signed_fetch(&stratum_node, signer, &url, &request, Budget::Quick)
        .await
        .map_err(attach_failure)?;
    if !reply.is_success() {
        let refusal = reply.refusal();
        return Err(if refusal.message.is_empty() {
            format!("HTTP {} ({})", refusal.status, refusal.code)
        } else {
            format!(
                "HTTP {} ({}): {}",
                refusal.status, refusal.code, refusal.message
            )
        });
    }
    let ticket: SessionAttachTicket = serde_json::from_slice(&reply.body)
        .map_err(|_| "malformed attach ticket response".to_owned())?;
    if !is_valid_ticket_hex(&ticket.ticket) {
        return Err("attach ticket failed 64-hex validation".to_owned());
    }
    Ok(ticket)
}

/// Opens a browser `WebSocket` to `wss://<node>/api/v1/sessions/stream` using
/// `Sec-WebSocket-Protocol` to present the single-use origin-bound ticket.
#[cfg(target_arch = "wasm32")]
pub fn open_session_websocket(node: &MeshNode, ticket: &str) -> Result<web_sys::WebSocket, String> {
    let ws_url = node
        .session_stream_ws_url()
        .ok_or_else(|| "node origin is not https://".to_owned())?;
    let protocols =
        browser_ws_protocols(ticket).ok_or_else(|| "invalid attach ticket format".to_owned())?;
    let js_protocols = js_sys::Array::new();
    for p in protocols {
        js_protocols.push(&wasm_bindgen::JsValue::from_str(&p));
    }
    let ws = web_sys::WebSocket::new_with_str_sequence(&ws_url, &js_protocols)
        .map_err(|e| format!("WebSocket open failed: {e:?}"))?;
    ws.set_binary_type(web_sys::BinaryType::Arraybuffer);
    Ok(ws)
}

/// Unsigned reachability and RTT latency probe against a federated Stratum
/// node's CORS-enabled `/api/v1/admission/notice` endpoint.
#[cfg(target_arch = "wasm32")]
pub async fn probe_node_reachability(node: &MeshNode) -> (bool, Option<u32>) {
    use wasm_bindgen::JsCast;
    use wasm_bindgen_futures::JsFuture;

    let Some(window) = web_sys::window() else {
        return (false, None);
    };
    let start = js_sys::Date::now();
    let opts = web_sys::RequestInit::new();
    opts.set_method("GET");
    opts.set_mode(web_sys::RequestMode::Cors);
    opts.set_redirect(web_sys::RequestRedirect::Manual);
    let url = node.notice_probe_url();
    let Ok(req) = web_sys::Request::new_with_str_and_init(&url, &opts) else {
        return (false, None);
    };
    match JsFuture::from(window.fetch_with_request(&req)).await {
        Ok(val) => {
            let elapsed = (js_sys::Date::now() - start).max(0.0).round() as u32;
            let ok = val
                .dyn_into::<web_sys::Response>()
                .map(|r| r.ok())
                .unwrap_or(false);
            (ok, Some(elapsed))
        }
        Err(_) => (false, None),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn voice_requires_positive_attach_capability() {
        let mut body = serde_json::json!({"ticket":"t","slot":"a","session":"main","expires_at":1});
        let advertised = |v: &serde_json::Value| {
            serde_json::from_value::<super::SessionAttachTicket>(v.clone())
                .unwrap()
                .voice
        };
        assert!(!advertised(&body));
        body["voice"] = false.into();
        assert!(!advertised(&body));
        body["voice"] = true.into();
        assert!(advertised(&body));
    }
    #[test]
    fn distinguish_session_origin_from_signing_and_availability() {
        use super::super::Failure;
        let denied = super::attach_failure(Failure::OriginNotAllowed);
        assert!(denied.contains("session_browser_origins"));
        assert!(denied.contains("Storage access is separate"));
        for other in [
            Failure::Signer("cancelled".into()),
            Failure::Unreachable,
            Failure::TimedOut,
            Failure::Redirected,
        ] {
            assert!(!super::attach_failure(other).contains("session_browser_origins"));
        }
    }

    use super::*;

    #[test]
    fn browser_ws_protocols_and_resize_json() {
        let ticket = "0123456789abcdef".repeat(4);
        let protos = browser_ws_protocols(&ticket).expect("valid");
        assert_eq!(protos[0], "stratum.attach.v1");
        assert_eq!(protos[1], format!("stratum.ticket.{ticket}"));
        assert_eq!(browser_ws_protocols("bad"), None);

        let json = resize_control_json(100, 32);
        assert_eq!(json, r#"{"type":"resize","cols":100,"rows":32}"#);
    }
}
