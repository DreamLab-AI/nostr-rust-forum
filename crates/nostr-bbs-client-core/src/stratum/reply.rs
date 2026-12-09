//! What came back from a Stratum node, and how a member is told about it.

use serde::Deserialize;

/// The longest server-supplied text kept for display, in characters.
const MAX_SERVER_TEXT: usize = 200;

/// An HTTP answer from the node, reduced to what a cross-origin page can read.
///
/// Only CORS-safelisted fields and those the gate exposes reach a page on
/// another origin, so `Date` is deliberately absent: a clock hint comes from
/// the 401 itself.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reply {
    /// The HTTP status.
    pub status: u16,
    /// The body, possibly cut short by the reader's size limit.
    pub body: Vec<u8>,
    /// `Content-Type`, when present.
    pub content_type: Option<String>,
    /// `ETag`, when present.
    pub etag: Option<String>,
    /// `Retry-After`, when present.
    pub retry_after: Option<String>,
    /// The body was longer than the reader's limit and is cut short (or, when
    /// `Content-Length` already said so, not read at all).
    pub truncated: bool,
}

impl Reply {
    /// A 2xx status.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The refusal this answer carries.
    pub fn refusal(&self) -> Refusal {
        Refusal::from_reply(self)
    }
}

/// Why no answer was obtained at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The node could not be reached: DNS, TLS, connection or the node down.
    Unreachable,
    /// The node answers, but not to this site: its gate does not list this
    /// forum's origin, so the browser withheld the answer.
    OriginNotAllowed,
    /// No answer arrived before the deadline.
    TimedOut,
    /// The browser would have sent a different URL from the one signed.
    UrlRewritten,
    /// The node, or something in front of it, answered with a redirect, or
    /// the answer did not come from the signed URL. Never followed.
    Redirected,
    /// The signer refused or failed; the text says why.
    Signer(String),
}

impl Failure {
    /// A sentence for the member.
    pub fn describe(&self) -> String {
        match self {
            Self::Unreachable => {
                "The storage node cannot be reached right now. Try again later.".to_owned()
            }
            Self::OriginNotAllowed => "The storage node answers but refused this site: either it \
                 does not allow this forum yet, or it is starting up. Try again later; if this \
                 persists, its operator must allow this site."
                .to_owned(),
            Self::TimedOut => "The storage node did not answer in time. Try again.".to_owned(),
            Self::Redirected => "The storage node answered with a redirect, which is never \
                 followed for signed requests. Its operator must serve it at the configured \
                 address."
                .to_owned(),
            Self::UrlRewritten => {
                "That address cannot be signed exactly as it would be sent.".to_owned()
            }
            Self::Signer(why) => format!("Your key did not sign the request: {}", plain(why)),
        }
    }
}

/// A refusal from the node: status, machine code and message.
///
/// Stratum's gate and controller answer a failure with
/// `{"error":{"code","message"}}`. The pod server's own refusals carry no
/// such body; they get a code from the status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The HTTP status.
    pub status: u16,
    /// The machine code from the envelope, or one derived from the status.
    pub code: String,
    /// The node's message, stripped of control characters and shortened;
    /// empty without an envelope.
    pub message: String,
    /// `Retry-After` in whole seconds, when given.
    pub retry_after: Option<u64>,
}

#[derive(Deserialize)]
struct Envelope {
    error: Detail,
}

#[derive(Deserialize)]
struct Detail {
    code: String,
    #[serde(default)]
    message: String,
}

impl Refusal {
    /// Reads the refusal in `reply`.
    pub fn from_reply(reply: &Reply) -> Self {
        let (code, message) = match serde_json::from_slice::<Envelope>(&reply.body) {
            Ok(envelope) => (plain(&envelope.error.code), plain(&envelope.error.message)),
            Err(_) => (code_for_status(reply.status), String::new()),
        };
        Self {
            status: reply.status,
            code,
            message,
            retry_after: reply
                .retry_after
                .as_deref()
                .and_then(|text| text.trim().parse().ok()),
        }
    }

    /// Whether the code is `code`.
    pub fn is(&self, code: &str) -> bool {
        self.code == code
    }

    /// A sentence for the member, by code first and status second.
    pub fn describe(&self) -> String {
        let text = match self.code.as_str() {
            "suspended" => "The node's operator has suspended this membership.",
            "unauthorized" => {
                "The node refused the signature. Check that this device's clock is right \
                 (within a minute), then try again."
            }
            "rate_limited" | "too_many_requests" => {
                return match self.retry_after {
                    Some(secs) => format!("The node is busy. Try again in {secs} s."),
                    None => "The node is busy. Try again shortly.".to_owned(),
                };
            }
            "gate_unavailable" | "pod_unavailable" => {
                "The storage node is temporarily unavailable. Try again shortly."
            }
            "invitation_refused" => {
                if self.message.is_empty() {
                    "The node did not accept this invitation."
                } else {
                    return format!("The node did not accept this invitation: {}.", self.message);
                }
            }
            "invitations_disabled" => "The node is not accepting invitations at the moment.",
            "capacity_exhausted" => "The node is full. Ask its operator to make room.",
            "no_capacity" => "The node has no free membership slots left to invite into.",
            "pod_data_present" | "workspace_present" => {
                "The node still holds data from an earlier membership of this key. Its operator \
                 must clear it first."
            }
            "payload_too_large" | "too_large" => "That file is larger than the node accepts.",
            "insufficient_storage" => {
                "Your storage on the node is full, or the node is out of space."
            }
            "precondition_failed" => "The file changed on the node meanwhile. Nothing was written.",
            "conflict" => "The node reports a conflict with the membership's state.",
            "forbidden" => "The node refused this request.",
            "not_found" => "Not found on the node.",
            _ => "",
        };
        if !text.is_empty() {
            return text.to_owned();
        }
        if self.message.is_empty() {
            format!("The node answered {} ({}).", self.status, self.code)
        } else {
            format!("The node answered {}: {}.", self.status, self.message)
        }
    }
}

/// Removes control characters from server-supplied text and shortens it.
pub(crate) fn plain(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(MAX_SERVER_TEXT)
        .collect()
}

fn code_for_status(status: u16) -> String {
    match status {
        400 => "bad_request",
        401 => "unauthorized",
        403 => "forbidden",
        404 => "not_found",
        405 => "method_not_allowed",
        408 => "request_timeout",
        409 => "conflict",
        412 => "precondition_failed",
        413 => "payload_too_large",
        415 => "unsupported_media_type",
        429 => "too_many_requests",
        502 => "bad_gateway",
        503 => "gate_unavailable",
        504 => "gateway_timeout",
        507 => "insufficient_storage",
        other => return format!("http_{other}"),
    }
    .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(status: u16, body: &str) -> Reply {
        Reply {
            status,
            body: body.as_bytes().to_vec(),
            ..Reply::default()
        }
    }

    fn envelope(code: &str, message: &str) -> String {
        serde_json::json!({"error": {"code": code, "message": message}}).to_string()
    }

    #[test]
    fn the_envelope_code_wins_and_server_text_is_made_plain() {
        let r = reply(403, &envelope("suspended", "the member\u{7} is suspended"));
        let refusal = r.refusal();
        assert_eq!(refusal.code, "suspended");
        assert_eq!(refusal.message, "the member is suspended");
        assert!(refusal.is("suspended"));
        let long = reply(400, &envelope("bad_request", &"x".repeat(500)));
        assert_eq!(long.refusal().message.len(), MAX_SERVER_TEXT);
    }

    #[test]
    fn a_bare_status_gets_a_code() {
        assert_eq!(reply(412, "").refusal().code, "precondition_failed");
        assert_eq!(reply(507, "<html>").refusal().code, "insufficient_storage");
        assert_eq!(reply(418, "").refusal().code, "http_418");
    }

    /// Every code the gate and the controller send on the routes the forum
    /// uses has its own sentence (`stratum-gate/src/handler.rs` refusal
    /// constructors, `stratum-controller/src/api/error.rs`).
    #[test]
    fn each_stratum_code_has_a_member_facing_sentence() {
        for (status, code, needle) in [
            (401, "unauthorized", "clock"),
            (403, "suspended", "suspended"),
            (403, "forbidden", "refused"),
            (429, "rate_limited", "busy"),
            (503, "gate_unavailable", "temporarily unavailable"),
            (503, "pod_unavailable", "temporarily unavailable"),
            (403, "invitation_refused", "did not accept"),
            (403, "invitations_disabled", "not accepting invitations"),
            (409, "no_capacity", "no free membership slots"),
            (429, "too_many_requests", "busy"),
            (409, "capacity_exhausted", "full"),
            (409, "pod_data_present", "earlier membership"),
            (409, "workspace_present", "earlier membership"),
            (413, "payload_too_large", "larger"),
            (507, "insufficient_storage", "full"),
            (412, "precondition_failed", "changed"),
            (409, "conflict", "conflict"),
        ] {
            let text = reply(status, &envelope(code, "")).refusal().describe();
            assert!(text.contains(needle), "{code}: {text}");
        }
    }

    #[test]
    fn retry_after_is_read_and_shown() {
        let mut r = reply(429, &envelope("rate_limited", "slow down"));
        r.retry_after = Some(" 7 ".into());
        let refusal = r.refusal();
        assert_eq!(refusal.retry_after, Some(7));
        assert!(refusal.describe().contains("7 s"));
    }

    #[test]
    fn invitation_detail_is_passed_on_and_unknown_codes_show_the_message() {
        let text = reply(
            403,
            &envelope("invitation_refused", "invitation has expired"),
        )
        .refusal()
        .describe();
        assert!(text.contains("invitation has expired"), "{text}");
        let other = reply(500, &envelope("internal", "boom"))
            .refusal()
            .describe();
        assert_eq!(other, "The node answered 500: boom.");
    }

    #[test]
    fn transport_failures_are_distinct_sentences() {
        let all = [
            Failure::Unreachable,
            Failure::OriginNotAllowed,
            Failure::TimedOut,
            Failure::UrlRewritten,
            Failure::Redirected,
            Failure::Signer("locked".into()),
        ]
        .map(|f| f.describe());
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
        assert!(Failure::OriginNotAllowed
            .describe()
            .contains("allow this site"));
    }
}
