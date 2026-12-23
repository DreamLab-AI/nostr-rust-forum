//! Fetching one page safely.
//!
//! Each hop resolves the host itself, refuses it if any address is not
//! public, and connects to the checked addresses only (`resolve_to_addrs`,
//! with proxies off, so nothing else can choose the destination). Redirects
//! are followed by hand, at most [`MAX_REDIRECTS`], each one checked again.
//! The body is read up to [`MAX_BYTES`], and only `text/html` is parsed.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use url::Url;

use crate::meta::{self, Meta};
use crate::policy::{self, Refusal};

/// Redirect hops followed at most.
pub const MAX_REDIRECTS: usize = 3;
/// Body bytes read at most (a page's head is near its start).
pub const MAX_BYTES: usize = 512 * 1024;
/// Longest a fetch may take, whatever the request's deadline.
pub const MAX_TIME: Duration = Duration::from_secs(8);

/// Why a fetch produced no metadata (logged; the reply says only "error").
#[derive(Debug)]
pub enum FetchError {
    Refused(Refusal),
    Resolve(String),
    Http(String),
    Status(u16),
    NotHtml,
    TooManyRedirects,
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(r) => write!(f, "refused ({r:?})"),
            Self::Resolve(e) => write!(f, "resolve: {e}"),
            Self::Http(e) => write!(f, "http: {e}"),
            Self::Status(code) => write!(f, "status {code}"),
            Self::NotHtml => f.write_str("not html"),
            Self::TooManyRedirects => f.write_str("too many redirects"),
        }
    }
}

/// Which addresses a fetch may connect to. Production uses
/// [`policy::is_public`]; tests also allow loopback to reach a local server.
type Allow = fn(IpAddr) -> bool;

/// Fetches pages.
pub struct Fetcher {
    allow: Allow,
    user_agent: String,
}

impl Fetcher {
    /// The production fetcher: public addresses only.
    pub fn new() -> Self {
        Self {
            allow: policy::is_public,
            user_agent: concat!(
                "nostr-bbs-preview-fetcher/",
                env!("CARGO_PKG_VERSION"),
                " (link preview)"
            )
            .into(),
        }
    }

    /// A fetcher that may also reach loopback, for tests against a local server.
    #[cfg(test)]
    pub fn allowing_loopback() -> Self {
        Self {
            allow: |ip| ip.is_loopback() || policy::is_public(ip),
            ..Self::new()
        }
    }

    /// Fetch `raw` and read its metadata, giving up after `budget`.
    pub async fn fetch(&self, raw: &str, budget: Duration) -> Result<Meta, FetchError> {
        let budget = budget.min(MAX_TIME);
        tokio::time::timeout(budget, self.fetch_inner(raw))
            .await
            .unwrap_or_else(|_| Err(FetchError::Http("timed out".into())))
    }

    async fn fetch_inner(&self, raw: &str) -> Result<Meta, FetchError> {
        let mut url = self.check(raw)?;
        for _ in 0..=MAX_REDIRECTS {
            let resp = self.get(&url).await?;
            let status = resp.status();
            if status.is_redirection() {
                let location = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or(FetchError::Status(status.as_u16()))?;
                let next = url
                    .join(location)
                    .map_err(|_| FetchError::Refused(Refusal::Unparseable))?;
                url = self.check(next.as_str())?;
                continue;
            }
            if !status.is_success() {
                return Err(FetchError::Status(status.as_u16()));
            }
            let html_type = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|t| {
                    let t = t.to_ascii_lowercase();
                    t.starts_with("text/html") || t.starts_with("application/xhtml+xml")
                });
            if !html_type {
                return Err(FetchError::NotHtml);
            }
            let body = read_capped(resp).await?;
            return Ok(meta::extract(&String::from_utf8_lossy(&body)));
        }
        Err(FetchError::TooManyRedirects)
    }

    /// Check a URL's shape (for literal addresses, `check_url` judges by the
    /// production rule unless this fetcher allows more).
    fn check(&self, raw: &str) -> Result<Url, FetchError> {
        match policy::check_url(raw) {
            Ok(url) => Ok(url),
            Err(Refusal::PrivateAddress) if self.allows_literal(raw) => {
                Url::parse(raw).map_err(|_| FetchError::Refused(Refusal::Unparseable))
            }
            Err(r) => Err(FetchError::Refused(r)),
        }
    }

    fn allows_literal(&self, raw: &str) -> bool {
        let Ok(url) = Url::parse(raw) else {
            return false;
        };
        match url.host() {
            Some(url::Host::Ipv4(ip)) => (self.allow)(IpAddr::V4(ip)),
            Some(url::Host::Ipv6(ip)) => (self.allow)(IpAddr::V6(ip)),
            _ => false,
        }
    }

    /// Resolve, check every address, and GET with the connection pinned to them.
    async fn get(&self, url: &Url) -> Result<reqwest::Response, FetchError> {
        let host = url.host_str().ok_or(FetchError::Refused(Refusal::NoHost))?;
        let port = url
            .port_or_known_default()
            .ok_or(FetchError::Refused(Refusal::Port))?;
        let addrs: Vec<SocketAddr> = match url.host() {
            Some(url::Host::Domain(name)) => tokio::net::lookup_host((name, port))
                .await
                .map_err(|e| FetchError::Resolve(e.to_string()))?
                .collect(),
            Some(url::Host::Ipv4(ip)) => vec![SocketAddr::new(IpAddr::V4(ip), port)],
            Some(url::Host::Ipv6(ip)) => vec![SocketAddr::new(IpAddr::V6(ip), port)],
            None => return Err(FetchError::Refused(Refusal::NoHost)),
        };
        if addrs.is_empty() {
            return Err(FetchError::Resolve("no addresses".into()));
        }
        if addrs.iter().any(|a| !(self.allow)(a.ip())) {
            return Err(FetchError::Refused(Refusal::PrivateAddress));
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs(host.trim_start_matches('[').trim_end_matches(']'), &addrs)
            .connect_timeout(Duration::from_secs(4))
            .user_agent(&self.user_agent)
            .build()
            .map_err(|e| FetchError::Http(e.to_string()))?;
        client
            .get(url.clone())
            .header(
                reqwest::header::ACCEPT,
                "text/html,application/xhtml+xml;q=0.9",
            )
            .send()
            .await
            .map_err(|e| FetchError::Http(e.without_url().to_string()))
    }
}

async fn read_capped(mut resp: reqwest::Response) -> Result<Vec<u8>, FetchError> {
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| FetchError::Http(e.without_url().to_string()))?
    {
        let room = MAX_BYTES - body.len();
        body.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if body.len() >= MAX_BYTES {
            break;
        }
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A one-route-per-path HTTP server on loopback port 80 is not available
    /// to tests, so these drive `fetch_inner` pieces that do not need port 80,
    /// and check refusals that happen before any connection.
    #[tokio::test]
    async fn refusals_happen_before_connecting() {
        let f = Fetcher::new();
        for url in [
            "http://10.10.10.1/",
            "http://10.10.10.1:7469/",
            "http://127.0.0.1/",
            "http://[::1]/",
            "http://169.254.169.254/latest/meta-data/",
            "ftp://example.com/",
            "http://localhost/",
        ] {
            let r = f.fetch(url, Duration::from_secs(2)).await;
            assert!(
                matches!(r, Err(FetchError::Refused(_))),
                "{url} must be refused, got {r:?}"
            );
        }
    }

    /// Serve fixed responses on an ephemeral loopback port.
    async fn serve(responses: Vec<String>) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            for resp in responses {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        port
    }

    /// The port rule refuses non-default ports, so the local-server tests
    /// call the connection step directly with the loopback-allowing fetcher.
    #[tokio::test]
    async fn redirects_to_internal_addresses_are_refused_and_html_is_parsed() {
        let f = Fetcher::allowing_loopback();
        let ok = "HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\nconnection: close\r\n\r\n<title>Hello</title><meta property=\"og:description\" content=\"World\">".to_string();
        let port = serve(vec![ok]).await;
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let resp = f.get(&url).await.unwrap();
        let body = read_capped(resp).await.unwrap();
        let m = meta::extract(&String::from_utf8_lossy(&body));
        assert_eq!(m.title.as_deref(), Some("Hello"));
        assert_eq!(m.description.as_deref(), Some("World"));

        // A redirect's target is checked like the first URL: internal targets are refused.
        let target = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        for location in [
            "http://10.10.10.1/",
            "http://192.168.2.132/",
            "http://[fd00::1]/",
        ] {
            let next = target.join(location).unwrap();
            assert!(
                matches!(f.check(next.as_str()), Err(FetchError::Refused(_))),
                "{location}"
            );
        }
        // The production fetcher never connects to loopback, even when told to.
        assert!(matches!(
            Fetcher::new().get(&url).await,
            Err(FetchError::Refused(Refusal::PrivateAddress))
        ));
    }

    #[tokio::test]
    async fn bodies_are_capped() {
        let big = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\nconnection: close\r\n\r\n{}",
            "a".repeat(MAX_BYTES + 100_000)
        );
        let port = serve(vec![big]).await;
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let resp = Fetcher::allowing_loopback().get(&url).await.unwrap();
        assert_eq!(read_capped(resp).await.unwrap().len(), MAX_BYTES);
    }
}
