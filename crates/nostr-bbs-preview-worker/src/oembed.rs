//! oEmbed detection and fetching for sites whose pages a bot cannot read.
//!
//! - Twitter/X: rich embed HTML via the publish.twitter.com oEmbed API.
//! - YouTube videos: title, channel and thumbnail via YouTube's oEmbed API,
//!   returned as an ordinary OpenGraph card. A plain page fetch of a YouTube
//!   video is redirected through a consent / bot check that the SSRF guard
//!   refuses ("too many redirects"), so the page itself is never read.

use serde::{Deserialize, Serialize};
use worker::*;

use super::percent_encode;
use crate::parse::OgCachePayload;

const TWITTER_OEMBED_URL: &str = "https://publish.twitter.com/oembed";
const YOUTUBE_OEMBED_URL: &str = "https://www.youtube.com/oembed";

// ── Types ────────────────────────────────────────────────────────────────────

/// Intermediate struct for deserializing Twitter oEmbed API response.
#[derive(Deserialize)]
struct TwitterOembedData {
    html: String,
    author_name: String,
    author_url: String,
    #[serde(default)]
    provider_name: Option<String>,
}

/// Intermediate for round-tripping cached Twitter data.
#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct TwitterCachePayload {
    pub r#type: String,
    pub url: String,
    pub html: String,
    pub author_name: String,
    pub author_url: String,
    pub provider_name: String,
}

/// oEmbed puts the post in the first paragraph and attribution after it.
pub(crate) fn post_text(html: &str) -> Option<String> {
    use regex::Regex;
    use std::sync::LazyLock;
    static PARAGRAPH: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?is)<p(?:\s[^>]*)?>(.*?)</p>").unwrap());
    static TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<[^>]*>").unwrap());
    let captures = PARAGRAPH.captures(html)?;
    let text = crate::parse::decode_html_entities(&TAG.replace_all(&captures[1], " "));
    let description = text.split_whitespace().collect::<Vec<_>>().join(" ");
    (!description.is_empty()).then_some(description)
}

// ── Twitter detection ────────────────────────────────────────────────────────

pub(crate) fn is_twitter_url(raw_url: &str) -> bool {
    let parsed = match Url::parse(raw_url) {
        Ok(u) => u,
        Err(_) => return false,
    };

    let hostname: String = match parsed.host_str() {
        Some(h) => h.to_lowercase(),
        None => return false,
    };

    matches!(
        hostname.as_str(),
        "twitter.com"
            | "x.com"
            | "www.twitter.com"
            | "www.x.com"
            | "mobile.twitter.com"
            | "mobile.x.com"
    )
}

// ── Fetch helper ─────────────────────────────────────────────────────────────

pub(crate) async fn fetch_twitter_embed(target_url: &str) -> Result<TwitterCachePayload> {
    use crate::ssrf::{read_text_capped, ssrf_fetch_with_redirects, SsrfFetchError};

    let oembed_url = format!(
        "{}?url={}&omit_script=true&dnt=true&theme=dark",
        TWITTER_OEMBED_URL,
        percent_encode(target_url)
    );

    let headers = Headers::new();
    let _ = headers.set("Accept", "application/json");
    let _ = headers.set("User-Agent", "LinkPreviewAPI/1.0");

    // Manual-redirect fetch with SSRF re-validation on every hop. The oEmbed
    // host is a public Twitter endpoint, but a misconfigured upstream or
    // hijacked DNS could redirect into private space; treat it the same as
    // arbitrary OG fetches.
    let response = ssrf_fetch_with_redirects(&oembed_url, &headers)
        .await
        .map_err(|e: SsrfFetchError| Error::RustError(e.to_string()))?;

    let status = response.status_code();
    if status != 200 {
        return Err(Error::RustError(format!("Twitter oEmbed failed: {status}")));
    }

    // Read with body cap, then parse — workers-rs's `Response::json()` would
    // bypass our limit.
    let body = read_text_capped(response)
        .await
        .map_err(|e: SsrfFetchError| Error::RustError(e.to_string()))?;
    let data: TwitterOembedData =
        serde_json::from_str(&body).map_err(|e| Error::RustError(e.to_string()))?;
    Ok(TwitterCachePayload {
        r#type: "twitter".to_string(),
        url: target_url.to_string(),
        html: data.html,
        author_name: data.author_name,
        author_url: data.author_url,
        provider_name: data.provider_name.unwrap_or_else(|| "X".to_string()),
    })
}

// ── YouTube ──────────────────────────────────────────────────────────────────

/// The fields of YouTube's oEmbed answer a card uses.
#[derive(Deserialize)]
struct YoutubeOembedData {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    author_name: Option<String>,
    #[serde(default)]
    thumbnail_url: Option<String>,
}

/// Whether `raw_url` is a single YouTube video that YouTube's oEmbed answers
/// for: `youtube.com` (`www.`, `m.`, `music.`) `/watch?v=`, `/shorts/<id>` or
/// `/live/<id>`, or `youtu.be/<id>`. Channels, playlists and search pages are
/// not videos and keep the ordinary page fetch.
pub(crate) fn is_youtube_video_url(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    let Some(host) = parsed.host_str().map(str::to_lowercase) else {
        return false;
    };
    let path = parsed.path();
    let one_segment = |prefix: &str| {
        path.strip_prefix(prefix)
            .map(|rest| rest.trim_end_matches('/'))
            .is_some_and(|id| !id.is_empty() && !id.contains('/'))
    };
    match host.as_str() {
        "youtu.be" => one_segment("/"),
        "youtube.com" | "www.youtube.com" | "m.youtube.com" | "music.youtube.com" => {
            (path == "/watch" && parsed.query_pairs().any(|(k, v)| k == "v" && !v.is_empty()))
                || one_segment("/shorts/")
                || one_segment("/live/")
        }
        _ => false,
    }
}

/// Build the card for a YouTube video from YouTube's oEmbed answer. The
/// thumbnail is YouTube's own image URL, as an `og:image` would be.
pub(crate) async fn fetch_youtube_card(target_url: &str) -> Result<OgCachePayload> {
    use crate::ssrf::{read_text_capped, ssrf_fetch_with_redirects, SsrfFetchError};

    let oembed_url = format!(
        "{}?format=json&url={}",
        YOUTUBE_OEMBED_URL,
        percent_encode(target_url)
    );
    let headers = Headers::new();
    let _ = headers.set("Accept", "application/json");
    let _ = headers.set("User-Agent", "LinkPreviewAPI/1.0");

    // Same manual-redirect, re-validated fetch as every other upstream.
    let response = ssrf_fetch_with_redirects(&oembed_url, &headers)
        .await
        .map_err(|e: SsrfFetchError| Error::RustError(e.to_string()))?;
    let status = response.status_code();
    if status != 200 {
        return Err(Error::RustError(format!("YouTube oEmbed failed: {status}")));
    }
    let body = read_text_capped(response)
        .await
        .map_err(|e: SsrfFetchError| Error::RustError(e.to_string()))?;
    youtube_card_from_oembed(target_url, &body)
}

/// Pure mapping of a YouTube oEmbed body to the card payload (unit-tested).
fn youtube_card_from_oembed(target_url: &str, body: &str) -> Result<OgCachePayload> {
    let data: YoutubeOembedData =
        serde_json::from_str(body).map_err(|e| Error::RustError(e.to_string()))?;
    let domain = Url::parse(target_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_lowercase))
        .unwrap_or_else(|| "youtube.com".to_string());
    let image = data
        .thumbnail_url
        .filter(|u| u.starts_with("https://") || u.starts_with("http://"));
    Ok(OgCachePayload {
        r#type: "opengraph".to_string(),
        url: target_url.to_string(),
        domain,
        favicon: "https://www.youtube.com/favicon.ico".to_string(),
        title: data.title.filter(|t| !t.trim().is_empty()),
        description: data.author_name.filter(|a| !a.trim().is_empty()),
        image,
        site_name: Some("YouTube".to_string()),
    })
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_twitter_urls() {
        assert!(is_twitter_url("https://twitter.com/user/status/123"));
        assert!(is_twitter_url("https://x.com/user/status/123"));
        assert!(is_twitter_url("https://www.twitter.com/user"));
        assert!(is_twitter_url("https://www.x.com/user"));
        assert!(is_twitter_url("https://mobile.twitter.com/user"));
        assert!(is_twitter_url("https://mobile.x.com/user"));
    }

    #[test]
    fn detects_youtube_videos_only() {
        for u in [
            "https://www.youtube.com/watch?v=aqz-KE-bpKQ",
            "https://m.youtube.com/watch?v=aqz-KE-bpKQ&t=10",
            "https://music.youtube.com/watch?v=aqz-KE-bpKQ",
            "https://youtube.com/shorts/aqz-KE-bpKQ",
            "https://www.youtube.com/live/aqz-KE-bpKQ/",
            "https://youtu.be/aqz-KE-bpKQ?si=x",
        ] {
            assert!(is_youtube_video_url(u), "{u}");
        }
        for u in [
            "https://www.youtube.com/@BlenderOfficial",
            "https://www.youtube.com/watch",
            "https://www.youtube.com/playlist?list=PL1",
            "https://youtu.be/",
            "https://youtube.com.evil.com/watch?v=x",
            "https://notyoutube.com/watch?v=x",
            "ftp://youtube.com/watch?v=x",
        ] {
            assert!(!is_youtube_video_url(u), "{u}");
        }
    }

    #[test]
    fn a_youtube_oembed_answer_becomes_a_card() {
        let body = r#"{"title":"Big Buck Bunny","author_name":"Blender","provider_name":"YouTube","thumbnail_url":"https://i.ytimg.com/vi/aqz-KE-bpKQ/hqdefault.jpg"}"#;
        let card = youtube_card_from_oembed("https://youtu.be/aqz-KE-bpKQ", body).unwrap();
        assert_eq!(card.title.as_deref(), Some("Big Buck Bunny"));
        assert_eq!(card.description.as_deref(), Some("Blender"));
        assert_eq!(card.site_name.as_deref(), Some("YouTube"));
        assert_eq!(card.domain, "youtu.be");
        assert_eq!(
            card.image.as_deref(),
            Some("https://i.ytimg.com/vi/aqz-KE-bpKQ/hqdefault.jpg")
        );
        // A non-web thumbnail is dropped.
        let odd = r#"{"title":"t","thumbnail_url":"javascript:alert(1)"}"#;
        assert_eq!(
            youtube_card_from_oembed("https://youtu.be/x", odd)
                .unwrap()
                .image,
            None
        );
    }

    #[test]
    fn rejects_non_twitter() {
        assert!(!is_twitter_url("https://example.com/"));
        assert!(!is_twitter_url("https://nottwitter.com/"));
    }
}

#[cfg(test)]
mod card_tests {
    use super::post_text;

    #[test]
    fn reads_the_post_as_text_without_the_embed_attribution() {
        let html = r#"<blockquote><p lang="en">Clouds &amp; rain<br><a href="/">today</a></p>— Weather</blockquote>"#;
        assert_eq!(post_text(html).as_deref(), Some("Clouds & rain today"));
        assert_eq!(post_text("<blockquote></blockquote>"), None);
    }
}
