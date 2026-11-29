//! The thread page's address: which page of a topic, and which post, a URL
//! asks for, and the URLs the page builds for its pager and its links.
//!
//! A topic lives at `/:zone/:section/:topic`. The query picks the page:
//!
//! - `?page=N` names page N (from 1). The relay clamps it to the topic; the
//!   page then replaces the address with the page it was given.
//! - `?focus=<post id>` names a post: the page holding it opens and scrolls
//!   to it once. `/go/:id`, search and notifications link this way. The
//!   post's DOM anchor (`#post-<id>`) is accepted as a focus too, when the
//!   query names none.
//! - Neither: the page holding the reader's first unread post, else the
//!   last page.

use nostr_bbs_client_core::stores::channels::FallbackReason;
use nostr_bbs_client_core::topics::{page_count, selector_for, PageSelector};

/// The prefix of a post's DOM anchor ([`crate::topics::pages::post_anchor_id`]).
const ANCHOR_PREFIX: &str = "post-";

/// Length of a Nostr event id in hex.
const EVENT_ID_HEX_LEN: usize = 64;

/// What a thread URL asks for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ThreadAddress {
    /// The page named by `?page=`, at least 1.
    pub page: Option<u32>,
    /// The post named by `?focus=` or a `#post-<id>` anchor, lower-case hex.
    pub focus: Option<String>,
}

/// A lower-case event id, if `raw` is one (64 hex digits, any case,
/// surrounding blanks ignored).
fn event_id(raw: &str) -> Option<String> {
    let id = raw.trim();
    (id.len() == EVENT_ID_HEX_LEN && id.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| id.to_ascii_lowercase())
}

impl ThreadAddress {
    /// Read the `page` and `focus` query values and the URL's `hash` (with
    /// or without its leading `#`).
    ///
    /// A page that is not a whole number is ignored; page 0 reads as page 1.
    /// A focus that is not an event id is ignored. The `#post-<id>` anchor
    /// is used only when the query names no valid focus.
    pub fn parse(page: Option<&str>, focus: Option<&str>, hash: &str) -> Self {
        let page = page
            .and_then(|p| p.trim().parse::<u32>().ok())
            .map(|p| p.max(1));
        let anchor = hash
            .trim_start_matches('#')
            .strip_prefix(ANCHOR_PREFIX)
            .and_then(event_id);
        let focus = focus.and_then(event_id).or(anchor);
        Self { page, focus }
    }

    /// The page request a navigation to this address sends: a linked post
    /// first, then the page named, then the reader's read mark (`read_mark`,
    /// seconds), and the last page when there is none of these.
    pub fn selector(&self, read_mark: Option<u64>) -> PageSelector {
        selector_for(self.focus.as_deref(), self.page, read_mark)
    }

    /// This address with its page replaced by the page the relay answered
    /// with (`answered`). The focus is kept only when the relay found it
    /// (`focus_found`), so a reload goes back to the same post.
    pub fn settled(&self, answered: u32, focus_found: bool) -> Self {
        Self {
            page: Some(answered.max(1)),
            focus: self.focus.clone().filter(|_| focus_found),
        }
    }

    /// The query string for this address, with its leading `?`, or empty.
    pub fn query(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(page) = self.page {
            parts.push(format!("page={page}"));
        }
        if let Some(focus) = &self.focus {
            parts.push(format!("focus={focus}"));
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!("?{}", parts.join("&"))
        }
    }
}

/// The base-relative URL of page `page` of the topic at `topic_path`.
pub(crate) fn page_href(topic_path: &str, page: u32) -> String {
    let address = ThreadAddress {
        page: Some(page.max(1)),
        focus: None,
    };
    format!("{topic_path}{}", address.query())
}

/// The base-relative URL that opens the page holding post `focus` of the
/// topic at `topic_path`.
pub(crate) fn focus_href(topic_path: &str, focus: &str) -> String {
    let address = ThreadAddress {
        page: None,
        focus: Some(focus.to_ascii_lowercase()),
    };
    format!("{topic_path}{}", address.query())
}

/// The page the "N new replies" marker leads to: the last page once the
/// posts the reader has not seen are counted. `total` is the answer's post
/// count (the root included), `appended` the live posts shown on this page
/// and `elsewhere` those counted for a later page. The relay clamps a page
/// past the end, so counting high is safe.
pub(crate) fn new_replies_page(total: u32, appended: u32, elsewhere: u32) -> u32 {
    page_count(total.saturating_add(appended).saturating_add(elsewhere))
}

/// What the reader is told when a page could not be loaded, from the
/// failure reason the store gives (a relay refusal's machine prefix, or
/// one of the store's own reasons).
pub(crate) fn failure_message(reason: &str) -> String {
    let prefix = reason.split(':').next().unwrap_or_default().trim();
    let plain = match prefix {
        "restricted" => "You do not have access to this topic, or it no longer exists.",
        "auth-required" => "Sign in to read this topic.",
        "rate-limited" => "The relay is handling too many requests. Wait a moment, then try again.",
        "error" => "The relay could not load this page. Try again.",
        "offline" => "There is no connection to the relay. Check your connection, then try again.",
        "disconnected" => "The connection to the relay was closed. Try again.",
        "timeout" => "The relay did not answer in time. Try again.",
        "malformed answer" | "invalid" => {
            "The relay's answer could not be read. Try again, or reload the page."
        }
        _ => {
            let detail = reason.trim();
            return if detail.is_empty() {
                "This page could not be loaded. Try again.".to_string()
            } else {
                format!("This page could not be loaded ({detail}). Try again.")
            };
        }
    };
    plain.to_string()
}

/// The one-line note shown when a topic is shown as its newest posts on a
/// single page, by why it is.
pub(crate) fn fallback_note(reason: FallbackReason) -> &'static str {
    match reason {
        FallbackReason::TooLarge => {
            "This topic is too long for the relay to number its pages, so only the newest posts are shown."
        }
        _ => "Only the newest posts are shown. Older posts need a newer relay.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    const OTHER: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    #[test]
    fn page_is_read_from_the_query() {
        assert_eq!(ThreadAddress::parse(Some("3"), None, "").page, Some(3));
        assert_eq!(ThreadAddress::parse(Some(" 12 "), None, "").page, Some(12));
        assert_eq!(
            ThreadAddress::parse(Some("0"), None, "").page,
            Some(1),
            "page 0 reads as page 1"
        );
        for junk in ["abc", "-2", "", "1.5", "99999999999"] {
            assert_eq!(
                ThreadAddress::parse(Some(junk), None, "").page,
                None,
                "{junk:?} is not a page"
            );
        }
        assert_eq!(ThreadAddress::parse(None, None, "").page, None);
    }

    #[test]
    fn focus_is_an_event_id_lower_cased() {
        let upper = ID.to_uppercase();
        assert_eq!(
            ThreadAddress::parse(None, Some(&upper), "")
                .focus
                .as_deref(),
            Some(ID)
        );
        for junk in [
            "",
            "  ",
            "abc",
            &ID[..63],
            &format!("{ID}0"),
            &ID.replace('a', "g"),
        ] {
            assert_eq!(
                ThreadAddress::parse(None, Some(junk), "").focus,
                None,
                "{junk:?} is not a post id"
            );
        }
    }

    #[test]
    fn the_post_anchor_is_a_focus_when_the_query_names_none() {
        let hash = format!("#post-{ID}");
        assert_eq!(
            ThreadAddress::parse(None, None, &hash).focus.as_deref(),
            Some(ID)
        );
        assert_eq!(
            ThreadAddress::parse(None, None, &format!("post-{ID}"))
                .focus
                .as_deref(),
            Some(ID),
            "the hash may come without its #"
        );
        assert_eq!(
            ThreadAddress::parse(None, Some(OTHER), &hash)
                .focus
                .as_deref(),
            Some(OTHER),
            "the query's focus wins over the anchor"
        );
        assert_eq!(
            ThreadAddress::parse(None, Some("junk"), &hash)
                .focus
                .as_deref(),
            Some(ID),
            "an invalid query focus does not hide the anchor"
        );
        assert_eq!(
            ThreadAddress::parse(None, None, &format!("#{ID}")).focus,
            None,
            "only the post anchor form counts"
        );
    }

    #[test]
    fn the_selector_prefers_a_linked_post_then_a_page_then_the_read_mark() {
        let both = ThreadAddress::parse(Some("4"), Some(ID), "");
        assert_eq!(both.selector(Some(10)), PageSelector::Focus(ID.into()));

        let anchored = ThreadAddress::parse(Some("4"), None, &format!("#post-{ID}"));
        assert_eq!(
            anchored.selector(Some(10)),
            PageSelector::Focus(ID.into()),
            "an anchored post is a focus"
        );

        let paged = ThreadAddress::parse(Some("4"), None, "");
        assert_eq!(paged.selector(Some(10)), PageSelector::Number(4));
        assert_eq!(paged.selector(None), PageSelector::Number(4));

        let bare = ThreadAddress::parse(None, None, "");
        assert_eq!(
            bare.selector(Some(1_700_000_000)),
            PageSelector::After(1_700_000_000),
            "no page in the URL: the first unread post"
        );
        assert_eq!(
            bare.selector(None),
            PageSelector::Last,
            "never read: the last page"
        );

        let junk = ThreadAddress::parse(Some("x"), Some("y"), "#z");
        assert_eq!(junk.selector(None), PageSelector::Last);
        assert_eq!(junk.selector(Some(5)), PageSelector::After(5));
    }

    #[test]
    fn a_settled_address_names_the_answered_page_and_a_found_focus() {
        let asked = ThreadAddress::parse(None, Some(ID), "");
        assert_eq!(
            asked.settled(7, true),
            ThreadAddress {
                page: Some(7),
                focus: Some(ID.into())
            }
        );
        assert_eq!(
            asked.settled(7, false),
            ThreadAddress {
                page: Some(7),
                focus: None
            },
            "a post the relay did not find is dropped from the address"
        );
        let clamped = ThreadAddress::parse(Some("99"), None, "");
        assert_eq!(clamped.settled(3, false).page, Some(3));
        assert_eq!(clamped.settled(0, false).page, Some(1));
    }

    #[test]
    fn queries_and_hrefs_round_trip() {
        let a = ThreadAddress {
            page: Some(3),
            focus: Some(ID.into()),
        };
        assert_eq!(a.query(), format!("?page=3&focus={ID}"));
        assert_eq!(ThreadAddress::default().query(), "");
        assert_eq!(page_href("/z/s/t", 2), "/z/s/t?page=2");
        assert_eq!(page_href("/z/s/t", 0), "/z/s/t?page=1");
        assert_eq!(
            focus_href("/z/s/t", &ID.to_uppercase()),
            format!("/z/s/t?focus={ID}")
        );
        let back = ThreadAddress::parse(Some("3"), Some(ID), "");
        assert_eq!(back, a);
    }

    #[test]
    fn new_replies_lead_to_the_page_that_holds_them() {
        // Page 2 of a 60-post topic, 3 new replies: still page 3.
        assert_eq!(new_replies_page(60, 0, 3), 3);
        // A full last page (50 posts = 2 pages) and one more reply: page 3.
        assert_eq!(new_replies_page(50, 0, 1), 3);
        // Posts appended to the last page count too.
        assert_eq!(new_replies_page(40, 10, 1), 3);
        assert_eq!(new_replies_page(u32::MAX, 5, 5), page_count(u32::MAX));
    }

    #[test]
    fn failures_are_told_in_plain_words() {
        assert_eq!(
            failure_message("restricted: topic not readable"),
            "You do not have access to this topic, or it no longer exists."
        );
        assert_eq!(
            failure_message("auth-required: topic pages need an authenticated reader"),
            "Sign in to read this topic."
        );
        assert!(failure_message("rate-limited: slow down").contains("too many requests"));
        assert!(failure_message("error: topic pages unavailable, try again")
            .starts_with("The relay could not load"));
        assert!(failure_message("offline: no connection to the relay").contains("no connection"));
        assert!(failure_message("disconnected: closed").contains("was closed"));
        assert!(failure_message("malformed answer").contains("could not be read"));
        assert_eq!(
            failure_message("blocked: nope"),
            "This page could not be loaded (blocked: nope). Try again."
        );
        assert_eq!(
            failure_message(""),
            "This page could not be loaded. Try again."
        );
    }

    #[test]
    fn the_fallback_note_says_why() {
        assert!(fallback_note(FallbackReason::NotAdvertised).contains("newer relay"));
        assert!(fallback_note(FallbackReason::Unsupported).contains("newer relay"));
        assert!(fallback_note(FallbackReason::Timeout).contains("newer relay"));
        assert!(fallback_note(FallbackReason::TooLarge).contains("too long"));
    }
}
