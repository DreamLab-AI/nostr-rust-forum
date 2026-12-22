//! Text another member wrote, shown to someone who decides on it.
//!
//! Each text is in a box of its own: the label and the length stay above the
//! box, a long text scrolls inside it, and a character that shows nothing or
//! reorders what is around it is written out. So a text cannot push what matters
//! out of sight, nor pass for the page around it.

use leptos::prelude::*;
use nostr_bbs_core::is_refused_request_char;

use crate::stores::kanban_cases::{ShownMove, REQUESTER_TEXT_LABEL};

/// `text` with every character an approval request refuses
/// ([`is_refused_request_char`]) written as its code point, `\u{202E}`. With
/// `lines`, line breaks stay.
pub fn visible_text(text: &str, lines: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let text = if lines {
        text.replace("\r\n", "\n")
    } else {
        text.to_string()
    };
    for c in text.chars() {
        if is_refused_request_char(c) && !(lines && c == '\n') {
            out.push_str(&format!("\\u{{{:04X}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// How long `text` is: `3 lines, 120 characters`.
pub fn text_size(text: &str) -> String {
    let count = |n: usize, unit: &str| format!("{n} {unit}{}", if n == 1 { "" } else { "s" });
    format!(
        "{}, {}",
        count(text.split('\n').count(), "line"),
        count(text.chars().count(), "character")
    )
}

/// The box: never higher than its limit, whatever the text.
const BOX: &str = "overflow:auto;overscroll-behavior:contain;white-space:pre-wrap;\
     overflow-wrap:anywhere;padding:0.25rem 0.5rem;max-height:";

fn text_box(label: &'static str, text: &str, lines: bool) -> impl IntoView {
    let size = text_size(text);
    let style = format!("{BOX}{}", if lines { "8rem" } else { "3rem" });
    view! {
        <div style="border:1px solid currentColor;border-radius:4px;margin:0.25rem 0;min-width:0">
            <div style="border-bottom:1px solid currentColor;padding:0.15rem 0.5rem;font-size:0.75rem">
                <strong>{label}</strong>" ("{size}")"
            </div>
            <div tabindex="0" role="region" aria-label=label style=style>
                <bdi>{visible_text(text, lines)}</bdi>
            </div>
        </div>
    }
}

/// The move an approver may sign for.
pub fn move_view(shown: &ShownMove) -> impl IntoView {
    view! {
        <div style="width:100%;min-width:0">
            {text_box("Card", &shown.title, false)}
            {text_box("Description", &shown.description, true)}
            {text_box("Move to column", &shown.target, false)}
        </div>
    }
}

/// The requester's own words.
pub fn requester_words(words: &str) -> impl IntoView {
    text_box(REQUESTER_TEXT_LABEL, words, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_would_not_show_is_written_out() {
        let odd = "a\u{202e}b\u{200b}\tc\u{e0041}";
        let shown = "a\\u{202E}b\\u{200B}\\u{0009}c\\u{E0041}";
        assert_eq!(visible_text(odd, true), shown);
        assert_eq!(visible_text(odd, false), shown);
        assert_eq!(visible_text("a\r\nb\nc\rd", true), "a\nb\nc\\u{000D}d");
        assert_eq!(visible_text("a\nb", false), "a\\u{000A}b");
        assert_eq!(visible_text("Héllo 👩‍👩‍👧 x", false), "Héllo 👩‍👩‍👧 x");
    }

    #[test]
    fn a_text_says_how_long_it_is() {
        assert_eq!(text_size("a"), "1 line, 1 character");
        assert_eq!(text_size("a\n\nb"), "3 lines, 4 characters");
    }

    /// The markup a page puts out: each text is alone in its box, under its label.
    #[test]
    fn a_long_text_stays_in_its_box_under_its_label() {
        let words = format!("{}Card: Safe\u{202e}<b>", "\n".repeat(500));
        let html = requester_words(&words).to_html();
        let label = html.find(REQUESTER_TEXT_LABEL).unwrap();
        let size = html.find("501 lines, 514 characters").unwrap();
        let start = html.find("max-height:8rem").unwrap();
        let text = html.find("Card: Safe\\u{202E}&lt;b&gt;").unwrap();
        assert!(label < size && size < start && start < text, "{html}");
        assert!(html[start - 200..start].contains("overflow:auto"), "{html}");
        // The label is outside the box that scrolls, which closes after the text.
        assert!(html[size..start].contains("</div>"), "{html}");
        assert!(!html.contains("<details"), "{html}");

        let shown = ShownMove {
            title: "T\u{200b}".into(),
            description: "x\n".repeat(900),
            target: "Done\u{202e} (done)".into(),
        };
        let html = move_view(&shown).to_html();
        assert_eq!(html.matches("overflow:auto").count(), 3, "{html}");
        assert_eq!(html.matches("max-height:").count(), 3, "{html}");
        for text in ["T\\u{200B}", "Done\\u{202E} (done)", "901 lines"] {
            assert!(html.contains(text), "{text}");
        }
    }
}
