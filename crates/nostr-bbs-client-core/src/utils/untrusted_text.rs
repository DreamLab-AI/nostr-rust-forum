//! Text another member wrote, shown to someone who decides on it.
//!
//! Each text is in a box of its own: the label and the length stay above the
//! box, a long text scrolls inside it, and a character that shows nothing or
//! reorders what is around it is written out. So a text cannot push what matters
//! out of sight, nor pass for the page around it.

use leptos::prelude::*;
use nostr_bbs_core::{is_refused_request_char, SignerNote};

use crate::stores::kanban_cases::{CaseCard, KanbanCases, ShownMove, REQUESTER_TEXT_LABEL};
use crate::stores::panel_registry::ActionEntry;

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
            {text_box("Board", &shown.board, false)}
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

/// The label over a signer's note.
pub const SIGNER_NOTE_LABEL: &str = "Written by the signer, not checked";

/// In place of a stated time that is after the signing.
const NO_SUCH_TIME: &str = "(the time stated is after the signing)";

/// What the signer of an intent or a decision remarks on it, and the time they
/// state.
pub fn signer_note_view(note: &SignerNote) -> impl IntoView {
    let at = note.at.as_deref().unwrap_or(NO_SUCH_TIME);
    text_box(SIGNER_NOTE_LABEL, &format!("{}\n{at}", note.text), true)
}

/// What an approver is shown of a kanban request's card: the move, or why it may
/// not be approved. `again` asks for a card that could not be loaded.
pub fn card_view(card: CaseCard, again: impl Fn() + 'static) -> impl IntoView {
    let (mut loading, mut not_loaded, mut refused, mut shown) = (false, false, None, None);
    match card {
        CaseCard::Loading => loading = true,
        CaseCard::NotLoaded => not_loaded = true,
        CaseCard::Refused(why) => refused = Some(why),
        CaseCard::Shown(card) => shown = Some(card),
    }
    view! {
        {loading.then(|| view! { <p style="opacity:0.7">"Loading the card\u{2026}"</p> })}
        {not_loaded.then(|| view! {
            <p role="alert">
                "The card could not be loaded, so this request cannot be approved yet. "
                <button type="button" style="text-decoration:underline" on:click=move |_| again()>
                    "Try again"
                </button>
            </p>
        })}
        {refused.map(|why| view! { <p role="alert"><strong>{why}</strong></p> })}
        {shown.map(|shown| move_view(&shown))}
    }
}

/// Says that the cards on the page are no longer kept up to date, with a button
/// that asks for them again. Nothing while they are.
pub fn updates_notice(cases: KanbanCases) -> impl IntoView {
    move || {
        cases.updates_stopped().then(|| {
            view! {
                <p role="alert" style="margin:0.5rem 0">
                    "Cards have stopped updating: the relay no longer sends their changes. "
                    <button
                        type="button"
                        style="text-decoration:underline"
                        on:click=move |_| cases.try_again()
                    >
                        "Load them again"
                    </button>
                </p>
            }
        })
    }
}

/// The body of a kanban request in a list, both clients: its card, as it stands,
/// then the requester's own words, marked as such.
pub fn case_body(cases: KanbanCases, asked: &ActionEntry) -> impl IntoView {
    let words = asked.reasoning.as_deref().filter(|r| !r.trim().is_empty());
    let words = words.map(requester_words);
    let asked = asked.clone();
    view! {
        <div style="width:100%;min-width:0;font-size:0.875rem">
            {move || card_view(cases.card(&asked), move || cases.try_again())}
            {words}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown() -> ShownMove {
        ShownMove {
            board: "Family board".into(),
            title: "Card title".into(),
            description: "Board text".into(),
            target: "Done (done)".into(),
        }
    }

    /// Each answer about a card puts out its own text, and nothing of another.
    #[test]
    fn a_card_is_shown_or_the_reason_it_is_not() {
        let texts = [
            ("Loading the card", CaseCard::Loading),
            ("could not be loaded", CaseCard::NotLoaded),
            ("The reason.", CaseCard::Refused("The reason.")),
            ("Card title", CaseCard::Shown(shown())),
        ];
        for (text, card) in &texts {
            let html = card_view(card.clone(), || {}).to_html();
            for (other, _) in &texts {
                assert_eq!(html.contains(other), other == text, "{card:?}: {html}");
            }
            let again = html.contains("Try again</button>");
            assert_eq!(again, *card == CaseCard::NotLoaded, "{html}");
        }
        let html = card_view(CaseCard::Shown(shown()), || {}).to_html();
        for (label, text) in [
            ("Board</strong>", "<bdi>Family board</bdi>"),
            ("Card</strong>", "<bdi>Card title</bdi>"),
            ("Description</strong>", "<bdi>Board text</bdi>"),
            ("Move to column</strong>", "<bdi>Done (done)</bdi>"),
        ] {
            let at = html
                .find(label)
                .unwrap_or_else(|| panic!("{label}: {html}"));
            let next = html[at..].find("<bdi>").unwrap();
            assert!(html[at + next..].starts_with(text), "{label}: {html}");
        }
    }

    /// The body as the pages put it out: the requester's words only under their
    /// label.
    #[test]
    fn a_requesters_words_are_under_their_label() {
        Owner::new().with(|| {
            let mut asked = ActionEntry {
                d_tag: "kanban-approval:1".into(),
                agent_pubkey: "bb".into(),
                fields: serde_json::json!({ "card_title": "Field words" }),
                reasoning: Some("Own words".into()),
                priority: String::new(),
                created_at: 1,
                event_id: "r1".into(),
                confidence: None,
                risk_tier: None,
                context_url: Some("https://example.org/own-link".into()),
                tags: vec![vec!["title".into(), "Tag words".into()]],
            };
            let html = case_body(KanbanCases::new(), &asked).to_html();
            let label = format!("<strong>{REQUESTER_TEXT_LABEL}</strong>");
            let label = html.find(&label).expect("the label");
            let words = html.find("Own words").expect("the words");
            assert!(label < words, "{html}");
            assert_eq!(html.matches("Own words").count(), 1, "{html}");
            assert!(html.contains("not about a card on this board"), "{html}");
            for other in ["Field words", "Tag words", "own-link"] {
                assert!(!html.contains(other), "{other}: {html}");
            }
            asked.reasoning = Some(" ".into());
            let html = case_body(KanbanCases::new(), &asked).to_html();
            assert!(!html.contains(REQUESTER_TEXT_LABEL), "{html}");
        });
    }

    #[test]
    fn a_signers_note_is_plain_text_under_its_label() {
        let note = SignerNote {
            text: "Done <b>by all</b>".into(),
            at: Some("2026-01-31T09:30:00Z".into()),
        };
        let html = signer_note_view(&note).to_html();
        let label = html
            .find(&format!("<strong>{SIGNER_NOTE_LABEL}</strong>"))
            .unwrap();
        let text = html
            .find("<bdi>Done &lt;b&gt;by all&lt;/b&gt;\n2026-01-31T09:30:00Z</bdi>")
            .unwrap();
        assert!(label < text, "{html}");

        let undated = SignerNote { at: None, ..note };
        let html = signer_note_view(&undated).to_html();
        assert!(
            html.contains(NO_SUCH_TIME) && !html.contains("2026"),
            "{html}"
        );
    }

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
        let label = format!("<strong>{REQUESTER_TEXT_LABEL}</strong>");
        let label = html.find(&label).unwrap();
        let size = html.find("501 lines, 514 characters").unwrap();
        let start = html.find("max-height:8rem").unwrap();
        let text = html.find("Card: Safe\\u{202E}&lt;b&gt;").unwrap();
        assert!(label < size && size < start && start < text, "{html}");
        assert!(html[start - 200..start].contains("overflow:auto"), "{html}");
        // The label is outside the box that scrolls, which closes after the text.
        assert!(html[size..start].contains("</div>"), "{html}");
        assert!(!html.contains("<details"), "{html}");

        let shown = ShownMove {
            board: format!("B\u{202e}{}", "b".repeat(5000)),
            title: "T\u{200b}".into(),
            description: "x\n".repeat(900),
            target: "Done\u{202e} (done)".into(),
        };
        let html = move_view(&shown).to_html();
        assert_eq!(html.matches("overflow:auto").count(), 4, "{html}");
        assert_eq!(html.matches("max-height:").count(), 4, "{html}");
        for text in [
            "B\\u{202E}bbb",
            "T\\u{200B}",
            "Done\\u{202E} (done)",
            "901 lines",
        ] {
            assert!(html.contains(text), "{text}");
        }
    }
}
