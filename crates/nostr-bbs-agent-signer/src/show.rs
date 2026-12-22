//! The one way text reaches a terminal.
//!
//! A post, a tag, a client's name or a relay's message can hold characters
//! that move the cursor, reorder the line or show nothing at all. The owner
//! approves what the screen shows, so everything printed passes through
//! [`escape`]: a character a person could not see is written as `\u{…}`, and a
//! backslash as `\\`, so an escape cannot be faked either. The commands have no
//! other way to print; the compiler refuses `println!` in this crate.

use unicode_general_category::{get_general_category, GeneralCategory as Category};

/// Characters Unicode calls default-ignorable: a font shows nothing for them.
/// From `DerivedCoreProperties.txt`, plus U+2800, a braille cell with no dots.
const IGNORABLE: [(u32, u32); 18] = [
    (0xad, 0xad),
    (0x34f, 0x34f),
    (0x61c, 0x61c),
    (0x115f, 0x1160),
    (0x17b4, 0x17b5),
    (0x180b, 0x180f),
    (0x200b, 0x200f),
    (0x202a, 0x202e),
    (0x2060, 0x206f),
    (0x2800, 0x2800),
    (0x3164, 0x3164),
    (0xfe00, 0xfe0f),
    (0xfeff, 0xfeff),
    (0xffa0, 0xffa0),
    (0xfff0, 0xfff8),
    (0x1_bca0, 0x1_bca3),
    (0x1_d173, 0x1_d17a),
    (0xe_0000, 0xe_0fff),
];

/// Columns of content on one line of the approval screen.
const WIDTH: usize = 68;

/// Whether a terminal shows nothing useful for `c`, or obeys it: a control, a
/// format or ignorable character, a line or paragraph separator, a private-use
/// or unassigned code point. Spaces other than U+0020 do not count.
///
/// The categories come from a crate with its own Unicode tables. Those in the
/// standard library change with the compiler, and the policy must not.
fn is_unseen(c: char) -> bool {
    let n = u32::from(c);
    IGNORABLE.iter().any(|(a, b)| (*a..=*b).contains(&n))
        || matches!(
            get_general_category(c),
            Category::Control
                | Category::Format
                | Category::LineSeparator
                | Category::ParagraphSeparator
                | Category::PrivateUse
                | Category::Surrogate
                | Category::Unassigned
        )
}

/// Whether `c` can take an emoji variation selector.
fn is_emoji_base(c: char, next: Option<char>) -> bool {
    match c {
        '0'..='9' | '#' | '*' => next == Some('\u{20e3}'),
        '\u{a9}' | '\u{ae}' | '\u{3030}' | '\u{303d}' | '\u{3297}' | '\u{3299}' => true,
        '\u{2139}' | '\u{24c2}' => true,
        // Arrows, technical signs and symbols, and none of the letters there.
        '\u{203c}'..='\u{2bff}' => matches!(
            get_general_category(c),
            Category::OtherSymbol | Category::MathSymbol | Category::OtherPunctuation
        ),
        '\u{1f000}'..='\u{1faff}' => true,
        _ => false,
    }
}

/// Each character of `text`, and whether a person could not see it. An emoji
/// variation selector straight after an emoji is part of the emoji.
fn marked(text: &str) -> impl Iterator<Item = (char, bool)> + '_ {
    let mut before = None;
    let mut rest = text.chars().peekable();
    std::iter::from_fn(move || {
        let c = rest.next()?;
        let styles_emoji = matches!(c, '\u{fe0e}' | '\u{fe0f}')
            && before.is_some_and(|b| is_emoji_base(b, rest.peek().copied()));
        before = Some(c);
        Some((c, is_unseen(c) && !styles_emoji))
    })
}

/// Whether `text` holds a character a person could not see. Line feeds and
/// tabs count too.
pub fn hides_something(text: &str) -> bool {
    marked(text).any(|(_, unseen)| unseen)
}

/// Whether `text` holds an invisible character that is not a control.
pub(crate) fn hides_without_control(text: &str) -> bool {
    marked(text).any(|(c, unseen)| unseen && !c.is_control())
}

/// Whether nothing in `text` can be seen.
pub(crate) fn is_blank(text: &str) -> bool {
    marked(text).all(|(c, unseen)| unseen || c.is_whitespace())
}

/// `text` with every unseen character written out. The result is one line.
///
/// ```
/// use nostr_bbs_agent_signer::show::escape;
/// assert_eq!(escape("evil\rgood"), r"evil\rgood");
/// assert_eq!(escape("a\u{202e}b\u{1b}[2J"), r"a\u{202e}b\u{1b}[2J");
/// assert_eq!(escape(r"a\rb"), r"a\\rb");
/// assert_eq!(escape("naïve ❤\u{fe0f}"), "naïve ❤\u{fe0f}");
/// ```
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (c, unseen) in marked(text) {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // Other spaces look like a space, so they are written out as well.
            _ if unseen || (c.is_whitespace() && c != ' ') => {
                out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
            }
            _ => out.push(c),
        }
    }
    out
}

/// Add `text`, escaped, to `out` as one row or more behind a margin that
/// starts with `label`. Wrapped here and not by the terminal, so that no text
/// can start at the left edge and pass for the program's own.
fn wrap(label: &str, text: &str, out: &mut Vec<String>) {
    let mut margin = format!("{label:>5} | ");
    let mut row = String::new();
    let mut columns = 0;
    for c in escape(text).chars() {
        // Two columns for anything that might be wide.
        let width = if c.is_ascii() { 1 } else { 2 };
        if columns + width > WIDTH {
            out.push(format!("{margin}{row}"));
            margin = "      > ".to_owned();
            row.clear();
            columns = 0;
        }
        row.push(c);
        columns += width;
    }
    out.push(format!("{margin}{row}"));
}

/// One tag for the approval screen, as JSON, whole and wrapped as
/// [`content`] is. Nothing is shortened.
pub fn tag(tag: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    wrap("tag", &serde_json::json!(tag).to_string(), &mut out);
    out
}

/// A post's content for the approval screen: numbered lines, each wrapped behind
/// a margin.
/// Runs of empty lines are counted, not printed, so they cannot scroll text
/// away. The last line gives the size.
pub fn content(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lines: Vec<&str> = text.split('\n').collect();
    let mut i = 0;
    while i < lines.len() {
        let empty = lines[i..].iter().take_while(|l| l.is_empty()).count();
        if empty > 2 {
            out.push(format!("  ({empty} empty lines)"));
            i += empty;
            continue;
        }
        wrap(&(i + 1).to_string(), lines[i], &mut out);
        i += 1;
    }
    let unseen = marked(text)
        .filter(|(c, unseen)| *unseen && *c != '\n')
        .count();
    out.push(format!(
        "  {} bytes, {} characters, {} lines, {unseen} unseen characters written out",
        text.len(),
        text.chars().count(),
        lines.len()
    ));
    out
}

/// JSON text in ASCII only. The same document, safe to print.
pub fn ascii_json(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c == '\n' || (c.is_ascii() && !c.is_ascii_control()) {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

/// Print one line that already went through this module.
#[allow(clippy::print_stdout)]
fn print(line: &str) {
    println!("{line}");
}

/// Print one line, escaped.
pub fn say(line: &str) {
    print(&escape(line));
}

/// Print one line on standard error, escaped.
#[allow(clippy::print_stderr)]
pub fn note(line: &str) {
    eprintln!("{}", escape(line));
}

/// Ask on standard error, escaped, without a line end.
#[allow(clippy::print_stderr)]
pub fn ask(prompt: &str) {
    use std::io::Write;
    eprint!("{}", escape(prompt));
    // A prompt that cannot be shown is followed by a read that says so.
    let _ = std::io::stderr().flush();
}

/// Print a post's content as [`content`] lays it out.
pub fn say_content(text: &str) {
    content(text).iter().for_each(|line| print(line));
}

/// Print a tag as [`tag`] lays it out.
pub fn say_tag(values: &[String]) {
    tag(values).iter().for_each(|line| print(line));
}

/// Print a JSON document as [`ascii_json`] writes it.
pub fn say_json(json: &str) {
    print(&ascii_json(json));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_unseen_survives_for_any_character() {
        let all: Vec<char> = (0..=0x10_ffff).filter_map(char::from_u32).collect();
        // Joined, so that each stands after another character.
        for some in all.chunks(512) {
            let text = String::from_iter(some);
            for shown in [
                escape(&text),
                content(&text).concat(),
                ascii_json(&text).replace('\n', ""),
            ] {
                assert!(!hides_something(&shown), "from {:?}", some[0]);
            }
        }
    }

    #[test]
    fn the_unicode_data_is_ours_and_not_the_compilers() {
        assert!(is_unseen('\u{378}'), "unassigned");
        assert!(is_unseen('\u{e000}'), "private use");
        for c in ['\u{301}', '\u{93f}', '\u{94d}', '\u{a0}', '本', '🙂'] {
            assert!(!is_unseen(c), "{:x}", u32::from(c));
        }
    }

    #[test]
    fn escapes_cannot_be_faked() {
        assert_ne!(escape("\u{200b}"), escape("\\u{200b}"));
        assert_ne!(escape("\r"), escape("\\r"));
    }

    #[test]
    fn content_cannot_leave_its_gutter_or_scroll_away() {
        let fake = format!("hi{}Event id: 00", " ".repeat(200));
        for line in content(&fake) {
            assert!(line.starts_with("  "), "{line:?}");
            assert!(line.chars().count() <= 76, "{line:?}");
        }
        let long = format!("top{}bottom", "\n".repeat(3_000));
        let shown = content(&long);
        assert_eq!(shown.len(), 4, "{shown:?}");
        assert!(shown[1].contains("2999 empty lines"));
        assert!(shown[3].contains("3009 bytes"));
    }
}
