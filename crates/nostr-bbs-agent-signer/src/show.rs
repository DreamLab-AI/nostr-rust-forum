//! The one way text reaches a terminal.
//!
//! A post, a tag, a client's name or a relay's message can hold characters
//! that move the cursor, reorder the line or show nothing at all. The owner
//! approves what the screen shows, so everything printed passes through
//! [`escape`]: a character a person could not see is written as `\u{…}`, and a
//! backslash as `\\`, so an escape cannot be faked either. The commands have no
//! other way to print; the compiler refuses `println!` in this crate.

use std::io::IsTerminal;
use std::os::fd::AsFd;

use rustix::termios::{
    tcgetattr, tcsetattr, InputModes, LocalModes, OptionalActions, OutputModes, Termios,
};

use crate::engine::Budget;
use crate::server::now_secs;
use crate::Error;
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
/// Columns of the margin before it.
const MARGIN: usize = 8;
/// Columns a terminal must have. On a narrower one the terminal would break the
/// rows again, and text could start at the left edge like a line of this
/// program.
pub const MIN_COLUMNS: usize = MARGIN + WIDTH;
/// Rows a terminal must have to page through a request.
///
/// The most that stands beside the question for a kanban request is ten rows,
/// and the question is one more.
pub const MIN_ROWS: usize = 11;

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

/// Add `text`, escaped, to `out` as [`wrap_escaped`] does.
fn wrap(label: &str, text: &str, out: &mut Vec<String>) {
    wrap_escaped(label, &escape(text), out);
}

/// Add text that was escaped to `out` as one row or more behind a margin that
/// starts with `label`. Wrapped here and not by the terminal, so that no text
/// can start at the left edge and pass for the program's own.
fn wrap_escaped(label: &str, escaped: &str, out: &mut Vec<String>) {
    let mut margin = format!("{label:>5} | ");
    let mut row = String::new();
    let mut columns = 0;
    for c in escaped.chars() {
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

/// Who asks for what, for the approval screen, behind a margin.
pub fn from(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    wrap("from", text, &mut out);
    out
}

/// One tag for the approval screen, as JSON, whole and wrapped as
/// [`content`] is. Nothing is shortened.
pub fn tag(tag: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    wrap("tag", &serde_json::json!(tag).to_string(), &mut out);
    out
}

/// `text` in at most `most` rows behind a margin that starts with `label`, and
/// whether that is all of it. Nothing stands around the value to show where it
/// ends, so a space at either end is written out.
pub fn first_rows(label: &str, text: &str, most: usize) -> (Vec<String>, bool) {
    let inner = text.trim_matches(' ');
    let before = text.len() - text.trim_start_matches(' ').len();
    let space = |n: usize| "\\u{20}".repeat(n);
    let escaped = format!(
        "{}{}{}",
        space(before),
        escape(inner),
        space(text.len() - inner.len() - before)
    );
    let mut out = Vec::new();
    wrap_escaped(label, &escaped, &mut out);
    let whole = out.len() <= most;
    out.truncate(most);
    (out, whole)
}

/// A post's content for the approval screen: numbered lines, each wrapped behind
/// a margin.
/// Runs of empty lines are counted, not printed. That only saves rows: what
/// keeps text from scrolling away is [`page`]. The last line gives the size.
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

/// Characters of one line that a relay had a part in.
const NOTE_CHARS: usize = 300;
/// Such lines printed in a minute, for one source.
const NOTES_PER_MINUTE: usize = 10;

/// The start of `text`, and how much was left out.
pub(crate) fn clip(text: &str) -> String {
    match text.char_indices().nth(NOTE_CHARS) {
        None => text.to_owned(),
        Some((at, _)) => {
            let more = text[at..].chars().count();
            format!("{} ... ({more} more characters)", &text[..at])
        }
    }
}

/// Lines on standard error that somebody outside can cause: each is short, and
/// there are few in a minute, so nobody can fill a disk with them.
pub(crate) struct Notes {
    budget: Budget,
    held: usize,
}

impl Notes {
    pub(crate) fn new() -> Self {
        Self {
            budget: Budget::new(NOTES_PER_MINUTE, 60),
            held: 0,
        }
    }

    /// What to print for `line` at `now`, if anything.
    fn admit(&mut self, line: &str, now: u64) -> Option<String> {
        if !self.budget.take(now) {
            self.held += 1;
            return None;
        }
        let line = clip(line);
        Some(match std::mem::take(&mut self.held) {
            0 => line,
            held => format!("({held} lines not shown) {line}"),
        })
    }

    pub(crate) fn note(&mut self, line: &str) {
        if let Some(line) = self.admit(line, now_secs()) {
            note(&line);
        }
    }
}

/// Ask on standard error, escaped, without a line end.
#[allow(clippy::print_stderr)]
pub fn ask(prompt: &str) {
    use std::io::Write;
    eprint!("{}", escape(prompt));
    // A prompt that cannot be shown is followed by a read that says so.
    let _ = std::io::stderr().flush();
}

/// Print rows that [`from`], [`tag`] or [`content`] laid out.
pub fn say_rows(rows: &[String]) {
    rows.iter().for_each(|row| print(row));
}

/// Print a whole list of such rows, for a command that asks nothing.
///
/// It never changes a terminal's mode. If the output goes elsewhere, the
/// terminal belongs to another program, such as a pager; and a job in the
/// background that changes it is stopped. All a list needs from the mode is
/// that each row starts at the left edge, so on a terminal each ends with a
/// carriage return as well, which does no harm where the terminal adds one.
pub fn list(rows: &[String]) -> Result<(), Error> {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let end = if out.is_terminal() {
        let mode = tcgetattr(&out).map_err(mode_error)?.output_modes;
        // Such a terminal turns the carriage return into a line feed.
        if mode.contains(OutputModes::OPOST | OutputModes::OCRNL)
            && !mode.contains(OutputModes::ONLCR)
        {
            return Err(Error::Invalid(
                "this terminal is in a mode that would misplace the rows; run stty sane".into(),
            ));
        }
        "\r\n"
    } else {
        "\n"
    };
    // Whoever reads a pipe may leave early. That is an error, not a panic.
    out.write_all((rows.join(end) + end).as_bytes())
        .and_then(|()| out.flush())
        .map_err(|e| Error::Io(format!("standard output: {e}")))
}

/// The columns and rows of the terminal on standard output. Zero is what a
/// terminal gives that does not know its size.
fn size() -> (usize, usize) {
    rustix::termios::tcgetwinsize(std::io::stdout()).map_or((0, 0), |size| {
        (usize::from(size.ws_col), usize::from(size.ws_row))
    })
}

fn too_small((columns, rows): (usize, usize)) -> Error {
    Error::Invalid(format!(
        "this needs a terminal of at least {MIN_COLUMNS} columns and {MIN_ROWS} rows, and this one \
         says it has {columns} and {rows}. On a smaller one, text from a post could pass for this \
         program's own. Enlarge the window; if the terminal does not know its size, set the real \
         one with stty cols and rows"
    ))
}

/// Refuse a terminal that would break the rows of the approval screen, or that
/// does not say how wide it is. Output that is not a terminal is let through:
/// it gets the same rows, [`MIN_COLUMNS`] wide at most.
pub fn check_columns() -> Result<(), Error> {
    let size = size();
    if std::io::stdout().is_terminal() && size.0 < MIN_COLUMNS {
        return Err(too_small(size));
    }
    Ok(())
}

/// The rows of the terminal, if it can show a request page by page.
pub fn check_size() -> Result<usize, Error> {
    let size = size();
    if size.0 < MIN_COLUMNS || size.1 < MIN_ROWS {
        return Err(too_small(size));
    }
    Ok(size.1)
}

/// The terminal in the mode the approval screen needs, until this is dropped or
/// [`LineMode::restore`] is called. Only for a command that asks its questions
/// there, with standard input and output both on it.
///
/// Another program may have left it otherwise. Without line editing one read
/// can hold many lines, and typed-ahead ones could no longer be dropped.
/// Without output processing a row starts where the last one ended, not behind
/// its margin.
#[derive(Debug)]
pub struct LineMode {
    input: Termios,
    output: Termios,
}

impl LineMode {
    /// Set the mode on standard input and output.
    ///
    /// # Errors
    ///
    /// If either is not a terminal. Neither is changed then.
    pub fn set() -> Result<Self, Error> {
        let (input, output) = (std::io::stdin(), std::io::stdout());
        // Both are noted before either is changed, so dropping `was` undoes it.
        let was = Self {
            input: tcgetattr(&input).map_err(mode_error)?,
            output: tcgetattr(&output).map_err(mode_error)?,
        };
        use_lines(&input)?;
        use_lines(&output)?;
        Ok(was)
    }

    /// Put back what was there.
    pub fn restore(&self) {
        let _ = tcsetattr(std::io::stdout(), OptionalActions::Now, &self.output);
        let _ = tcsetattr(std::io::stdin(), OptionalActions::Now, &self.input);
    }
}

impl Drop for LineMode {
    fn drop(&mut self) {
        self.restore();
    }
}

fn mode_error(e: rustix::io::Errno) -> Error {
    Error::Io(format!("terminal: {}", std::io::Error::from(e)))
}

fn use_lines(terminal: impl AsFd) -> Result<(), Error> {
    let mut mode = tcgetattr(&terminal).map_err(mode_error)?;
    mode.input_modes.insert(InputModes::ICRNL);
    mode.input_modes
        .remove(InputModes::IGNCR | InputModes::INLCR);
    mode.output_modes
        .insert(OutputModes::OPOST | OutputModes::ONLCR);
    mode.output_modes
        .remove(OutputModes::OCRNL | OutputModes::ONLRET);
    let edit = LocalModes::ECHO | LocalModes::ECHOE | LocalModes::ECHOK;
    mode.local_modes
        .insert(LocalModes::ICANON | LocalModes::ISIG | edit);
    tcsetattr(&terminal, OptionalActions::Now, &mode).map_err(mode_error)
}

/// Ask on the terminal and read a line, or nothing at the end of input. What
/// was typed before the question was shown is dropped, if the terminal is in
/// [`LineMode`].
pub fn answer(prompt: &str) -> Result<Option<String>, Error> {
    let failed = |e: std::io::Error| Error::Io(format!("terminal: {e}"));
    let stdin = std::io::stdin();
    rustix::termios::tcflush(&stdin, rustix::termios::QueueSelector::IFlush)
        .map_err(|e| failed(e.into()))?;
    ask(prompt);
    let mut line = String::new();
    let read = stdin.read_line(&mut line).map_err(failed)?;
    Ok((read > 0).then(|| line.trim().to_owned()))
}

/// Show `rows` a page at a time, never more than the terminal holds, and leave
/// room under the last page for `after` more rows and a question. Only an
/// empty line turns the page. False if the reader stopped before the end.
pub fn page(rows: &[String], after: usize) -> Result<bool, Error> {
    let mut shown = 0;
    loop {
        // Again for each page: the window may have changed.
        let room = check_size()? - 1;
        let next = rows.len().min(shown + room);
        say_rows(&rows[shown..next]);
        let fits = next - shown + after <= room;
        shown = next;
        if shown == rows.len() && fits {
            return Ok(true);
        }
        let prompt = format!("Row {shown} of {}. Enter for more, q to stop: ", rows.len());
        if answer(&prompt)?.as_deref() != Some("") {
            return Ok(false);
        }
        if shown == rows.len() {
            check_size()?;
            return Ok(true);
        }
    }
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
    fn notes_are_short_and_few() {
        let mut notes = Notes::new();
        let long = "\u{1b}é".repeat(100_000);
        let first = notes.admit(&long, 100).expect("printed");
        assert!(first.ends_with(" ... (199700 more characters)"), "{first}");
        assert!(escape(&first).len() < 10 * NOTE_CHARS);
        let printed = (0..1_000).filter_map(|_| notes.admit("x", 159)).count();
        assert_eq!(printed, NOTES_PER_MINUTE - 1);
        let next = notes.admit("x", 160).expect("a minute later");
        assert_eq!(next, "(991 lines not shown) x");
        assert_eq!(notes.admit("x", 219).expect("room"), "x");
    }

    #[test]
    fn escapes_cannot_be_faked() {
        assert_ne!(escape("\u{200b}"), escape("\\u{200b}"));
        assert_ne!(escape("\r"), escape("\\r"));
    }

    #[test]
    fn a_space_that_is_not_a_plain_space_is_written_out() {
        for c in ['\u{a0}', '\u{1680}', '\u{2003}', '\u{202f}', '\u{3000}'] {
            let shown = format!("\\u{{{:x}}}", u32::from(c));
            assert_eq!(escape(&format!("a{c}b")), format!("a{shown}b"));
        }
    }

    #[test]
    fn wide_characters_do_not_make_a_row_too_wide() {
        for c in ['本', '🙂', '\u{ff21}'] {
            for row in content(&c.to_string().repeat(300)) {
                let wide = row.chars().filter(|x| *x == c).count();
                assert!(row.chars().count() + wide <= MIN_COLUMNS, "{row}");
            }
        }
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
