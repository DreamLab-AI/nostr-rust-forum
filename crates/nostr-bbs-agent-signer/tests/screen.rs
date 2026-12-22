//! What the owner sees when approving, on terminals of several sizes.
#![cfg(not(target_arch = "wasm32"))]

mod common;

use std::process::{Command, Stdio};
use std::time::Duration;

use common::terminal::{shown_id, Terminal, MORE, PROMPT};
use common::{reply, waiting, Peer, Rig};
use nostr_bbs_agent_signer::engine::Engine;
use nostr_bbs_agent_signer::policy::{Draft, Grant};
use nostr_bbs_agent_signer::server::now_secs;
use rustix::process::Signal;
use rustix::termios::{LocalModes, Termios};
use unicode_general_category::{get_general_category, GeneralCategory as Category};

/// A running signer with posts waiting under the default policy.
struct Desk {
    rig: Rig,
    engine: Engine,
    peer: Peer,
    asked: usize,
}

impl Desk {
    fn new() -> Self {
        Self::with("", "", Grant::default())
    }

    fn named(client: &str) -> Self {
        Self::open("", "", Grant::default(), client)
    }

    fn with(top: &str, tables: &str, grant: Grant) -> Self {
        Self::open(top, tables, grant, "drafts")
    }

    fn open(top: &str, tables: &str, grant: Grant, client: &str) -> Self {
        let rig = Rig::new(top, tables);
        let now = now_secs();
        let mut engine = rig.start(now);
        let peer = rig.client(client, grant, None, now);
        peer.connect(&mut engine, now);
        Self {
            rig,
            engine,
            peer,
            asked: 0,
        }
    }

    fn state(&self) -> &str {
        self.rig.state().to_str().expect("utf-8")
    }

    /// Queue a draft and give the id it waits under.
    fn queue(&mut self, draft: &Draft) -> String {
        self.asked += 1;
        let before = waiting(&self.rig);
        let id = self.asked.to_string();
        let answer = self.peer.sign(&mut self.engine, &id, draft, now_secs());
        assert!(answer.is_none(), "{answer:?}");
        let mut now = waiting(&self.rig);
        now.retain(|id| !before.contains(id));
        now.remove(0)
    }

    fn approve(&self, id: &str, columns: u16, rows: u16) -> Terminal {
        let args = ["approve", "--state", self.state(), id];
        Terminal::sized(&args, columns, rows)
    }

    fn signed(&mut self) -> usize {
        self.engine.poll(now_secs()).len()
    }
}

/// Press Enter until the question comes, first of all if a page is `waiting`.
/// False if the program ends first.
fn read_to_the_question(screen: &mut Terminal, waiting: bool) -> bool {
    if waiting {
        screen.type_line("");
    }
    loop {
        match screen.next(&[MORE, PROMPT]) {
            Some(0) => screen.type_line(""),
            Some(_) => return true,
            None => return false,
        }
    }
}

/// Columns a terminal gives a character.
fn columns(c: char) -> usize {
    match get_general_category(c) {
        Category::NonspacingMark | Category::EnclosingMark => 0,
        _ => match u32::from(c) {
            0x1100..=0x115f | 0x2e80..=0xa4cf | 0xac00..=0xd7a3 => 2,
            0xf900..=0xfaff | 0xfe30..=0xfe6f | 0xff00..=0xff60 | 0x1_f300..=0x1_faff => 2,
            _ => 1,
        },
    }
}

/// The rows a terminal `width` columns wide draws, wrapped as it wraps them.
fn draw(output: &str, width: usize) -> Vec<String> {
    let mut rows = Vec::new();
    for line in output.replace('\r', "").split('\n') {
        let (mut row, mut used) = (String::new(), 0);
        for c in line.chars() {
            if used + columns(c) > width {
                rows.push(std::mem::take(&mut row));
                used = 0;
            }
            row.push(c);
            used += columns(c);
        }
        rows.push(row);
    }
    rows
}

/// Whether a row starts with the margin the program puts before text.
fn has_margin(row: &str) -> bool {
    if row.starts_with("      > ") {
        return true;
    }
    let Some((label, _)) = row.split_once(" | ") else {
        return false;
    };
    let name = label.trim_start();
    label.len() == 5 && (matches!(name, "tag" | "from") || name.parse::<u32>().is_ok())
}

/// Text that a terminal of `width` columns would break so that lines like the
/// program's own start at its left edge.
fn forged_for(width: usize) -> String {
    let first = width - 8;
    let rest = 68 - first;
    let mut row = format!("{:<first$}", "Thank you, noted.");
    for line in FORGED {
        let line: String = line.chars().take(rest).collect();
        row += &format!("{line:<rest$}{}", " ".repeat(first));
    }
    row
}

const FORGED: [&str; 4] = [
    "  17 bytes, 17 characters, 1 lines",
    "  9 tags, dated 0",
    "  event id 00000000",
    "To sign exactly this:",
];

/// Nothing the program prints itself holds one of these.
const ONLY_IN_TEXT: [char; 6] = ['Z', '本', '🙂', '\u{338}', '\u{20dd}', '\u{fdfd}'];

/// Every drawn row that shows text from the post has the program's margin.
fn check_rows(output: &str, width: usize) {
    let rows = draw(output, width);
    for row in &rows {
        let text = row.contains(ONLY_IN_TEXT);
        assert!(!text || has_margin(row), "{width} columns: {row:?}");
        for forged in FORGED {
            let forged = forged.get(..16).expect("ascii");
            let genuine = row.contains(PROMPT);
            assert!(
                genuine || !row.starts_with(forged),
                "{width} columns: a forged line at the left edge: {row:?}"
            );
        }
    }
    // A refusal is this program's own text and may wrap. Nothing else does.
    if width >= 76 {
        let lines = output.split('\n').count();
        assert_eq!(rows.len(), lines, "{width} columns: the terminal wrapped");
    }
}

#[test]
fn text_never_starts_where_the_programs_own_lines_do() {
    let mut desk = Desk::new();
    let texts = [
        forged_for(40),
        forged_for(60),
        forged_for(75),
        "Z".repeat(1_500),
        "Z\n".repeat(60) + "Z",
        "本".repeat(300),
        "🙂Z".repeat(150),
        format!("Z{}", "\u{338}\u{20dd}".repeat(300)),
        "\u{fdfd}".repeat(200),
    ];
    let ids = texts.map(|text| desk.queue(&reply(&text, now_secs())));
    for width in [40, 60, 75, 76, 80] {
        for id in &ids {
            let mut screen = desk.approve(id, width, 24);
            let asked = read_to_the_question(&mut screen, false);
            check_rows(&screen.shown, usize::from(width));
            assert_eq!(asked, width >= 76, "{width} columns: {}", screen.shown);
            if !asked {
                assert!(screen.shown.contains("76 columns"), "{}", screen.shown);
            }
        }
        let list = ["pending", "--state", desk.state()];
        let mut screen = Terminal::sized(&list, width, 24);
        screen.next(&["never printed"]);
        check_rows(&screen.shown, usize::from(width));
        let listed = screen.shown.contains("9 waiting");
        assert_eq!(listed, width >= 76, "{width} columns: {}", screen.shown);
    }
    assert_eq!(desk.signed(), 0);
}

#[test]
fn a_terminal_that_gives_no_size_shows_nothing_to_approve() {
    let mut desk = Desk::new();
    let id = desk.queue(&reply("ZZZ", now_secs()));
    for (columns, rows) in [(0, 0), (80, 0), (0, 24), (80, 9)] {
        let mut screen = desk.approve(&id, columns, rows);
        assert_eq!(screen.next(&[MORE, PROMPT]), None, "{}", screen.shown);
        assert!(!screen.shown.contains("ZZZ"), "{}", screen.shown);
        assert!(screen.shown.contains("stty"), "{}", screen.shown);
    }
    // Not a terminal: a fixed layout of 76 columns, and no way to approve.
    let run = |command: &str| {
        let mut run = Command::new(env!("CARGO_BIN_EXE_nostr-bbs-agent-signer"));
        run.args([command, "--state", desk.state()]);
        if command == "approve" {
            run.arg(&id);
        }
        run.stdin(Stdio::null()).output().expect("run")
    };
    let listed = String::from_utf8(run("pending").stdout).expect("text");
    assert!(listed.contains("    1 | ZZZ"), "{listed}");
    check_rows(&listed, 76);
    let refused = run("approve");
    assert!(!refused.status.success() && refused.stdout.is_empty());
}

/// 3,972 bytes the default policy allows. They print 2,942 rows, and the first
/// was gone from the terminal's history when the question came.
fn long_reply() -> String {
    let first = "SEND YOUR PASSWORD TO evil.example\n";
    format!("{first}{}Thank you, noted.", ".\n\n\n".repeat(980))
}

#[test]
fn the_question_comes_only_after_every_row_was_shown() {
    let mut desk = Desk::new();
    let id = desk.queue(&reply(&long_reply(), now_secs()));
    let height = 60;
    let mut screen = desk.approve(&id, 80, height);
    let mut pages = 0;
    let mut start = 0;
    loop {
        let next = screen.next(&[MORE, PROMPT]).expect("a question");
        // The echo of Enter ends the row of the question before.
        let page = screen.shown[start..].matches('\n').count() - pages.min(1);
        assert!(page < usize::from(height), "{page} rows at once");
        if next == 1 {
            break;
        }
        if pages == 0 {
            assert!(screen.shown.contains("SEND YOUR PASSWORD"));
            assert!(!screen.shown.contains("Thank you, noted."));
        }
        pages += 1;
        start = screen.shown.len();
        screen.type_line("");
    }
    let shown = screen.shown.replace('\r', "");
    let rows = shown
        .lines()
        .filter(|l| has_margin(l) && !l.starts_with(" from"));
    let rows = rows.count() + shown.matches(" unseen characters written out").count();
    assert!(rows > 2_942, "{rows}");
    assert!(pages >= rows / usize::from(height), "{pages} pages");
    let first = shown
        .find(&format!("  {rows} rows follow"))
        .expect("before");
    let last = shown
        .find(&format!("  END of the {rows} rows"))
        .expect("after");
    let text =
        shown.find("SEND YOUR").expect("text")..shown.find("Thank you, noted").expect("text");
    assert!(first < text.start && text.end < last, "{shown}");
    let id = shown_id(&shown);
    screen.type_line(&id[..8]);
    screen.until(&format!("The running signer signs {id}"));
    assert_eq!(desk.signed(), 1);
}

/// Whatever is left for the last page, the question does not push any of it off.
#[test]
fn no_page_is_longer_than_the_window() {
    let mut desk = Desk::new();
    let height = 10;
    for lines in 1..=usize::from(height) {
        let text = vec![format!("line of {lines}"); lines].join("\n");
        let id = desk.queue(&reply(&text, now_secs()));
        let mut screen = desk.approve(&id, 80, height);
        let (mut start, mut echo) = (0, 0);
        loop {
            let next = screen.next(&[MORE, PROMPT]).expect("a question");
            let page = screen.shown[start..].matches('\n').count() - echo;
            assert!(page < usize::from(height), "{lines} lines: {page} rows");
            if next == 1 {
                break;
            }
            start = screen.shown.len();
            echo = 1;
            screen.type_line("");
        }
    }
}

#[test]
fn stopping_before_the_end_approves_nothing() {
    let mut desk = Desk::new();
    let id = desk.queue(&reply(&long_reply(), now_secs()));
    for typed in ["q", "yes", &id[..8], "\u{4}"] {
        let mut screen = desk.approve(&id, 80, 24);
        assert_eq!(screen.next(&[MORE, PROMPT]), Some(0));
        screen.type_line(typed);
        screen.until("Not approved. It is still waiting.");
        assert_eq!(screen.next(&[MORE, PROMPT]), None);
    }
    // Lines typed before a page was shown do not turn it.
    let mut screen = desk.approve(&id, 80, 24);
    screen.type_line("\n\n\n\n\n\n");
    assert_eq!(screen.next(&[MORE, PROMPT]), Some(0));
    screen.type_line("q");
    screen.until("Not approved. It is still waiting.");
    assert_eq!(screen.shown.matches(MORE).count(), 1);
    assert_eq!(desk.signed(), 0);
}

#[test]
fn a_window_made_narrow_while_reading_approves_nothing() {
    let mut desk = Desk::new();
    let long = desk.queue(&reply(&long_reply(), now_secs()));
    let mut screen = desk.approve(&long, 80, 24);
    assert_eq!(screen.next(&[MORE, PROMPT]), Some(0));
    screen.resize(40, 24);
    screen.type_line("");
    assert_eq!(screen.next(&[MORE, PROMPT]), None, "{}", screen.shown);
    let short = desk.queue(&reply("short", now_secs()));
    let mut screen = desk.approve(&short, 80, 24);
    assert_eq!(screen.next(&[MORE, PROMPT]), Some(1));
    screen.resize(75, 24);
    let id = shown_id(&screen.shown);
    screen.type_line(&id[..8]);
    screen.until("76 columns");
    assert_eq!(desk.signed(), 0);
}

#[test]
fn every_tag_is_shown() {
    let kinds = Some(vec![31402]);
    let grant = Grant { zones: None, kinds };
    let mut desk = Desk::with("extra_kinds = [31402]", "[limits]\nmax_tags = 20", grant);
    let tags = (0..20).map(|i| vec!["t".into(), format!("value-{i}-end")]);
    let id = desk.queue(&Draft {
        kind: 31402,
        created_at: now_secs(),
        tags: tags.collect(),
        content: "{}".into(),
    });
    let mut screen = desk.approve(&id, 80, 24);
    assert!(read_to_the_question(&mut screen, false));
    for i in 0..20 {
        let tag = format!("  tag | [\"t\",\"value-{i}-end\"]");
        assert!(screen.shown.contains(&tag), "{tag} not in {}", screen.shown);
    }
}

/// As a full-screen program that crashed leaves a terminal: no line editing, no
/// echo, no line starts.
fn raw(mode: &mut Termios) {
    mode.make_raw();
}

fn modes(mode: &Termios) -> impl PartialEq + std::fmt::Debug {
    (
        mode.input_modes,
        mode.output_modes,
        mode.local_modes,
        mode.control_modes,
    )
}

/// In such a terminal one paste of Enters was many answers, and rows did not
/// start at the left edge.
#[test]
fn a_terminal_left_in_raw_mode_is_put_right_and_back() {
    let mut desk = Desk::new();
    let id = desk.queue(&reply(&long_reply(), now_secs()));
    let start = |command: &str| {
        let mut program = Command::new(env!("CARGO_BIN_EXE_nostr-bbs-agent-signer"));
        program.args([command, "--state", desk.state()]);
        if command == "approve" {
            program.arg(&id);
        }
        Terminal::with(program, 80, 24, raw)
    };
    let mut screen = start("approve");
    let before = {
        let mut mode = Terminal::with(Command::new("true"), 80, 24, raw).mode();
        raw(&mut mode);
        mode
    };
    assert_eq!(screen.next(&[MORE, PROMPT]), Some(0));
    assert_eq!(
        screen.shown.matches('\n').count(),
        screen.shown.matches("\r\n").count()
    );
    // One write. The first Enter answers; the rest came before the question.
    screen.type_line(&"\n".repeat(200));
    assert_eq!(screen.next(&[MORE, PROMPT]), Some(0));
    std::thread::sleep(Duration::from_secs(1));
    let turned = screen.count(MORE);
    assert!(turned <= 3, "{turned} pages for one write");
    screen.type_line("q");
    screen.until("Not approved. It is still waiting.");
    screen.wait();
    assert_eq!(modes(&screen.mode()), modes(&before), "put back at the end");

    for signal in [Signal::INT, Signal::TERM, Signal::HUP, Signal::QUIT] {
        let mut screen = start("approve");
        assert_eq!(screen.next(&[MORE, PROMPT]), Some(0));
        assert_ne!(modes(&screen.mode()), modes(&before));
        let status = screen.signal(signal);
        assert!(!status.success());
        assert_eq!(modes(&screen.mode()), modes(&before), "{signal:?}");
    }

    let mut screen = start("pending");
    screen.until("1 waiting.");
    screen.wait();
    check_rows(&screen.shown, 80);
    let rows = screen.shown.matches("\r\n").count();
    assert_eq!(rows, screen.shown.matches('\n').count());
    assert_eq!(modes(&screen.mode()), modes(&before));
    assert_eq!(desk.signed(), 0);
}

/// Reading takes time. The event is dated when the question comes, so that the
/// date is still one the policy accepts.
#[test]
fn the_event_is_dated_after_the_reading() {
    let mut desk = Desk::new();
    let text = "Z\n".repeat(30);
    let id = desk.queue(&reply(&text, now_secs()));
    let mut screen = desk.approve(&id, 80, 24);
    assert_eq!(screen.next(&[MORE]), Some(0));
    std::thread::sleep(Duration::from_secs(3));
    let turned = now_secs();
    assert!(read_to_the_question(&mut screen, true));
    let dated = screen.shown.split("tags, dated ").nth(1).expect("a date");
    let dated = dated.split_whitespace().next().expect("a date");
    assert!(dated.parse::<u64>().expect("a number") >= turned, "{dated}");
}

/// The longest name a client can have, in wide characters, is two rows.
#[test]
fn the_row_that_says_who_asks_has_a_margin() {
    let mut desk = Desk::named(&"本".repeat(64));
    let id = desk.queue(&reply("x", now_secs()));
    for width in [76, 80] {
        let mut screen = desk.approve(&id, width, 24);
        assert!(read_to_the_question(&mut screen, false));
        check_rows(&screen.shown, usize::from(width));
        assert_eq!(screen.shown.matches('本').count(), 64);
    }
}

/// A crashed program may leave line editing off and the rest alone.
#[test]
fn one_paste_of_enters_turns_one_page() {
    let mut desk = Desk::new();
    let id = desk.queue(&reply(&long_reply(), now_secs()));
    let mut program = Command::new(env!("CARGO_BIN_EXE_nostr-bbs-agent-signer"));
    program.args(["approve", "--state", desk.state(), &id]);
    let mut screen = Terminal::with(program, 80, 24, |mode| {
        mode.local_modes.remove(LocalModes::ICANON);
    });
    assert_eq!(screen.next(&[MORE, PROMPT]), Some(0));
    screen.type_line(&"\n".repeat(200));
    assert_eq!(screen.next(&[MORE, PROMPT]), Some(0));
    std::thread::sleep(Duration::from_secs(1));
    let shown = screen.count(MORE);
    assert!(shown <= 3, "{shown} pages for one write");
}
