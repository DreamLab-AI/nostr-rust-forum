//! What the owner sees when approving, on terminals of several sizes.
#![cfg(not(target_arch = "wasm32"))]

mod common;

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::Duration;

use common::terminal::{shown_id, Terminal, MORE, PROMPT};
use common::{reply, waiting, Peer, Rig};
use nostr_bbs_agent_signer::engine::Engine;
use nostr_bbs_agent_signer::policy::{Draft, Grant};
use nostr_bbs_agent_signer::server::now_secs;
use rustix::process::Signal;
use rustix::termios::{LocalModes, OutputModes, Termios};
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
        Self::over(Rig::new(top, tables), grant, client)
    }

    fn over(rig: Rig, grant: Grant, client: &str) -> Self {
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
    let names = ["tag", "from", "card", "board", "to"];
    label.len() == 5 && (names.contains(&name) || name.parse::<u32>().is_ok())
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
    for (columns, rows) in [(0, 0), (80, 0), (0, 24), (80, 10)] {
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
    let height = 11;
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
    mode.output_modes.remove(OutputModes::ONLCR);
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

/// `pending`, with more to list than a pipe holds.
fn long_list() -> (Desk, Command) {
    let mut desk = Desk::new();
    for i in 0..5 {
        desk.queue(&reply(&format!("{i}{}", long_reply()), now_secs()));
    }
    let mut program = Command::new(env!("CARGO_BIN_EXE_nostr-bbs-agent-signer"));
    program.args(["pending", "--state", desk.state()]);
    (desk, program)
}

/// Where a carriage return becomes a line feed, no row can be put at the left
/// edge, so nothing is listed.
#[test]
fn a_terminal_without_carriage_returns_lists_nothing() {
    let mut desk = Desk::new();
    desk.queue(&reply("ZZZ", now_secs()));
    let mut program = Command::new(env!("CARGO_BIN_EXE_nostr-bbs-agent-signer"));
    program.args(["pending", "--state", desk.state()]);
    let mut screen = Terminal::with(program, 80, 24, |mode| {
        mode.output_modes.insert(OutputModes::OCRNL);
        mode.output_modes.remove(OutputModes::ONLCR);
    });
    screen.until("run stty sane");
    assert!(!screen.wait().success());
    assert!(!screen.shown.contains("ZZZ"), "{}", screen.shown);
}

/// As the shell's `pending | less` does. The terminal belongs to the other
/// program then, so its mode is not this one's to change.
#[test]
fn a_piped_list_leaves_the_terminal_alone() {
    let (_desk, list) = long_list();
    // More than a pipe holds, so the program waits in the middle of it.
    let (mut screen, mut output) = Terminal::piped(list, raw);
    let mut wanted = screen.mode();
    raw(&mut wanted);
    output.read_exact(&mut [0]).expect("a first byte");
    std::thread::sleep(Duration::from_millis(500));
    let during = screen.mode();
    assert_eq!(modes(&during), modes(&wanted), "changed while piped");
    // The reader goes early, as when `less` is left.
    drop(output);
    assert!(!screen.wait().success());
    assert_eq!(modes(&screen.mode()), modes(&wanted), "changed at the end");
    assert_eq!(screen.next(&["panicked"]), None, "{}", screen.shown);
}

/// As the shell's `pending > file &` does, and `pending &`. A job in the
/// background is stopped if it changes the terminal's mode.
#[test]
fn a_list_in_the_background_is_not_stopped() {
    let (desk, list) = long_list();
    let file = desk.rig.state().join("list");
    for to_file in [true, false] {
        let to = if to_file { "> \"$0\"" } else { "" };
        let mut program = Command::new("setsid");
        program.args(["-c", "bash", "-c"]);
        program.arg(format!("set -m; \"$@\" {to} & wait $!; echo \"ended $?.\""));
        program.arg(&file).arg(list.get_program());
        program.args(list.get_args());
        let mut screen = Terminal::with(program, 80, 24, |_| {});
        let before = modes(&screen.mode());
        screen.next(&["never printed"]);
        let end = screen.shown.contains("ended 0.");
        assert!(end, "to a file: {to_file}: {}", screen.shown);
        assert_eq!(modes(&screen.mode()), before);
        assert_eq!(screen.shown.contains("5 waiting."), !to_file);
    }
    let listed = std::fs::read_to_string(&file).expect("the list");
    assert!(listed.contains("5 waiting.") && !listed.contains('\r'));
    check_rows(&listed, 76);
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

/// The example policy in the runbook, with this rig's key and relay.
fn example_policy(rig: &Rig) -> nostr_bbs_agent_signer::policy::Policy {
    let runbook = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/runbooks/agent-signer.md"
    );
    let runbook = std::fs::read_to_string(runbook).expect("runbook");
    let example = runbook.split("### Example: an agent that asks").nth(1);
    let example = example.and_then(|e| e.split("```toml\n").nth(1));
    let example = example
        .and_then(|e| e.split("```").next())
        .expect("example");
    let text = example
        .replace("<agent public key>", &rig.agent)
        .replace("wss://<request relay>", "ws://127.0.0.1:1")
        .replace("wss://<forum relay>", "wss://forum.example");
    nostr_bbs_agent_signer::policy::Policy::parse(&text).expect("the example loads")
}

/// A kanban request of eleven tags, as long as the example policy allows, on
/// the narrowest window and on the usual one.
#[test]
fn a_long_kanban_request_is_shown_whole_and_page_by_page() {
    let mut rig = Rig::new("", "");
    rig.policy = example_policy(&rig);
    let kinds = Some(vec![31402]);
    let mut desk = Desk::over(rig, Grant { zones: None, kinds }, "cards");
    let names = [
        "d",
        "k",
        "a",
        "board",
        "card_d",
        "target_col",
        "card_text",
        "p",
        "title",
        "result",
        "t",
    ];
    let forged = FORGED.map(|l| format!("{l:<76}")).concat();
    let value = |i: usize| {
        let mut value = format!("Z{i} {forged}");
        value += &"Z".repeat(1_020 - value.len());
        value + "TAIL"
    };
    let tags: Vec<Vec<String>> = names
        .iter()
        .enumerate()
        .map(|(i, name)| vec![(*name).to_owned(), value(i)])
        .collect();
    let draft = Draft {
        kind: 31402,
        // Dated before the work, as the example allows.
        created_at: now_secs() - 1_700,
        tags: tags.clone(),
        content: "Z done".into(),
    };
    let id = desk.queue(&draft);
    for width in [76, 80] {
        let mut screen = desk.approve(&id, width, 24);
        let mut pages = 1;
        let mut start = 0;
        while screen.next(&[MORE, PROMPT]).expect("a question") == 0 {
            let page = screen.shown[start..].matches('\n').count();
            assert!(page <= 24, "{page} rows at once");
            start = screen.shown.len();
            pages += 1;
            screen.type_line("");
        }
        check_rows(&screen.shown, usize::from(width));
        let shown = screen.shown.replace('\r', "");
        let rows = shown.lines().filter(|l| has_margin(l));
        let whole: String = rows.map(|l| l.get(8..).unwrap_or_default()).collect();
        for tag in &tags {
            let tag = serde_json::json!(tag).to_string();
            assert!(whole.contains(&tag), "{} is not shown whole", &tag[..12]);
        }
        let tag_rows = shown.split("rows follow").nth(1).expect("rows");
        let tag_rows = tag_rows.split("  END of the").next().expect("rows");
        let tag_rows = tag_rows.lines().filter(|l| has_margin(l)).count() - 1;
        assert_eq!((tag_rows, pages), (11 * 16, 9), "as the runbook says");
    }
}

type Tags = Vec<Vec<String>>;

/// The last page before the question, on the smallest window and a usual one.
fn last_pages(desk: &Desk, id: &str) -> [String; 2] {
    [11, 24].map(|height| {
        let mut screen = desk.approve(id, 76, height);
        let mut start = 0;
        while screen.next(&[MORE, PROMPT]).expect("a question") == 0 {
            start = screen.shown.len();
            screen.type_line("");
        }
        check_rows(&screen.shown, 76);
        let last = screen.shown[start..].replace('\r', "");
        assert!(last.matches('\n').count() <= usize::from(height));
        last
    })
}

/// A request as the forum's own code makes it, for a card on a board with this
/// name or, if there is none, one the forum makes up.
async fn forum_request(board: Option<&str>, card: Option<&str>) -> (String, Draft) {
    use nostr_bbs_core::kanban;
    let secret = nostr::Keys::generate().secret_key().to_secret_bytes();
    let column = |id: &str| (id.to_owned(), id.to_uppercase());
    let made = kanban::create_board(
        &secret,
        "Plans",
        "",
        &[column("todo"), column("done")],
        &["done".into()],
        &[],
        Some("team"),
        board.map(str::to_owned),
    );
    let board = kanban::KanbanBoard::from_event(&made.expect("board")).expect("board");
    let input = kanban::CardInput {
        d_tag: card.map(str::to_owned),
        board: board.coord(),
        title: "Write it".into(),
        column: "todo".into(),
        zone: Some("team".into()),
        ..Default::default()
    };
    let made = kanban::create_card(&secret, &input).expect("card");
    let card = kanban::KanbanCard::from_event(&made).expect("card");
    let keys = nostr_bbs_core::keys::SecretKey::from_bytes(secret).expect("key");
    let signer = nostr_bbs_core::signer::PrfSigner::new(nostr_bbs_core::keys::Keypair {
        public: keys.public_key(),
        secret: keys,
    });
    let request = kanban::create_card_approval_request_signer(&signer, &card, "done", "ready");
    let request = request.await.expect("request");
    let draft = Draft {
        kind: request.kind,
        created_at: request.created_at,
        tags: request.tags,
        content: request.content,
    };
    (board.coord(), draft)
}

/// The value the rows after `label` show.
fn summed_up(page: &str, label: &str) -> String {
    let mut rows = page.lines().skip_while(|row| !row.starts_with(label));
    let first = rows.next().expect("a row").to_owned();
    let more = rows.take_while(|row| row.starts_with("      > "));
    std::iter::once(first.as_str())
        .chain(more)
        .map(|row| &row[8..])
        .collect()
}

/// A board's address does not fit one row. A warning on every request would
/// teach the owner to ignore it.
#[tokio::test]
async fn an_ordinary_kanban_request_is_summed_up_whole_and_without_a_warning() {
    let mut rig = Rig::new("", "");
    rig.policy = example_policy(&rig);
    let kinds = Some(vec![31402]);
    let mut desk = Desk::over(rig, Grant { zones: None, kinds }, "cards");
    let longest = "n".repeat(65);
    let long_card = "c".repeat(136);
    for (name, card) in [
        (None, None),
        (Some("roadmap"), Some("write-the-guide")),
        (Some(longest.as_str()), Some(long_card.as_str())),
    ] {
        let (coord, draft) = forum_request(name, card).await;
        let card = draft.tags.iter().find(|t| t[0] == "card_d");
        let card = card.expect("a card")[1].clone();
        let id = desk.queue(&draft);
        for last in last_pages(&desk, &id) {
            assert!(!last.contains("WARNING"), "{last}");
            assert_eq!(summed_up(&last, "board | "), coord, "{last}");
            assert_eq!(summed_up(&last, " card | "), card, "{last}");
            assert_eq!(summed_up(&last, "   to | "), "done", "{last}");
            // The name stands in one piece.
            let name = coord.rsplit(':').next().expect("a name");
            assert!(last.lines().any(|row| row.ends_with(&format!(":{name}"))));
        }
    }
    // One more character does not fit.
    let (_, draft) = forum_request(Some(&"n".repeat(66)), None).await;
    let id = desk.queue(&draft);
    for last in last_pages(&desk, &id) {
        assert!(last.contains("  WARNING: cut here: board\n"), "{last}");
    }
}

/// The longest summary there can be fits the smallest window, and a space at
/// the edge of a value can be seen.
#[test]
fn the_longest_summary_fits_the_smallest_window() {
    let kinds = Some(vec![31402]);
    let limits = "[limits]\nmax_tags = 40\nmax_tag_value_bytes = 1024";
    let grant = Grant { zones: None, kinds };
    let mut desk = Desk::with("extra_kinds = [31402]", limits, grant);
    let long = "Z".repeat(500);
    let tags = [
        &["k", "30302"][..],
        &["k", "30302"],
        &["d"],
        &["card_d", &long],
        &["board", &long],
        &["target_col", &long],
    ];
    let own = |tags: &[&[&str]]| -> Tags {
        let own = |t: &&[&str]| t.iter().map(|v| (*v).to_owned()).collect();
        tags.iter().map(own).collect()
    };
    let draft = |tags: Tags| Draft {
        kind: 31402,
        created_at: now_secs(),
        tags,
        content: "{}".into(),
    };
    let id = desk.queue(&draft(own(&tags)));
    for last in last_pages(&desk, &id) {
        let rows: Vec<&str> = last.lines().collect();
        let summary = &rows[rows.len() - 11..];
        assert!(summary[0].starts_with(" card | Z"), "{last}");
        assert!(summary[7].starts_with("  WARNING: cut here: card_d, board, target_col"));
    }
    let spaced = [
        &["card_d", " Zcard"][..],
        &["board", "Zboard  "],
        &["target_col", "Zin progress "],
    ];
    let id = desk.queue(&draft(own(&spaced)));
    for last in last_pages(&desk, &id) {
        for row in [
            " card | \\u{20}Zcard\n",
            "board | Zboard\\u{20}\\u{20}\n",
            "   to | Zin progress\\u{20}\n",
        ] {
            assert!(last.contains(row), "{row:?} not in {last}");
        }
    }
}

/// What a kanban request asks can lie pages back among its other tags. It is
/// said again beside the question, with what makes it unclear.
#[test]
fn a_kanban_request_says_beside_the_question_what_it_moves_where() {
    let kinds = Some(vec![31402]);
    let limits = "[limits]\nmax_tags = 40\nmax_tag_value_bytes = 1024";
    let grant = Grant { zones: None, kinds };
    let mut desk = Desk::with("extra_kinds = [31402]", limits, grant);
    let long = format!("Z{}", forged_for(75));
    // Tags of the request, the rows expected and rows that must not be there.
    let clear = [
        ["k", "30302"],
        ["d", "kanban-approval:1"],
        ["a", "30302:x:y"],
        ["card_d", "Zcard"],
        ["board", "Zboard\\"],
        ["target_col", "Zdone"],
    ];
    let with = |more: &[&[&str]]| {
        let mut tags: Tags = vec![vec!["title".into(), "Z".repeat(900)]; 5];
        let own = |t: &[&str]| t.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>();
        tags.extend(clear.iter().map(|t| own(t)));
        tags.extend(vec![vec!["title".into(), "Z".repeat(900)]; 5]);
        tags.extend(more.iter().map(|t| own(t)));
        tags
    };
    let without = |name: &str, other: &[&[&str]]| {
        let mut tags = with(other);
        let at = tags.iter().position(|t| t[0] == name).expect("there");
        tags.remove(at);
        tags
    };
    let nine = [
        "k",
        "a",
        "board",
        "card_d",
        "target_col",
        "card_text",
        "zone",
        "d",
        "e",
    ];
    let twice = nine.map(|n| [n, "x"]);
    let twice: Vec<&[&str]> = twice.iter().chain(&twice).map(|t| &t[..]).collect();
    let empty = nine.map(|n| [n]);
    let empty: Vec<&[&str]> = empty.iter().chain(&empty).map(|t| &t[..]).collect();
    let all = nine.join(", ");
    let card = " card | Zcard";
    let cases: [(Tags, Vec<String>, &str); 7] = [
        (
            with(&[]),
            vec![
                card.into(),
                "board | Zboard\\\\".into(),
                "   to | Zdone".into(),
            ],
            "WARNING",
        ),
        (
            with(&[&["target_col", "Zreview"]]),
            vec![card.into(), "  WARNING: repeated: target_col".into()],
            "   to | ",
        ),
        (
            without("target_col", &[]),
            vec![card.into(), "  WARNING: no value: target_col".into()],
            "   to | ",
        ),
        (
            without("board", &[&["board", " "]]),
            vec![card.into(), "  WARNING: no value: board".into()],
            "board | ",
        ),
        (
            without("card_d", &[&["card_d", &long]]),
            vec![" card | Z".into(), "  WARNING: cut here: card_d".into()],
            "WARNING: no",
        ),
        (
            with(&twice),
            vec![format!("  WARNING: repeated: {all}")],
            " card | ",
        ),
        (
            with(&empty),
            vec![
                format!("  WARNING: repeated: {all}"),
                format!("  WARNING: no value: {all}"),
            ],
            " card | ",
        ),
    ];
    for (tags, wanted, unwanted) in cases {
        let id = desk.queue(&Draft {
            kind: 31402,
            created_at: now_secs(),
            tags,
            content: "{}".into(),
        });
        for last in last_pages(&desk, &id) {
            for row in &wanted {
                assert!(last.contains(row.as_str()), "{row:?} not in {last}");
            }
            assert!(!last.contains(unwanted), "{unwanted:?} in {last}");
        }
    }
    let mut listed = Terminal::sized(&["pending", "--state", desk.state()], 76, 24);
    listed.next(&["never printed"]);
    check_rows(&listed.shown, 76);
    assert_eq!(listed.shown.matches("  WARNING: repeated: ").count(), 3);
}

/// `approve`, with the terminal as its controlling one: the passphrase is read
/// from there.
fn approve_with_passphrase(desk: &Desk, id: &str, passphrase: &str) -> Terminal {
    let mut program = Command::new("setsid");
    program.args(["-c", env!("CARGO_BIN_EXE_nostr-bbs-agent-signer")]);
    program.args(["approve", "--state", desk.state(), id]);
    let mut screen = Terminal::with(program, 80, 24, |_| {});
    assert!(read_to_the_question(&mut screen, false));
    let typed = shown_id(&screen.shown);
    screen.type_line(&typed[..8]);
    screen.until("Passphrase for the key file (not shown): ");
    // The prompt comes just before the echo goes off.
    while screen.mode().local_modes.contains(LocalModes::ECHO) {
        std::thread::sleep(Duration::from_millis(10));
    }
    screen.type_line(passphrase);
    screen
}

#[test]
fn the_policy_can_ask_for_the_passphrase_at_approval() {
    let top = "approve_with_passphrase = true";
    let mut desk = Desk::with(top, "", Grant::default());
    let id = desk.queue(&reply("x", now_secs()));
    let mut screen = approve_with_passphrase(&desk, &id, "not the passphrase");
    screen.until("wrong passphrase");
    assert!(!screen.wait().success());
    assert_eq!(desk.signed(), 0);
    assert_eq!(waiting(&desk.rig).len(), 1, "still waiting");
    let mut screen = approve_with_passphrase(&desk, &id, common::PASSPHRASE);
    screen.until("The running signer signs");
    assert!(!screen.shown.contains(common::PASSPHRASE), "not echoed");
    assert_eq!(desk.signed(), 1);
}

/// A kill can leave a request waiting though its event was signed. Until the
/// signer has sent that event, the owner is told so and offered no other.
#[test]
fn a_request_already_signed_is_not_offered_for_approval() {
    let mut desk = Desk::new();
    let id = desk.queue(&reply("ZZZ", now_secs()));
    let file = desk.rig.state().join(format!("pending/{id}.json"));
    let request = std::fs::read_to_string(&file).expect("read");
    let signed = common::approve(&desk.rig, &id, now_secs());
    assert_eq!(desk.signed(), 1);
    nostr_bbs_agent_signer::files::create_private(&file, &request).expect("write");
    let list = ["pending", "--state", desk.state()];
    let mut screen = Terminal::sized(&list, 76, 24);
    screen.until("1 waiting.");
    check_rows(&screen.shown, 76);
    assert!(
        screen.shown.contains("  Already signed"),
        "{}",
        screen.shown
    );
    assert_eq!(shown_id(&screen.shown), signed);
    let mut screen = desk.approve(&id, 80, 24);
    assert_eq!(screen.next(&[MORE, PROMPT]), None, "{}", screen.shown);
    assert!(screen.shown.contains("already signed"), "{}", screen.shown);
    assert!(screen.shown.contains(&signed), "{}", screen.shown);
    let approve = screen.shown.replace("\r\n", " ");
    let mut screen = Terminal::sized(&list, 76, 24);
    screen.until("1 waiting.");
    // The signer posts nothing. The owner has to know who does, and to look.
    for shown in [&approve, &screen.shown] {
        assert!(!shown.contains("signer sends"), "{shown}");
        for said in ["the client", "posts", "heck the forum"] {
            assert!(shown.contains(said), "{said:?} not in {shown}");
        }
    }
}

/// The same text, signed for an earlier request, says nothing about this one.
#[test]
fn an_older_event_with_the_same_text_leaves_a_request_as_it_is() {
    let limits = "[limits]\nduplicate_window_secs = 1";
    let mut desk = Desk::with("", limits, Grant::default());
    let id = desk.queue(&reply("ZZZ", now_secs()));
    let first = common::approve(&desk.rig, &id, now_secs());
    assert_eq!(desk.signed(), 1);
    std::thread::sleep(Duration::from_millis(2_100));
    let id = desk.queue(&reply("ZZZ", now_secs()));
    let stored = std::fs::read_dir(desk.rig.state().join("signed"));
    assert_eq!(stored.expect("directory").count(), 1, "still there");
    let mut screen = Terminal::sized(&["pending", "--state", desk.state()], 76, 24);
    screen.until("1 waiting.");
    assert!(!screen.shown.contains("lready signed"), "{}", screen.shown);
    assert!(!screen.shown.contains(&first), "{}", screen.shown);
    let mut screen = desk.approve(&id, 80, 24);
    assert!(read_to_the_question(&mut screen, false), "{}", screen.shown);
    screen.type_line("no");
    screen.wait();
    let (done, printed) = common::command(&desk.rig, "deny", &[&id]);
    assert!(done && !printed.contains("withdrawn"), "{printed}");
}

/// Records the order of the calls that make a file appear and last.
#[cfg(target_os = "linux")]
const RECORDER: &str = r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
static void record(const char *what, const char *path) {
    char line[8192];
    int n = snprintf(line, sizeof line, "%s %s\n", what, path);
    int f = open(getenv("RECORD"), O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (f < 0 || write(f, line, n) != n) abort();
    close(f);
}
int fsync(int fd) {
    char link[64], path[4096];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, path, sizeof path - 1);
    if (n < 0) abort();
    path[n] = 0;
    int r = syscall(SYS_fsync, fd);
    record(r ? "failed" : "fsync", path);
    return r;
}
int linkat(int a, const char *from, int b, const char *to, int flags) {
    record("link", to);
    return syscall(SYS_linkat, a, from, b, to, flags);
}
"#;

/// An approval must not appear before its contents are on the disk, or a power
/// cut could leave an empty one under the right name.
#[cfg(target_os = "linux")]
#[test]
fn an_approval_is_synced_before_it_appears() {
    let mut desk = Desk::new();
    let id = desk.queue(&reply("x", now_secs()));
    let dir = tempfile::tempdir().expect("dir");
    let library = common::preloaded(dir.path(), "record", RECORDER);
    let record = dir.path().join("record");
    let mut program = Command::new(env!("CARGO_BIN_EXE_nostr-bbs-agent-signer"));
    program.args(["approve", "--state", desk.state(), &id]);
    program.env("LD_PRELOAD", &library).env("RECORD", &record);
    let mut screen = Terminal::with(program, 80, 24, |_| {});
    assert!(read_to_the_question(&mut screen, false));
    let typed = shown_id(&screen.shown);
    screen.type_line(&typed[..8]);
    screen.until("The running signer signs");
    let pending = desk.rig.state().join("pending");
    let pending = pending.canonicalize().expect("path");
    let pending = pending.to_str().expect("utf-8");
    let recorded = std::fs::read_to_string(&record).expect("a record");
    let calls: Vec<&str> = recorded.lines().collect();
    let approval = format!("{pending}/{id}.approve");
    let wanted = [
        format!("fsync {approval}.tmp-{}", screen.pid()),
        format!("link {approval}"),
        format!("fsync {pending}"),
    ];
    assert_eq!(calls, wanted);
}
