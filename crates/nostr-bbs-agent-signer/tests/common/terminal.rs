//! The program on a terminal of its own.

use std::io::{Read, Write};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;

use rustix::termios::{tcgetattr, tcsetattr, OptionalActions, Termios};

/// How the question that approves ends.
pub const PROMPT: &str = "characters of the event id: ";
/// How the question between two pages ends.
pub const MORE: &str = "Enter for more, q to stop: ";

pub struct Terminal {
    screen: std::fs::File,
    child: Child,
    output: Receiver<Vec<u8>>,
    raw: Vec<u8>,
    pub shown: String,
    /// How much of `shown` [`Terminal::next`] has passed.
    passed: usize,
}

impl Terminal {
    pub fn run(args: &[&str]) -> Self {
        Self::sized(args, 80, 24)
    }

    /// Run the program on a terminal of this size.
    pub fn sized(args: &[&str], columns: u16, rows: u16) -> Self {
        let mut program = Command::new(env!("CARGO_BIN_EXE_nostr-bbs-agent-signer"));
        program.args(args);
        Self::with(program, columns, rows, |_| {})
    }

    /// Run `program` on a terminal of this size, in the mode `set` leaves.
    pub fn with(program: Command, columns: u16, rows: u16, set: impl Fn(&mut Termios)) -> Self {
        Self::start(program, columns, rows, set, None)
    }

    /// As [`Terminal::with`], but with standard output in a pipe.
    pub fn piped(program: Command, set: impl Fn(&mut Termios)) -> (Self, ChildStdout) {
        let mut terminal = Self::start(program, 80, 24, set, Some(Stdio::piped()));
        let output = terminal.child.stdout.take().expect("a pipe");
        (terminal, output)
    }

    fn start(
        mut program: Command,
        columns: u16,
        rows: u16,
        set: impl Fn(&mut Termios),
        stdout: Option<Stdio>,
    ) -> Self {
        use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
        let pty = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("pty");
        grantpt(&pty).and_then(|()| unlockpt(&pty)).expect("pty");
        let name = ptsname(&pty, Vec::new()).expect("name");
        let name = name.to_str().expect("utf-8").to_owned();
        let screen: std::fs::File = pty.into();
        resize(&screen, columns, rows);
        let mut mode = tcgetattr(&screen).expect("mode");
        set(&mut mode);
        tcsetattr(&screen, OptionalActions::Now, &mode).expect("mode");
        let open = || {
            let options = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&name);
            Stdio::from(options.expect("terminal"))
        };
        let child = program
            .stdin(open())
            .stdout(stdout.unwrap_or_else(open))
            .stderr(open())
            .spawn()
            .expect("spawn");
        let (send, output) = channel();
        let mut reader = screen.try_clone().expect("terminal");
        // Ends when the program has gone: reading then fails.
        std::thread::spawn(move || {
            let mut buffer = [0; 4096];
            while let Ok(n @ 1..) = reader.read(&mut buffer) {
                if send.send(buffer[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        Self {
            screen,
            child,
            output,
            raw: Vec::new(),
            shown: String::new(),
            passed: 0,
        }
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// The mode the terminal is in.
    pub fn mode(&self) -> Termios {
        tcgetattr(&self.screen).expect("mode")
    }

    /// Send the program a signal and wait for its end.
    pub fn signal(&mut self, signal: rustix::process::Signal) -> std::process::ExitStatus {
        let pid = rustix::process::Pid::from_child(&self.child);
        rustix::process::kill_process(pid, signal).expect("signal");
        self.child.wait().expect("wait")
    }

    pub fn wait(&mut self) -> std::process::ExitStatus {
        self.child.wait().expect("wait")
    }

    pub fn resize(&self, columns: u16, rows: u16) {
        resize(&self.screen, columns, rows);
    }

    /// Read some more. False when the program has gone.
    fn read(&mut self) -> bool {
        use std::sync::mpsc::RecvTimeoutError::{Disconnected, Timeout};
        match self.output.recv_timeout(Duration::from_secs(60)) {
            Ok(bytes) => {
                self.raw.extend(bytes);
                self.shown = String::from_utf8_lossy(&self.raw).into_owned();
                true
            }
            Err(Disconnected) => false,
            Err(Timeout) => panic!("nothing for a minute after {:?}", self.shown),
        }
    }

    /// Read until `text` is on the screen, or the program has gone.
    pub fn until(&mut self, text: &str) -> &str {
        while !self.shown.contains(text) && self.read() {}
        assert!(
            self.shown.contains(text),
            "{text:?} not in {:?}",
            self.shown
        );
        &self.shown
    }

    /// Which of `texts` comes next, or none if the program ends first.
    pub fn next(&mut self, texts: &[&str]) -> Option<usize> {
        loop {
            let rest = &self.shown[self.passed..];
            let found = texts.iter().enumerate();
            let found = found.filter_map(|(i, t)| Some((rest.find(t)? + t.len(), i)));
            if let Some((end, i)) = found.min() {
                self.passed += end;
                return Some(i);
            }
            if !self.read() {
                return None;
            }
        }
    }

    /// How often `text` is on the screen by now.
    pub fn count(&mut self, text: &str) -> usize {
        while let Ok(bytes) = self.output.try_recv() {
            self.raw.extend(bytes);
        }
        self.shown = String::from_utf8_lossy(&self.raw).into_owned();
        self.shown.matches(text).count()
    }

    pub fn type_line(&mut self, line: &str) {
        self.screen
            .write_all(format!("{line}\n").as_bytes())
            .expect("type");
    }
}

fn resize(screen: &std::fs::File, columns: u16, rows: u16) {
    let size = rustix::termios::Winsize {
        ws_row: rows,
        ws_col: columns,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    rustix::termios::tcsetwinsize(screen, size).expect("size");
}

impl Terminal {
    /// Whether the program ends within ten seconds, given an end of input, which
    /// answers any question it asks.
    fn ended(&mut self) -> bool {
        const END_OF_INPUT: u8 = 4;
        for _ in 0..1000 {
            match self.child.try_wait() {
                Ok(None) => {}
                Ok(Some(_)) => return true,
                Err(_) => return false,
            }
            // Every time: what is typed before a question is asked is dropped.
            let _ = self.screen.write_all(&[END_OF_INPUT]);
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }
}

/// A program killed on its way out leaves half a coverage profile, which the
/// coverage job cannot read. So a program that ends by itself is waited for. A
/// running signer does not end by itself, and is killed at once: asked to stop,
/// it may take ten seconds.
impl Drop for Terminal {
    fn drop(&mut self) {
        let serving = self.shown.contains("Signing for ");
        let hangs = !serving && !self.ended();
        if hangs {
            // Not with `eprintln!`, which the test harness hides if the test passes.
            let id = self.child.id();
            let _ = writeln!(
                std::io::stderr(),
                "killed a program that had not ended after ten seconds: process {id}"
            );
        }
        if serving || hangs {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// The event id on an approval screen.
pub fn shown_id(screen: &str) -> String {
    let id = screen.split("event id ").nth(1).expect("an id");
    id.chars().take(64).collect()
}
