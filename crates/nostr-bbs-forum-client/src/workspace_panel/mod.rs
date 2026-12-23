//! State for the forum workspace. The shared store makes the actual
//! delegation decision. A new principal gets an entirely new panel owner.
use crate::stratum::{session::resize_control_json, terminal::VtTerminal};

#[cfg(target_arch = "wasm32")]
mod avatar;
#[cfg(target_arch = "wasm32")]
pub(crate) mod browser;
#[cfg(target_arch = "wasm32")]
use crate::stratum::windows;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Access {
    SignedOut,
    Checking,
    Denied,
    Granted(String),
}

impl Access {
    fn resolve(authenticated: bool, loaded: bool, key: Option<String>, delegated: bool) -> Self {
        match (authenticated, loaded, key, delegated) {
            (true, false, Some(_), _) => Self::Checking,
            (true, true, Some(key), true) if !key.is_empty() => Self::Granted(key),
            (true, true, Some(_), _) => Self::Denied,
            _ => Self::SignedOut,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Grid(u16, u16);

impl Grid {
    fn measured(width: f64, height: f64, cell_width: f64, line_height: f64) -> Option<Self> {
        if [width, height, cell_width, line_height]
            .iter()
            .any(|v| !v.is_finite() || *v <= 0.)
        {
            return None;
        }
        // Match the bounds of the shared VT grid, including on large displays.
        Some(Self(
            ((width / cell_width) as u16).clamp(10, 240),
            ((height / line_height) as u16).clamp(4, 100),
        ))
    }

    fn frame(self) -> String {
        resize_control_json(self.0, self.1)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Idle,
    Connecting,
    Live,
}

struct Panel {
    node: usize,
    epoch: u64,
    phase: Phase,
    grid: Option<Grid>,
    screen: Option<VtTerminal>,
    draft: String,
    confirm: bool,
}

impl Panel {
    fn new() -> Self {
        Self {
            node: 0,
            epoch: 0,
            phase: Phase::Idle,
            grid: None,
            screen: None,
            draft: String::new(),
            confirm: false,
        }
    }

    fn reset(&mut self, node: usize) {
        *self = Self {
            node,
            epoch: self.epoch.wrapping_add(1),
            grid: self.grid,
            ..Self::new()
        };
    }

    fn begin(&mut self, targets: usize) -> Option<(u64, Grid)> {
        let grid = self.grid?;
        if self.phase != Phase::Idle || self.node >= targets {
            return None;
        }
        self.phase = Phase::Connecting;
        Some((self.epoch, grid))
    }

    fn opened(&mut self, epoch: u64) -> Option<String> {
        if self.epoch != epoch || self.phase != Phase::Connecting {
            return None;
        }
        let grid = self.grid?;
        self.screen = Some(VtTerminal::new(grid.0.into(), grid.1.into()));
        self.phase = Phase::Live;
        // The viewport can change while a signer or socket is pending.
        Some(grid.frame())
    }

    fn resize(&mut self, grid: Grid) -> Option<String> {
        if self.grid == Some(grid) {
            return None;
        }
        self.grid = Some(grid);
        self.screen.as_mut()?.resize(grid.0.into(), grid.1.into());
        Some(grid.frame())
    }

    fn receive(&mut self, epoch: u64, bytes: &[u8]) {
        if self.epoch == epoch {
            if let Some(screen) = self.screen.as_mut() {
                screen.feed(bytes);
                // Display-only. Never dispatch OSC events to input or peripherals.
                drop(screen.drain_osc_events());
            }
        }
    }

    fn transcript(&self) -> String {
        let Some(screen) = &self.screen else {
            return String::new();
        };
        let history = screen.scrollback_len();
        let mut text = String::new();
        for row in 0..history + screen.rows() {
            if row > 0 {
                text.push('\n');
            }
            let cells = screen.visible_row(row, history);
            if let Some(last) = cells.iter().rposition(|c| c.ch != ' ') {
                text.extend(cells[..=last].iter().map(|c| c.ch));
            }
        }
        text
    }

    fn edit(&mut self, draft: String) {
        self.draft = draft;
        self.confirm = false;
    }

    fn submit(&mut self, send: impl FnOnce(&[u8]) -> bool) -> Result<(), &'static str> {
        if self.phase != Phase::Live {
            return Err("Connect first.");
        }
        if self.draft.len() > 8192 || self.draft.chars().any(|ch| ch.is_control() && ch != '\n') {
            return Err("Use up to 8192 bytes of text without control characters.");
        }
        if self.draft.contains('\n') && !self.confirm {
            self.confirm = true;
            return Err("Review all lines. Confirm to run them together.");
        }
        let mut bytes = self.draft.replace('\n', "\r").into_bytes();
        bytes.push(b'\r');
        if !send(&bytes) {
            return Err("Input was not sent. Check the connection.");
        }
        self.edit(String::new());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn live() -> Panel {
        let mut panel = Panel::new();
        panel.resize(Grid(30, 6));
        let (epoch, _) = panel.begin(1).unwrap();
        panel.opened(epoch).unwrap();
        panel
    }

    #[test]
    fn delegation_is_scoped_to_the_authenticated_principal() {
        let key = || Some("alice".to_owned());
        assert_eq!(Access::resolve(false, true, key(), true), Access::SignedOut);
        assert_eq!(Access::resolve(true, true, None, true), Access::SignedOut);
        assert_eq!(Access::resolve(true, false, key(), true), Access::Checking);
        assert_eq!(Access::resolve(true, true, key(), false), Access::Denied);
        let granted = Access::resolve(true, true, key(), true);
        assert_eq!(granted, Access::Granted("alice".into()));
        assert_ne!(
            granted,
            Access::resolve(true, true, Some("bob".into()), true)
        );
    }

    #[test]
    fn no_attach_without_measurements_and_targets_or_on_double_click() {
        let mut p = Panel::new();
        assert_eq!(p.begin(1), None);
        p.resize(Grid(25, 8));
        assert_eq!(p.begin(0), None);
        assert!(p.begin(1).is_some());
        assert_eq!(p.begin(1), None);
    }

    #[test]
    fn viewport_changes_during_handshake_are_sent_on_open() {
        assert_eq!(Grid::measured(0., 120., 8., 20.), None);
        assert_eq!(Grid::measured(390., 175., 8., 20.), Some(Grid(48, 8)));
        assert_eq!(Grid::measured(9999., 9999., 8., 20.), Some(Grid(240, 100)));
        let mut p = Panel::new();
        p.resize(Grid(45, 12));
        let (epoch, _) = p.begin(2).unwrap();
        assert_eq!(p.resize(Grid(31, 7)), None);
        assert_eq!(p.opened(epoch), Some(resize_control_json(31, 7)));
        assert_eq!(p.resize(Grid(31, 7)), None);
        assert_eq!(p.resize(Grid(67, 9)), Some(resize_control_json(67, 9)));
        assert_eq!(p.screen.unwrap().cols(), 67);
    }

    #[test]
    fn switch_and_reconnect_discard_late_tickets_frames_and_private_state() {
        let mut p = live();
        let old = p.epoch;
        p.receive(old, b"private");
        p.edit("sensitive".into());
        p.reset(1);
        assert!(p.draft.is_empty() && p.transcript().is_empty());
        let (next, _) = p.begin(2).unwrap();
        assert_eq!(p.opened(old), None);
        p.opened(next).unwrap();
        p.receive(old, b"stale");
        p.receive(next, b"current");
        assert_eq!(p.transcript().trim(), "current");
        p.reset(1);
        assert_eq!(p.submit(|_| panic!("closed socket")), Err("Connect first."));
    }

    #[test]
    fn ansi_output_and_scrollback_are_selectable_plain_text() {
        let mut p = live();
        p.receive(
            p.epoch,
            b"first\r\n2\r\n3\r\n4\r\n5\r\n6\r\n\x1b[31m<last>\x1b[0m",
        );
        assert_eq!(p.transcript().trim(), "first\n2\n3\n4\n5\n6\n<last>");
    }

    #[test]
    fn confirm_multiline_again_after_edit_and_clear_only_on_success() {
        let mut p = live();
        for text in ["a\nb", "a\nc"] {
            p.edit(text.into());
            assert!(p.submit(|_| panic!("not confirmed")).is_err());
            assert!(p.confirm);
        }
        assert!(p.submit(|_| false).is_err());
        assert_eq!(p.draft, "a\nc");
        p.submit(|bytes| bytes == b"a\rc\r").unwrap();
        assert!(p.draft.is_empty() && !p.confirm);
        p.submit(|bytes| bytes == b"\r").unwrap();
        p.edit("unsafe\x1b".into());
        assert!(p.submit(|_| panic!("control character")).is_err());
    }
}
