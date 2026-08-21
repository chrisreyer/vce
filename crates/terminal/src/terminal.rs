//! The terminal facade and the virtual terminal model.

use std::collections::VecDeque;

use crate::ansi::{AnsiParser, Op};
use crate::key::{KeyEvent, KeyQueue};
use crate::screen::{Cell, EraseMode, ScreenBuffer, Size, Style};

/// The maximum number of scrollback lines retained.
pub const SCROLLBACK_LIMIT: usize = 2000;

/// The input mode of the terminal (spec §34).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum InputMode {
    /// Line-oriented canonical input (shell).
    #[default]
    Canonical,
    /// Raw/immediate input (man, nano, vim).
    Raw,
}

/// The interactive terminal facade consumed by the Shell and interactive
/// programs.
///
/// Implementations are pure virtual-terminal state (see
/// [`TerminalModel`]); a host adapter feeds [`KeyEvent`]s in and renders
/// the screen out.
pub trait Terminal {
    /// The current screen size.
    fn size(&self) -> Size;

    /// Returns the next pending key event, if any.
    fn next_key(&mut self) -> Option<KeyEvent>;

    /// Queues key events as if typed by the user.
    fn push_keys(&mut self, keys: &[KeyEvent]);

    /// Writes bytes, interpreting ANSI/VT control sequences.
    fn write(&mut self, bytes: &[u8]);

    /// Enters the alternate screen buffer.
    fn enter_alternate_screen(&mut self);

    /// Leaves the alternate screen buffer, restoring the main screen.
    fn leave_alternate_screen(&mut self);

    /// The current input mode.
    fn input_mode(&self) -> InputMode;

    /// Sets the input mode.
    fn set_input_mode(&mut self, mode: InputMode);

    /// Flushes any buffered output.
    fn flush(&mut self);
}

/// A complete virtual terminal: main screen, alternate screen, scrollback,
/// cursor, key queue, and an ANSI parser.
///
/// This is the reference [`Terminal`] implementation. It is pure state —
/// no host I/O — so interactive programs and the Shell can be tested
/// without a real terminal.
#[derive(Clone, Debug)]
pub struct TerminalModel {
    size: Size,
    main: ScreenBuffer,
    alternate: Option<ScreenBuffer>,
    in_alternate: bool,
    scrollback: VecDeque<Vec<Cell>>,
    cursor_visible: bool,
    style: Style,
    saved_cursor: (u16, u16),
    keys: KeyQueue,
    parser: AnsiParser,
    input_mode: InputMode,
    version: u64,
}

impl TerminalModel {
    /// Creates a model at the given size.
    pub fn new(size: Size) -> Self {
        Self {
            size,
            main: ScreenBuffer::new(size),
            alternate: None,
            in_alternate: false,
            scrollback: VecDeque::new(),
            cursor_visible: true,
            style: Style::plain(),
            saved_cursor: (0, 0),
            keys: KeyQueue::new(),
            parser: AnsiParser::new(),
            input_mode: InputMode::Canonical,
            version: 0,
        }
    }

    /// Creates a model at the default virtual terminal size (80×24).
    pub fn default_size() -> Self {
        Self::new(Size::new(crate::DEFAULT_ROWS, crate::DEFAULT_COLUMNS))
    }

    /// The visible screen buffer (the alternate buffer when active).
    pub fn visible_screen(&self) -> &ScreenBuffer {
        if self.in_alternate {
            self.alternate
                .as_ref()
                .expect("alternate buffer exists when active")
        } else {
            &self.main
        }
    }

    /// The visible screen buffer, for mutation by callers that own the
    /// model.
    pub fn visible_screen_mut(&mut self) -> &mut ScreenBuffer {
        if self.in_alternate {
            self.alternate
                .as_mut()
                .expect("alternate buffer exists when active")
        } else {
            &mut self.main
        }
    }

    /// The scrollback rows, oldest first.
    pub fn scrollback(&self) -> impl Iterator<Item = &[Cell]> {
        self.scrollback.iter().map(Vec::as_slice)
    }

    /// Returns `true` when the alternate screen is active.
    pub fn in_alternate_screen(&self) -> bool {
        self.in_alternate
    }

    /// Returns `true` when the cursor is visible.
    pub fn cursor_visible(&self) -> bool {
        self.cursor_visible
    }

    /// A monotonically increasing counter bumped on every change, letting
    /// host renderers detect when the screen needs redrawing.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Resizes the terminal, preserving main-screen content.
    pub fn resize(&mut self, size: Size) {
        self.size = size;
        self.main.resize(size);
        if let Some(alternate) = &mut self.alternate {
            alternate.resize(size);
        }
        self.version += 1;
    }

    fn active(&mut self) -> &mut ScreenBuffer {
        if self.in_alternate {
            self.alternate
                .as_mut()
                .expect("alternate buffer exists when active")
        } else {
            &mut self.main
        }
    }

    /// Captures a dropped line into scrollback (main screen only). Blank
    /// lines are skipped so scrollback holds only meaningful history.
    fn capture_scrollback(&mut self, row: Vec<Cell>) {
        if self.in_alternate || row.iter().all(|cell| cell.ch == ' ') {
            return;
        }
        self.scrollback.push_back(row);
        while self.scrollback.len() > SCROLLBACK_LIMIT {
            self.scrollback.pop_front();
        }
    }

    /// Applies a decoded operation to the model state.
    fn apply(&mut self, op: Op) {
        match op {
            Op::Put(ch) => {
                let style = self.style;
                let dropped = self.active().put(ch, style);
                self.capture_scrollback(dropped);
                self.version += 1;
            }
            Op::MoveCursor(row, col) => {
                self.active().move_cursor(row, col);
                self.version += 1;
            }
            Op::MoveBy(rows, cols) => {
                self.active().move_cursor_by(rows, cols);
                self.version += 1;
            }
            Op::CarriageReturn => {
                let buffer = self.active();
                buffer.move_cursor(buffer.cursor().0, 0);
                self.version += 1;
            }
            Op::LineFeed => {
                // Real terminals translate line feed to CR+LF (ONLCR), so
                // output written as `"text\n"` continues at the left edge.
                let mut dropped = Vec::new();
                {
                    let buffer = self.active();
                    let (row, _) = buffer.cursor();
                    if row + 1 >= buffer.size().rows {
                        buffer.move_cursor(buffer.size().rows - 1, 0);
                        dropped = buffer.scroll_up();
                    } else {
                        buffer.move_cursor(row + 1, 0);
                    }
                }
                self.capture_scrollback(dropped);
                self.version += 1;
            }
            Op::Backspace => {
                self.active().move_cursor_by(0, -1);
                self.version += 1;
            }
            Op::Tab => {
                let buffer = self.active();
                let (row, col) = buffer.cursor();
                let next = (col / 8 + 1) * 8;
                buffer.move_cursor(row, next.min(buffer.size().cols.saturating_sub(1)));
                self.version += 1;
            }
            Op::Erase(mode) => {
                if mode == EraseMode::Scrollback || mode == EraseMode::WholeScreen {
                    self.scrollback.clear();
                }
                self.active().erase(mode);
                self.version += 1;
            }
            Op::InsertCells(count) => {
                self.active().insert_cells(count);
                self.version += 1;
            }
            Op::DeleteCells(count) => {
                self.active().delete_cells(count);
                self.version += 1;
            }
            Op::InsertLines(count) => {
                self.active().insert_lines(count);
                self.version += 1;
            }
            Op::DeleteLines(count) => {
                self.active().delete_lines(count);
                self.version += 1;
            }
            Op::SaveCursor => {
                self.saved_cursor = self.active().cursor();
            }
            Op::RestoreCursor => {
                let (row, col) = self.saved_cursor;
                self.active().move_cursor(row, col);
                self.version += 1;
            }
            Op::SetStyle(style) => self.style = style,
            Op::SetCursorVisible(visible) => self.cursor_visible = visible,
            Op::EnterAlternate => {
                if !self.in_alternate {
                    self.alternate = Some(ScreenBuffer::new(self.size));
                    self.in_alternate = true;
                    self.style = Style::plain();
                    self.version += 1;
                }
            }
            Op::LeaveAlternate => {
                self.alternate = None;
                self.in_alternate = false;
                self.style = Style::plain();
                self.version += 1;
            }
            Op::Reset => {
                self.style = Style::plain();
                self.cursor_visible = true;
                self.version += 1;
            }
        }
    }
}

impl Terminal for TerminalModel {
    fn size(&self) -> Size {
        self.size
    }

    fn next_key(&mut self) -> Option<KeyEvent> {
        self.keys.pop()
    }

    fn push_keys(&mut self, keys: &[KeyEvent]) {
        self.keys.push(keys.iter().cloned());
    }

    fn write(&mut self, bytes: &[u8]) {
        for op in self.parser.feed(bytes) {
            self.apply(op);
        }
    }

    fn enter_alternate_screen(&mut self) {
        self.apply(Op::EnterAlternate);
    }

    fn leave_alternate_screen(&mut self) {
        self.apply(Op::LeaveAlternate);
    }

    fn input_mode(&self) -> InputMode {
        self.input_mode
    }

    fn set_input_mode(&mut self, mode: InputMode) {
        self.input_mode = mode;
        self.version += 1;
    }

    fn flush(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::Key;

    #[test]
    fn alternate_screen_preserves_the_main_screen() {
        let mut model = TerminalModel::new(Size::new(4, 20));
        model.write(b"hello");
        model.enter_alternate_screen();
        model.write(b"alt");
        assert_eq!(model.visible_screen().to_text().trim_end(), "alt");
        model.leave_alternate_screen();
        assert_eq!(model.visible_screen().to_text().trim_end(), "hello");
    }

    #[test]
    fn scrolling_fills_the_scrollback() {
        let mut model = TerminalModel::new(Size::new(2, 20));
        for _ in 0..3 {
            model.write(b"x\r\n");
        }
        let lines: Vec<String> = model
            .scrollback()
            .map(|row| {
                row.iter()
                    .map(|cell| cell.ch)
                    .collect::<String>()
                    .trim_end()
                    .to_owned()
            })
            .collect();
        assert_eq!(lines, vec!["x".to_owned(), "x".to_owned()]);
        assert_eq!(model.visible_screen().to_text().trim_end(), "x");
    }

    #[test]
    fn keys_are_queued_and_popped() {
        let mut model = TerminalModel::new(Size::new(2, 20));
        model.push_keys(&[KeyEvent::character('a'), KeyEvent::special(Key::ArrowUp)]);
        assert_eq!(model.next_key(), Some(KeyEvent::character('a')));
        assert_eq!(model.next_key(), Some(KeyEvent::special(Key::ArrowUp)));
        assert_eq!(model.next_key(), None);
    }

    #[test]
    fn resize_preserves_main_content() {
        let mut model = TerminalModel::new(Size::new(2, 20));
        model.write(b"hello");
        model.resize(Size::new(4, 10));
        assert_eq!(model.visible_screen().to_text().trim_end(), "hello");
    }

    #[test]
    fn version_tracks_changes() {
        let mut model = TerminalModel::new(Size::new(2, 20));
        let before = model.version();
        model.write(b"x");
        assert!(model.version() > before);
    }
}
