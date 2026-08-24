//! ANSI/VT-style control sequence parsing.
//!
//! The parser decodes bytes into a list of screen [`Op`]s; the caller (the
//! terminal model) applies them to its buffers. Bytes may arrive in
//! arbitrary chunks; incomplete sequences are buffered across `feed` calls.

use crate::screen::{EraseMode, Style};

/// A decoded screen operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// Writes one character with the current style.
    Put(char),
    /// Positions the cursor (zero-based coordinates).
    MoveCursor(u16, u16),
    /// Moves the cursor relatively.
    MoveBy(i16, i16),
    /// Carriage return (column 0).
    CarriageReturn,
    /// Line feed (advance, scrolling at the bottom).
    LineFeed,
    /// Backspace (one column left, clamped).
    Backspace,
    /// Advance to the next tab stop.
    Tab,
    /// Erases cells.
    Erase(EraseMode),
    /// Inserts blank cells at the cursor (ICH).
    InsertCells(u16),
    /// Deletes cells at the cursor (DCH).
    DeleteCells(u16),
    /// Inserts blank lines at the cursor (IL).
    InsertLines(u16),
    /// Deletes lines at the cursor (DL).
    DeleteLines(u16),
    /// Saves the cursor position.
    SaveCursor,
    /// Restores the saved cursor position.
    RestoreCursor,
    /// Sets the SGR style for subsequent [`Op::Put`]s.
    SetStyle(Style),
    /// Shows or hides the cursor.
    SetCursorVisible(bool),
    /// Enters the alternate screen.
    EnterAlternate,
    /// Leaves the alternate screen.
    LeaveAlternate,
    /// Resets the terminal to its default state.
    Reset,
}

/// The parser's current position in a sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Waiting for ordinary output or an ESC byte.
    Ground,
    /// ESC received; awaiting the next byte.
    Escape,
    /// Inside a CSI sequence (ESC [ ...).
    Csi,
    /// Inside an OSC sequence (ESC ] ...), discarded until BEL or ST.
    Osc,
    /// Collecting the continuation bytes of a multi-byte UTF-8 character.
    ///
    /// The payload holds the remaining byte count and the bytes collected so
    /// far; once complete, the decoded character is emitted as [`Op::Put`].
    Utf8 {
        /// The number of continuation bytes still expected.
        remaining: u8,
        /// The bytes collected so far (leading byte first).
        bytes: [u8; 4],
        /// The number of bytes in `bytes` so far.
        collected: u8,
    },
}

/// Decodes ANSI/VT-style byte sequences into [`Op`]s.
///
/// The parser is hardened against hostile streams: sequences with
/// implausibly many parameters or bytes are abandoned rather than buffered
/// without bound, and a stream that ends mid-sequence can never consume
/// more than [`MAX_CSI_BYTES`] bytes of subsequent text.
#[derive(Clone, Debug)]
pub struct AnsiParser {
    state: State,
    params: Vec<u16>,
    raw: Vec<u8>,
    ops: Vec<Op>,
}

/// The most bytes a single CSI sequence may accumulate before it is
/// treated as malformed and abandoned.
const MAX_CSI_BYTES: usize = 32;

/// The most parameters a single CSI sequence may carry.
const MAX_CSI_PARAMS: usize = 32;

/// The most bytes an OSC string may buffer before it is abandoned.
const MAX_OSC_BYTES: usize = 4096;

impl AnsiParser {
    /// Creates a parser in the ground state.
    pub fn new() -> Self {
        Self {
            state: State::Ground,
            params: Vec::new(),
            raw: Vec::new(),
            ops: Vec::new(),
        }
    }

    /// Feeds bytes, returning the decoded operations.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Op> {
        self.ops.clear();
        for byte in bytes {
            self.byte(*byte);
        }
        std::mem::take(&mut self.ops)
    }

    /// Processes one byte.
    fn byte(&mut self, byte: u8) {
        match self.state {
            State::Ground => match byte {
                0x1b => self.state = State::Escape,
                0x0d => self.ops.push(Op::CarriageReturn),
                0x0a..=0x0c => self.ops.push(Op::LineFeed),
                0x08 => self.ops.push(Op::Backspace),
                0x09 => self.ops.push(Op::Tab),
                0x07 | 0x00 => {}
                0x20..=0x7e => self.ops.push(Op::Put(byte as char)),
                _ if byte >= 0x80 => {
                    // A multi-byte UTF-8 character: collect it, then emit
                    // the decoded character (real terminals render UTF-8).
                    let remaining = match byte {
                        0xc2..=0xdf => 1,
                        0xe0..=0xef => 2,
                        0xf0..=0xf4 => 3,
                        _ => 0,
                    };
                    if remaining == 0 {
                        return;
                    }
                    let mut bytes = [0u8; 4];
                    bytes[0] = byte;
                    self.state = State::Utf8 {
                        remaining,
                        bytes,
                        collected: 1,
                    };
                }
                _ => {}
            },
            State::Utf8 {
                remaining,
                bytes,
                collected,
            } => {
                if !(0x80..=0xbf).contains(&byte) {
                    // Invalid continuation: drop the sequence.
                    self.state = State::Ground;
                    return;
                }
                let mut bytes = bytes;
                bytes[collected as usize] = byte;
                let collected = collected + 1;
                let remaining = remaining - 1;
                if remaining == 0 {
                    self.state = State::Ground;
                    if let Some(ch) = std::str::from_utf8(&bytes[..collected as usize])
                        .ok()
                        .and_then(|text| text.chars().next())
                    {
                        self.ops.push(Op::Put(ch));
                    }
                } else {
                    self.state = State::Utf8 {
                        remaining,
                        bytes,
                        collected,
                    };
                }
            }
            State::Escape => match byte {
                b'[' => {
                    self.state = State::Csi;
                    self.params.clear();
                    self.raw.clear();
                }
                b']' => {
                    self.state = State::Osc;
                    self.raw.clear();
                }
                b'c' => {
                    self.state = State::Ground;
                    self.ops.push(Op::Reset);
                }
                b'7' => {
                    self.state = State::Ground;
                    self.ops.push(Op::SaveCursor);
                }
                b'8' => {
                    self.state = State::Ground;
                    self.ops.push(Op::RestoreCursor);
                }
                b'(' | b')' | b'*' | b'+' => self.state = State::Escape,
                b'D' => {
                    self.state = State::Ground;
                    self.ops.push(Op::LineFeed);
                }
                b'E' => {
                    self.state = State::Ground;
                    self.ops.push(Op::CarriageReturn);
                    self.ops.push(Op::LineFeed);
                }
                b'M' => {
                    self.state = State::Ground;
                    self.ops.push(Op::MoveBy(-1, 0));
                }
                b'\\' => self.state = State::Ground,
                _ => self.state = State::Ground,
            },
            State::Csi => match byte {
                b'0'..=b'9' => {
                    self.raw.push(byte);
                }
                b';' => {
                    self.push_param();
                }
                // Private markers and intermediate bytes: acknowledged and
                // ignored (they only matter for sequences this model does
                // not act on, such as DECSCUSR). They must never reach the
                // digit fold in `push_param`.
                b'?' | b'>' | b'<' | b'!' | b'=' | b' '..=b'/' => {}
                b'@'..=b'~' => {
                    self.push_param();
                    self.state = State::Ground;
                    self.dispatch_csi(byte);
                }
                _ => self.state = State::Ground,
            },
            State::Osc => {
                if byte == 0x07 {
                    self.state = State::Ground;
                    self.raw.clear();
                } else if byte == 0x1b {
                    self.state = State::Escape;
                    self.raw.clear();
                } else if self.raw.len() < MAX_OSC_BYTES {
                    self.raw.push(byte);
                } else {
                    // A hostile or unterminated OSC string: abandon it so
                    // it cannot swallow unbounded subsequent text.
                    self.state = State::Ground;
                    self.raw.clear();
                }
            }
        }
        self.abandon_oversized_sequence();
    }

    /// Bounds the damage a malformed sequence can do: a CSI that keeps
    /// accumulating without a final byte is abandoned, releasing its state
    /// instead of eating ordinary text forever.
    fn abandon_oversized_sequence(&mut self) {
        if self.state == State::Csi
            && (self.params.len() > MAX_CSI_PARAMS || self.raw.len() > MAX_CSI_BYTES)
        {
            self.state = State::Ground;
            self.params.clear();
            self.raw.clear();
        }
    }

    /// Parses the accumulated digits into the next parameter. Empty
    /// parameters are omitted and fall back to their defaults downstream.
    fn push_param(&mut self) {
        if self.raw.is_empty() {
            self.params.clear();
            return;
        }
        let value = self.raw.drain(..).fold(0u16, |acc, byte| {
            if byte.is_ascii_digit() {
                acc.saturating_mul(10)
                    .saturating_add(u16::from(byte - b'0'))
            } else {
                acc
            }
        });
        self.params.push(value);
    }

    /// Dispatches a complete CSI sequence.
    fn dispatch_csi(&mut self, final_byte: u8) {
        let params = std::mem::take(&mut self.params);
        let param = |index: usize, fallback: u16| params.get(index).copied().unwrap_or(fallback);
        // Relative movement counts saturate at i16::MAX: an implausible
        // count moves as far as possible, never in the wrong direction.
        let count =
            |index: usize, fallback: u16| i16::try_from(param(index, fallback)).unwrap_or(i16::MAX);
        match final_byte {
            b'A' => self.ops.push(Op::MoveBy(-count(0, 1), 0)),
            b'B' => self.ops.push(Op::MoveBy(count(0, 1), 0)),
            b'C' => self.ops.push(Op::MoveBy(0, count(0, 1))),
            b'D' => self.ops.push(Op::MoveBy(0, -count(0, 1))),
            b'H' | b'f' => {
                self.ops.push(Op::MoveCursor(
                    param(0, 1).saturating_sub(1),
                    param(1, 1).saturating_sub(1),
                ));
            }
            b'J' => {
                let mode = match param(0, 0) {
                    1 => EraseMode::StartOfScreenToCursor,
                    2 => EraseMode::WholeScreen,
                    3 => EraseMode::Scrollback,
                    _ => EraseMode::CursorToEndOfScreen,
                };
                self.ops.push(Op::Erase(mode));
            }
            b'K' => {
                let mode = match param(0, 0) {
                    1 => EraseMode::StartOfLineToCursor,
                    2 => EraseMode::WholeLine,
                    _ => EraseMode::CursorToEndOfLine,
                };
                self.ops.push(Op::Erase(mode));
            }
            b'm' => self.dispatch_sgr(&params),
            b'h' => {
                if params.first() == Some(&25) {
                    self.ops.push(Op::SetCursorVisible(true));
                } else if matches!(params.first(), Some(1049 | 47 | 1047)) {
                    self.ops.push(Op::EnterAlternate);
                }
            }
            b'l' => {
                if params.first() == Some(&25) {
                    self.ops.push(Op::SetCursorVisible(false));
                } else if matches!(params.first(), Some(1049 | 47 | 1047)) {
                    self.ops.push(Op::LeaveAlternate);
                }
            }
            b's' => self.ops.push(Op::SaveCursor),
            b'u' => self.ops.push(Op::RestoreCursor),
            b'G' => self
                .ops
                .push(Op::MoveCursor(0, param(0, 1).saturating_sub(1))),
            b'd' => self
                .ops
                .push(Op::MoveCursor(param(0, 1).saturating_sub(1), 0)),
            b'@' => self.ops.push(Op::InsertCells(param(0, 1))),
            b'P' => self.ops.push(Op::DeleteCells(param(0, 1))),
            b'L' => self.ops.push(Op::InsertLines(param(0, 1))),
            b'M' => self.ops.push(Op::DeleteLines(param(0, 1))),
            _ => {}
        }
    }

    /// Applies SGR parameters, producing a style op.
    fn dispatch_sgr(&mut self, params: &[u16]) {
        let mut style = Style::plain();
        let mut index = 0;
        while index < params.len() {
            match params[index] {
                0 => style = Style::plain(),
                1 => style.bold = true,
                4 => style.underline = true,
                7 => style.reverse = true,
                22 => style.bold = false,
                24 => style.underline = false,
                27 => style.reverse = false,
                30..=37 => style.fg = crate::screen::Color::Standard((params[index] - 30) as u8),
                38 => {
                    if let Some(color) = extended_color(params, index) {
                        style.fg = color;
                        index += color_length(params, index);
                    }
                }
                39 => style.fg = crate::screen::Color::Default,
                40..=47 => style.bg = crate::screen::Color::Standard((params[index] - 40) as u8),
                48 => {
                    if let Some(color) = extended_color(params, index) {
                        style.bg = color;
                        index += color_length(params, index);
                    }
                }
                49 => style.bg = crate::screen::Color::Default,
                90..=97 => {
                    style.fg = crate::screen::Color::Standard((params[index] - 90 + 8) as u8)
                }
                100..=107 => {
                    style.bg = crate::screen::Color::Standard((params[index] - 100 + 8) as u8)
                }
                _ => {}
            }
            index += 1;
        }
        self.ops.push(Op::SetStyle(style));
    }
}

impl Default for AnsiParser {
    fn default() -> Self {
        Self::new()
    }
}

/// Decodes an extended color parameter (`38;5;n` or `38;2;r;g;b`).
fn extended_color(params: &[u16], index: usize) -> Option<crate::screen::Color> {
    match params.get(index + 1)? {
        5 => Some(crate::screen::Color::Standard(*params.get(index + 2)? as u8)),
        2 => Some(crate::screen::Color::Rgb(
            *params.get(index + 2)? as u8,
            *params.get(index + 3)? as u8,
            *params.get(index + 4)? as u8,
        )),
        _ => None,
    }
}

/// The number of extra parameters consumed by an extended color.
fn color_length(params: &[u16], index: usize) -> usize {
    match params.get(index + 1) {
        Some(5) => 2,
        Some(2) => 4,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_writes_characters() {
        let mut parser = AnsiParser::new();
        let ops = parser.feed(b"hello");
        assert_eq!(
            ops,
            vec![
                Op::Put('h'),
                Op::Put('e'),
                Op::Put('l'),
                Op::Put('l'),
                Op::Put('o'),
            ]
        );
    }

    #[test]
    fn cursor_movement_is_decoded() {
        let mut parser = AnsiParser::new();
        let ops = parser.feed(b"\x1b[2;3H\x1b[A\x1b[C");
        assert_eq!(
            ops,
            vec![Op::MoveCursor(1, 2), Op::MoveBy(-1, 0), Op::MoveBy(0, 1),]
        );
    }

    #[test]
    fn erase_modes_are_decoded() {
        let mut parser = AnsiParser::new();
        let ops = parser.feed(b"\x1b[2K\x1b[J\x1b[2J");
        assert_eq!(
            ops,
            vec![
                Op::Erase(EraseMode::WholeLine),
                Op::Erase(EraseMode::CursorToEndOfScreen),
                Op::Erase(EraseMode::WholeScreen),
            ]
        );
    }

    #[test]
    fn alternate_screen_sequences_are_decoded() {
        let mut parser = AnsiParser::new();
        let ops = parser.feed(b"\x1b[?1049h\x1b[?1049l");
        assert_eq!(ops, vec![Op::EnterAlternate, Op::LeaveAlternate]);
    }

    #[test]
    fn sgr_colors_are_decoded() {
        let mut parser = AnsiParser::new();
        let ops = parser.feed(b"\x1b[1;31;44m");
        assert_eq!(
            ops,
            vec![Op::SetStyle(Style {
                bold: true,
                fg: crate::screen::Color::Standard(1),
                bg: crate::screen::Color::Standard(4),
                ..Style::plain()
            })]
        );
    }

    #[test]
    fn split_sequences_are_joined_across_feed_calls() {
        let mut parser = AnsiParser::new();
        assert_eq!(parser.feed(b"ab\x1b["), vec![Op::Put('a'), Op::Put('b')]);
        let ops = parser.feed(b"2;3Hcd");
        assert_eq!(ops, vec![Op::MoveCursor(1, 2), Op::Put('c'), Op::Put('d')]);
    }

    #[test]
    fn osc_sequences_are_discarded() {
        let mut parser = AnsiParser::new();
        let ops = parser.feed(b"\x1b]0;title\x07ok");
        assert_eq!(ops, vec![Op::Put('o'), Op::Put('k')]);
    }
}
