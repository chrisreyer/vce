//! Structured key events and parsing of host byte sequences.

use std::collections::VecDeque;

/// A keyboard key, independent of modifiers (spec §33).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Key {
    /// A printable character (carried in [`KeyEvent::character`]).
    Character,
    /// The Enter / Return key.
    Enter,
    /// The Escape key.
    Escape,
    /// The Backspace key.
    Backspace,
    /// The Tab key.
    Tab,
    /// The Insert key.
    Insert,
    /// The Delete key.
    Delete,
    /// The Home key.
    Home,
    /// The End key.
    End,
    /// The Page Up key.
    PageUp,
    /// The Page Down key.
    PageDown,
    /// The Up arrow.
    ArrowUp,
    /// The Down arrow.
    ArrowDown,
    /// The Left arrow.
    ArrowLeft,
    /// The Right arrow.
    ArrowRight,
    /// A function key F1..F12.
    Function(u8),
    /// An unparsed escape sequence (the raw bytes are preserved for
    /// future handling).
    Unknown(String),
}

impl Key {
    /// Returns `true` for a key that produces text when typed (ignoring
    /// modifiers).
    pub fn is_character(&self) -> bool {
        *self == Key::Character
    }
}

/// A single structured key press (spec §33).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyEvent {
    /// The pressed key.
    pub key: Key,
    /// The character produced, for character keys.
    pub character: Option<char>,
    /// Whether Ctrl was held.
    pub ctrl: bool,
    /// Whether Alt was held.
    pub alt: bool,
    /// Whether Shift was held.
    pub shift: bool,
}

impl KeyEvent {
    /// Creates a plain character press.
    pub fn character(ch: char) -> Self {
        Self {
            key: Key::Character,
            character: Some(ch),
            ctrl: false,
            alt: false,
            shift: false,
        }
    }

    /// Creates a modifier-free special key press.
    pub fn special(key: Key) -> Self {
        Self {
            key,
            character: None,
            ctrl: false,
            alt: false,
            shift: false,
        }
    }

    /// Creates a Ctrl-modified character press (for example Ctrl+C).
    pub fn ctrl(ch: char) -> Self {
        Self {
            key: Key::Character,
            character: Some(ch),
            ctrl: true,
            alt: false,
            shift: false,
        }
    }

    /// Returns `true` for Ctrl+C.
    pub fn is_ctrl_c(&self) -> bool {
        self.ctrl && self.character == Some('c')
    }

    /// Returns `true` for Ctrl+Z.
    pub fn is_ctrl_z(&self) -> bool {
        self.ctrl && self.character == Some('z')
    }
}

/// Parses raw host bytes into [`KeyEvent`]s.
///
/// This handles the common terminal encoding: printable characters, control
/// bytes, and the standard escape sequences (`ESC [ A` for arrows, `ESC [ 3
/// ~` for Delete, and so on). Unparsed sequences become
/// [`Key::Unknown`] events with their raw bytes, so no input is lost.
#[derive(Clone, Debug, Default)]
pub struct KeyEventParser {
    pending: Vec<u8>,
}

impl KeyEventParser {
    /// Creates an empty parser.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds bytes and returns every complete key event they encode.
    pub fn parse(&mut self, bytes: &[u8]) -> Vec<KeyEvent> {
        self.pending.extend_from_slice(bytes);
        let mut events = Vec::new();
        loop {
            if self.pending.is_empty() {
                break;
            }
            if self.pending[0] != 0x1b {
                let byte = self.pending.remove(0);
                if let Some(event) = Self::control_byte(byte) {
                    events.push(event);
                }
                continue;
            }
            match self.consume_escape() {
                EscapeOutcome::Event(event) => events.push(event),
                EscapeOutcome::Incomplete => break,
            }
        }
        events
    }

    /// Translates a single non-escape control or printable byte.
    fn control_byte(byte: u8) -> Option<KeyEvent> {
        match byte {
            0x09 => Some(KeyEvent::special(Key::Tab)),
            0x0a | 0x0d => Some(KeyEvent::special(Key::Enter)),
            0x08 | 0x7f => Some(KeyEvent::special(Key::Backspace)),
            0x00 => Some(KeyEvent::ctrl(' ')),
            0x01..=0x1a => Some(KeyEvent::ctrl((byte + b'a' - 1) as char)),
            0x1c..=0x1f => Some(KeyEvent::ctrl((byte - 0x1c + b'4') as char)),
            0x1b => Some(KeyEvent::special(Key::Escape)),
            _ => Some(KeyEvent::character(byte as char)),
        }
    }

    /// Consumes a pending escape sequence (the first pending byte is ESC).
    fn consume_escape(&mut self) -> EscapeOutcome {
        if self.pending.len() < 2 {
            return EscapeOutcome::Incomplete;
        }
        let second = self.pending[1];
        match second {
            b'[' => {
                let terminator = self.pending[2..]
                    .iter()
                    .position(|byte| (b'@'..=b'~').contains(byte))
                    .map(|index| index + 2);
                let Some(index) = terminator else {
                    return EscapeOutcome::Incomplete;
                };
                let raw: Vec<u8> = self.pending.drain(..=index).collect();
                EscapeOutcome::Event(Self::csi_event(&raw[2..]))
            }
            b'O' => {
                if self.pending.len() < 3 {
                    return EscapeOutcome::Incomplete;
                }
                let raw: Vec<u8> = self.pending.drain(..3).collect();
                let function = raw[2].saturating_sub(b'P') + 1;
                EscapeOutcome::Event(KeyEvent::special(Key::Function(function)))
            }
            _ => {
                let ch = self.pending.remove(0) as char;
                let rest = self.pending.remove(0) as char;
                let mut event = KeyEvent::character(rest);
                if ch == '\u{1b}' {
                    event.alt = true;
                }
                EscapeOutcome::Event(event)
            }
        }
    }

    /// Decodes the parameters of a CSI sequence (`ESC [ ... final`).
    fn csi_event(body: &[u8]) -> KeyEvent {
        let final_byte = *body.last().expect("CSI body is non-empty");
        let params: Vec<&[u8]> = body[..body.len() - 1]
            .split(|byte| *byte == b';')
            .filter(|part| !part.is_empty())
            .collect();
        let modifier: u8 = (params.len() >= 2)
            .then(|| params.last().and_then(|part| part.first()).copied())
            .flatten()
            .unwrap_or(1);
        // Standard modifier encoding: 1 none, 2 shift, 3 alt, 4 shift+alt,
        // 5 ctrl, 6 shift+ctrl, 7 alt+ctrl, 8 shift+alt+ctrl.
        let shift = modifier % 2 == 0;
        let alt = (modifier / 2) % 2 == 1;
        let ctrl = modifier >= 5;
        let param = params
            .first()
            .and_then(|part| std::str::from_utf8(part).ok())
            .and_then(|text| text.parse::<u8>().ok())
            .unwrap_or(0);
        let key = match final_byte {
            b'A' => Key::ArrowUp,
            b'B' => Key::ArrowDown,
            b'C' => Key::ArrowRight,
            b'D' => Key::ArrowLeft,
            b'H' => Key::Home,
            b'F' => Key::End,
            b'Z' => Key::Tab,
            b'P'..=b'S' => Key::Function(final_byte - b'P' + 1),
            b'~' => match param {
                1 | 7 => Key::Home,
                2 => Key::Insert,
                3 => Key::Delete,
                4 | 8 => Key::End,
                5 => Key::PageUp,
                6 => Key::PageDown,
                11..=15 => Key::Function(param - 10),
                17..=21 => Key::Function(param - 11),
                23..=24 => Key::Function(param - 12),
                _ => Key::Unknown(String::from_utf8_lossy(body).into_owned()),
            },
            _ => Key::Unknown(String::from_utf8_lossy(body).into_owned()),
        };
        let is_character = key.is_character();
        KeyEvent {
            key,
            character: is_character.then_some(' '),
            ctrl,
            alt,
            shift,
        }
    }
}

/// The outcome of consuming one pending escape sequence.
enum EscapeOutcome {
    /// A complete event was produced.
    Event(KeyEvent),
    /// More bytes are needed before the sequence is complete.
    Incomplete,
}

/// A small queue of key events, shared between input producers and
/// consumers.
#[derive(Clone, Debug, Default)]
pub struct KeyQueue {
    events: VecDeque<KeyEvent>,
}

impl KeyQueue {
    /// Creates an empty queue.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pushes events onto the back.
    pub fn push(&mut self, events: impl IntoIterator<Item = KeyEvent>) {
        self.events.extend(events);
    }

    /// Pops the front event, if any.
    pub fn pop(&mut self) -> Option<KeyEvent> {
        self.events.pop_front()
    }

    /// Returns `true` when no events are pending.
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printable_bytes_become_character_events() {
        let mut parser = KeyEventParser::new();
        let events = parser.parse(b"hi");
        assert_eq!(
            events,
            vec![KeyEvent::character('h'), KeyEvent::character('i'),]
        );
    }

    #[test]
    fn control_bytes_become_ctrl_events() {
        let mut parser = KeyEventParser::new();
        let events = parser.parse(b"\x03");
        assert_eq!(events, vec![KeyEvent::ctrl('c')]);
    }

    #[test]
    fn arrows_are_decoded() {
        let mut parser = KeyEventParser::new();
        let events = parser.parse(b"\x1b[A\x1b[B\x1b[C\x1b[D");
        assert_eq!(
            events,
            vec![
                KeyEvent::special(Key::ArrowUp),
                KeyEvent::special(Key::ArrowDown),
                KeyEvent::special(Key::ArrowRight),
                KeyEvent::special(Key::ArrowLeft),
            ]
        );
    }

    #[test]
    fn ctrl_arrow_is_decoded() {
        let mut parser = KeyEventParser::new();
        let events = parser.parse(b"\x1b[1;5C");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].key, Key::ArrowRight);
        assert!(events[0].ctrl);
    }

    #[test]
    fn tilde_sequences_are_decoded() {
        let mut parser = KeyEventParser::new();
        let events = parser.parse(b"\x1b[3~\x1b[5~\x1b[6~\x1b[H\x1b[F");
        assert_eq!(
            events,
            vec![
                KeyEvent::special(Key::Delete),
                KeyEvent::special(Key::PageUp),
                KeyEvent::special(Key::PageDown),
                KeyEvent::special(Key::Home),
                KeyEvent::special(Key::End),
            ]
        );
    }

    #[test]
    fn split_sequences_are_joined_across_parses() {
        let mut parser = KeyEventParser::new();
        let first = parser.parse(b"\x1b[");
        assert!(first.is_empty());
        let rest = parser.parse(b"A");
        assert_eq!(rest, vec![KeyEvent::special(Key::ArrowUp)]);
    }

    #[test]
    fn function_keys_are_decoded() {
        let mut parser = KeyEventParser::new();
        let events = parser.parse(b"\x1bOP\x1b[12~");
        assert_eq!(
            events,
            vec![
                KeyEvent::special(Key::Function(1)),
                KeyEvent::special(Key::Function(2)),
            ]
        );
    }
}
