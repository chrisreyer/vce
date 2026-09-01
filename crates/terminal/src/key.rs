//! Host byte-sequence parsing into structured key events.
//!
//! The structured key model — [`Key`] and [`KeyEvent`] — is an Engine
//! primitive (`engine::io`). This module provides the *host-side*
//! translation: parsing raw terminal bytes (escape sequences and control
//! bytes) into key events, and a small queue for buffering them.

use std::collections::VecDeque;

use engine::io::{Key, KeyEvent};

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
                match decode_character(&self.pending) {
                    CharacterDecode::Complete(character, width) => {
                        self.pending.drain(..width);
                        if width == 1 {
                            if let Some(event) = Self::control_byte(character as u8) {
                                events.push(event);
                            }
                        } else {
                            events.push(KeyEvent::character(character));
                        }
                    }
                    CharacterDecode::Incomplete => break,
                    CharacterDecode::Invalid => {
                        let byte = self.pending.remove(0);
                        events.push(KeyEvent::character(byte as char));
                    }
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
            _ => match decode_character(&self.pending[1..]) {
                CharacterDecode::Complete(character, width) => {
                    self.pending.drain(..=width);
                    let mut event = KeyEvent::character(character);
                    event.alt = true;
                    EscapeOutcome::Event(event)
                }
                CharacterDecode::Incomplete => EscapeOutcome::Incomplete,
                CharacterDecode::Invalid => {
                    self.pending.remove(0);
                    let character = self.pending.remove(0) as char;
                    let mut event = KeyEvent::character(character);
                    event.alt = true;
                    EscapeOutcome::Event(event)
                }
            },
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
        let shift = modifier.is_multiple_of(2);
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

enum CharacterDecode {
    Complete(char, usize),
    Incomplete,
    Invalid,
}

fn decode_character(bytes: &[u8]) -> CharacterDecode {
    let Some(first) = bytes.first().copied() else {
        return CharacterDecode::Incomplete;
    };
    let width = match first {
        0x00..=0x7f => 1,
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return CharacterDecode::Invalid,
    };
    if bytes.len() < width {
        return CharacterDecode::Incomplete;
    }
    match std::str::from_utf8(&bytes[..width]) {
        Ok(text) => CharacterDecode::Complete(
            text.chars().next().expect("non-empty UTF-8 character"),
            width,
        ),
        Err(_) => CharacterDecode::Invalid,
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
    fn utf8_characters_survive_whole_and_split_input() {
        let mut parser = KeyEventParser::new();
        assert_eq!(
            parser.parse("é🔐".as_bytes()),
            vec![KeyEvent::character('é'), KeyEvent::character('🔐')]
        );

        let bytes = "界".as_bytes();
        assert!(parser.parse(&bytes[..1]).is_empty());
        assert_eq!(parser.parse(&bytes[1..]), vec![KeyEvent::character('界')]);
    }

    #[test]
    fn alt_utf8_character_is_one_event() {
        let mut parser = KeyEventParser::new();
        let mut bytes = vec![0x1b];
        bytes.extend_from_slice("é".as_bytes());
        let events = parser.parse(&bytes);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].character, Some('é'));
        assert!(events[0].alt);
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
