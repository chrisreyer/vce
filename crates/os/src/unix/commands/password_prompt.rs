//! Password prompts.
//!
//! `sudo` and `su` must read a password without echoing it. Interactive
//! commands have an empty byte stdin (the session drives the terminal), so
//! the prompt reads keys from the terminal when one is available and falls
//! back to a line of byte stdin otherwise (scripts, pipes).

use engine::{Input, Key, Output, Terminal};

/// Reads a password without echoing it.
///
/// When a terminal is available, keys are consumed directly (no echo, like
/// a real terminal in no-echo mode); otherwise one line is read from the
/// byte stream. Returns `None` when input is exhausted.
pub fn read_password(
    terminal: Option<&mut &mut dyn Terminal>,
    stdin: &mut dyn Input,
    prompt: &str,
    prompt_out: &mut dyn Output,
) -> Option<String> {
    let _ = prompt_out.write(prompt.as_bytes());
    if let Some(terminal) = terminal {
        let mut password = String::new();
        while let Some(key) = terminal.next_key() {
            match key.key {
                Key::Enter => break,
                Key::Backspace => {
                    password.pop();
                }
                Key::Character => {
                    if let Some(character) = key.character {
                        password.push(character);
                    }
                }
                _ => {}
            }
        }
        // Echo is off, so the Enter key is not shown; like real `sudo`,
        // end the prompt line so output starts on its own line.
        let _ = prompt_out.write(b"\n");
        Some(password)
    } else {
        let mut password = String::new();
        match stdin.read_line(&mut password) {
            Ok(true) => Some(password.trim_end().to_owned()),
            _ => None,
        }
    }
}

/// Reads one visible line (an answer such as a full name): typed keys are
/// echoed, as a terminal in canonical mode shows them. Falls back to a line
/// of byte stdin. Returns `None` when input is exhausted.
pub fn read_line(
    terminal: Option<&mut &mut dyn Terminal>,
    stdin: &mut dyn Input,
    prompt: &str,
    out: &mut dyn Output,
) -> Option<String> {
    let _ = out.write(prompt.as_bytes());
    let Some(terminal) = terminal else {
        let mut line = String::new();
        return match stdin.read_line(&mut line) {
            Ok(true) => Some(line.trim_end_matches(['\r', '\n']).to_owned()),
            _ => None,
        };
    };
    let mut line = String::new();
    while let Some(key) = terminal.next_key() {
        match key.key {
            Key::Enter => break,
            Key::Backspace => {
                if line.pop().is_some() {
                    let _ = out.write(b"\x08 \x08");
                }
            }
            Key::Character => {
                if let Some(character) = key.character {
                    line.push(character);
                    let _ = out.write(character.to_string().as_bytes());
                }
            }
            _ => {}
        }
    }
    let _ = out.write(b"\n");
    Some(line)
}
