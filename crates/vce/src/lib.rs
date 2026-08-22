//! The VCE application as a library.
//!
//! The playable virtual machine: boot an OS, authenticate, and run an
//! interactive (or line-mode) session against it. Exposing the session
//! machinery as a library lets applications built on VCE (for example the
//! CyberRange game) boot and run the same machine the `vce` binary runs,
//! with their own seeding and observation around it.

pub mod host;
pub mod repl;

use os::Credentials;
use os::unix::unix_os::UnixOs;
use os::windows::Windows;

/// Authenticates the standard user on a Unix OS (password equals the user
/// name, the default account convention).
pub fn login(unix: &UnixOs, user_name: &str) -> Result<Credentials, os::OsError> {
    unix.users()
        .authenticate(user_name, user_name, unix.groups())
}

/// Authenticates a Windows logon.
///
/// An account without a password (a fresh install) opens without prompting;
/// an account with one takes `password`, an interactive no-echo prompt, or —
/// when stdin is not a terminal — the first line of standard input.
pub fn login_windows(
    windows: &Windows,
    user_name: &str,
    password: Option<&str>,
    interactive: bool,
) -> Result<engine::ActorId, String> {
    let user = windows
        .users()
        .by_name(user_name)
        .ok_or_else(|| format!("login failed: no account named '{user_name}'"))?;
    if !user.enabled() {
        return Err(format!(
            "login failed: the account '{user_name}' is disabled"
        ));
    }
    let password = match password {
        Some(password) => password.to_owned(),
        None if !user.has_password() => String::new(),
        None if interactive => prompt_password(&format!("Password for {user_name}: ")),
        None => {
            let mut password = String::new();
            let _ = std::io::stdin().read_line(&mut password);
            password.trim_end().to_owned()
        }
    };
    windows
        .authenticate(user_name, &password)
        .map_err(|_| format!("login failed: incorrect password for '{user_name}'"))
}

/// Prompts for a password with echo disabled, reading keys directly.
pub fn prompt_password(prompt: &str) -> String {
    use crossterm::event::{self, Event, KeyCode, KeyModifiers};
    use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
    use std::io::Write as _;
    let _ = enable_raw_mode();
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let mut password = String::new();
    while let Ok(Event::Key(key)) = event::read() {
        match key.code {
            KeyCode::Enter => break,
            KeyCode::Backspace => {
                password.pop();
            }
            KeyCode::Char(ch) => {
                if key.modifiers.contains(KeyModifiers::CONTROL) && ch == 'c' {
                    password.clear();
                    break;
                }
                if !key.modifiers.contains(KeyModifiers::CONTROL) {
                    password.push(ch);
                }
            }
            _ => {}
        }
    }
    let _ = disable_raw_mode();
    println!();
    password
}
