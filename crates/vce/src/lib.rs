//! The VCE application as a library.
//!
//! The playable virtual machine: boot an OS, authenticate, and run an
//! interactive (or line-mode) session against it. Exposing the session
//! machinery as a library lets applications built on VCE (for example the
//! CyberRange game) boot and run the same machine the `vce` binary runs,
//! with their own seeding and observation around it.
//!
//! [`Session`] is the one way to run a machine: it constructs the shell
//! for a booted OS and drives it interactively or in line mode. The `vce`
//! binary and every application share this single path, so a session
//! behaves identically everywhere.

pub mod host;
pub mod login_screen;
pub mod repl;

use os::Credentials;
use os::unix::unix_os::UnixOs;
use os::windows::Windows;
use shell::Shell;
use shell::bash::Bash;
use shell::cmd::Cmd;
use shell::powershell::PowerShell;
use shell::zsh::Zsh;

/// Which shell a session runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellChoice {
    /// The Bash-flavored shell.
    Bash,
    /// The Zsh-flavored shell.
    Zsh,
    /// The PowerShell shell (Windows).
    PowerShell,
    /// The cmd shell (Windows Command Prompt).
    Cmd,
}

/// A running shell session against a booted OS.
///
/// Construct one with [`Session::unix`] or [`Session::windows`], then run
/// it with [`Session::run_interactive`] (the virtual terminal) or
/// [`Session::run_line`] (scripted standard input).
pub struct Session<'os> {
    shell: Box<dyn Shell + 'os>,
}

/// Why a session could not be built.
#[derive(Debug)]
pub enum SessionError {
    /// The shell implementation failed to start (the OS reported an error).
    Shell(String),
    /// The requested shell does not exist on the booted OS.
    ShellNotAvailable {
        /// The requested shell.
        shell: ShellChoice,
        /// The OS it was requested on.
        os: &'static str,
    },
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::Shell(message) => write!(f, "shell failed: {message}"),
            SessionError::ShellNotAvailable { shell, os } => {
                write!(f, "the {shell:?} shell is not available on {os}")
            }
        }
    }
}

impl std::error::Error for SessionError {}

impl<'os> Session<'os> {
    /// Builds a Unix session: a shell over the given credentials.
    ///
    /// The shell choice is the caller's (typically
    /// [`Session::default_choice`], the account's login shell).
    pub fn unix(
        unix: &'os UnixOs,
        credentials: Credentials,
        choice: ShellChoice,
    ) -> Result<Self, SessionError> {
        let shell: Box<dyn Shell + 'os> = match choice {
            ShellChoice::Bash => Box::new(
                Bash::new(unix, credentials)
                    .map_err(|error| SessionError::Shell(error.to_string()))?,
            ),
            ShellChoice::Zsh => Box::new(
                Zsh::new(unix, credentials)
                    .map_err(|error| SessionError::Shell(error.to_string()))?,
            ),
            other => {
                return Err(SessionError::ShellNotAvailable {
                    shell: other,
                    os: "Unix",
                });
            }
        };
        Ok(Self { shell })
    }

    /// Builds a Windows session: a PowerShell or cmd over the authenticated
    /// account.
    pub fn windows(
        windows: &'os Windows,
        actor: engine::ActorId,
        choice: ShellChoice,
    ) -> Result<Self, SessionError> {
        let shell: Box<dyn Shell + 'os> = match choice {
            ShellChoice::PowerShell => Box::new(
                PowerShell::new(windows, actor, windows.environment().clone())
                    .map_err(|error| SessionError::Shell(error.to_string()))?,
            ),
            ShellChoice::Cmd => Box::new(
                Cmd::new(windows, actor, windows.environment().clone())
                    .map_err(|error| SessionError::Shell(error.to_string()))?,
            ),
            other => {
                return Err(SessionError::ShellNotAvailable {
                    shell: other,
                    os: "Windows",
                });
            }
        };
        Ok(Self { shell })
    }

    /// The shell a Unix account's login shell declares (`/bin/zsh` on
    /// macOS, `/bin/bash` on Linux by default).
    pub fn default_choice(credentials: &Credentials) -> ShellChoice {
        if credentials.user().shell().ends_with("/zsh") {
            ShellChoice::Zsh
        } else {
            ShellChoice::Bash
        }
    }

    /// The default shell of a Windows session: PowerShell, as on a real
    /// modern system (cmd remains launchable with `--shell cmd`).
    pub const fn default_windows_choice() -> ShellChoice {
        ShellChoice::PowerShell
    }

    /// Runs the session interactively: the virtual terminal rendered onto
    /// the host console. Returns the session exit status.
    pub fn run_interactive(self) -> i32 {
        let mut session = repl::InteractiveSession::new(self.shell);
        session.run()
    }

    /// Runs the session in line mode: commands read from `input`, output
    /// to the host's stdout/stderr. Returns the session exit status.
    pub fn run_line<R: std::io::Read + Send + Sync>(mut self, input: &mut R) -> i32 {
        repl::run_line_mode(&mut *self.shell, input)
    }
}

/// Authenticates the standard user on a Unix OS (password equals the user
/// name, the default account convention). The attempt lands in the login
/// records either way, like every other path into the machine.
pub fn login(unix: &UnixOs, user_name: &str) -> Result<Credentials, os::OsError> {
    let result = unix
        .users()
        .authenticate(user_name, user_name, unix.groups());
    unix.record_login_attempt(user_name, result.is_ok());
    result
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
    // Only keys reach the buffer; resizes and focus events are ignored
    // (ending the loop here would end the whole logon).
    loop {
        let key = match event::read() {
            Ok(Event::Key(key)) => key,
            Ok(_) => continue,
            Err(_) => break,
        };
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
