//! The VCE application: a playable virtual machine.
//!
//! Boots a virtual OS, logs in, and gives you a real shell against it:
//!
//! ```text
//! vce                        interactive terminal (mirrors the host identity)
//! vce --os macos             boot macOS instead of Linux
//! vce --user rey             explicit standard user (password = username)
//! echo "ls /" | vce          scripted line mode (no terminal)
//! ```
//!
//! Interactive mode is the spec §52 terminal spike: the virtual terminal
//! model is rendered onto the host console, `man`/`nano` use the alternate
//! screen, and keys are forwarded while commands run.

mod host;
mod repl;

use std::io::IsTerminal;
use std::time::{SystemTime, UNIX_EPOCH};

use engine::Timestamp;
use os::HostIdentity;
use os::linux::Linux;
use os::macos::MacOS;
use os::windows::Windows;
use os::{Credentials, OsError, UnixOs};
use shell::Shell;
use shell::bash::Bash;
use shell::powershell::PowerShell;
use shell::zsh::Zsh;

/// Which virtual OS to boot.
enum OsChoice {
    /// The Linux (Ubuntu-flavored) OS.
    Linux,
    /// The macOS OS.
    MacOS,
    /// The Windows foundation.
    Windows,
}

/// Which shell to boot into.
enum ShellChoice {
    /// The Bash-flavored shell.
    Bash,
    /// The Zsh-flavored shell.
    Zsh,
    /// The PowerShell shell (Windows).
    PowerShell,
}

/// The supported command-line flags.
struct Options {
    /// The OS to boot.
    os: OsChoice,
    /// The shell to boot into; `None` follows the user's `$SHELL`.
    shell: Option<ShellChoice>,
    /// The standard user name (on Unix the password is the same as the
    /// name; on Windows the account's password is used).
    user: Option<String>,
    /// An explicit logon password (Windows); when absent and the account
    /// has one, vce prompts.
    password: Option<String>,
    /// The boot time, in virtual nanoseconds.
    boot_time: Timestamp,
}

fn main() {
    let options = match parse_args(std::env::args().skip(1).collect()) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(2);
        }
    };

    let identity = match &options.user {
        Some(user) => {
            let host = HostIdentity::from_host();
            HostIdentity::new(user.clone(), host.hostname())
        }
        None => HostIdentity::from_host(),
    };

    match options.os {
        OsChoice::Linux => run_unix(
            Linux::with_identity(&identity, options.boot_time),
            &identity,
            options.shell,
        ),
        OsChoice::MacOS => run_unix(
            MacOS::with_identity(&identity, options.boot_time),
            &identity,
            options.shell,
        ),
        OsChoice::Windows => run_windows(
            Windows::with_identity(&identity, options.boot_time),
            &identity,
            options.shell,
            options.password,
        ),
    }
}

/// Boots Windows, authenticates, and runs the PowerShell shell.
fn run_windows(
    booted: Result<Windows, OsError>,
    identity: &HostIdentity,
    requested_shell: Option<ShellChoice>,
    password: Option<String>,
) -> ! {
    let windows = match booted {
        Ok(windows) => windows,
        Err(error) => {
            eprintln!("boot failed: {error}");
            std::process::exit(1);
        }
    };
    if let Some(choice) = requested_shell
        && !matches!(choice, ShellChoice::PowerShell)
    {
        eprintln!("--os windows only supports --shell powershell");
        std::process::exit(2);
    }

    let user_name = identity.username().to_owned();
    let interactive = std::io::stdin().is_terminal();
    let actor = match login_windows(&windows, &user_name, password.as_deref(), interactive) {
        Ok(actor) => actor,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    };
    let mut shell: Box<dyn Shell + '_> =
        match PowerShell::new(&windows, actor, windows.environment().clone()) {
            Ok(shell) => Box::new(shell),
            Err(error) => {
                eprintln!("shell failed: {error}");
                std::process::exit(1);
            }
        };

    let status = if std::io::stdin().is_terminal() {
        let mut session = repl::InteractiveSession::new(shell);
        session.run()
    } else {
        let mut stdin = std::io::stdin();
        repl::run_line_mode(&mut *shell, &mut stdin)
    };
    std::process::exit(status);
}

/// Boots a Unix-based OS, logs in, and runs the session.
fn run_unix(
    booted: Result<impl UnixBooted, OsError>,
    identity: &HostIdentity,
    requested_shell: Option<ShellChoice>,
) -> ! {
    let unix = match booted {
        Ok(unix) => unix,
        Err(error) => {
            eprintln!("boot failed: {error}");
            std::process::exit(1);
        }
    };
    let user_name = identity.username().to_owned();
    let credentials = match login(unix.unix(), &user_name) {
        Ok(credentials) => credentials,
        Err(error) => {
            eprintln!("login failed: {error}");
            std::process::exit(1);
        }
    };

    // The shell defaults to the user's login shell (the OS declares it per
    // account: `/bin/zsh` on macOS, `/bin/bash` on Linux), overridable with
    // `--shell`.
    let choice = requested_shell.unwrap_or_else(|| shell_choice(&credentials));
    let mut shell: Box<dyn Shell + '_> = match choice {
        ShellChoice::Bash => match Bash::new(unix.unix(), credentials) {
            Ok(shell) => Box::new(shell),
            Err(error) => {
                eprintln!("shell failed: {error}");
                std::process::exit(1);
            }
        },
        ShellChoice::Zsh => match Zsh::new(unix.unix(), credentials) {
            Ok(shell) => Box::new(shell),
            Err(error) => {
                eprintln!("shell failed: {error}");
                std::process::exit(1);
            }
        },
        // PowerShell only boots on Windows (handled by `run_windows`).
        ShellChoice::PowerShell => {
            eprintln!("--shell powershell is only available with --os windows");
            std::process::exit(2);
        }
    };

    let status = if std::io::stdin().is_terminal() {
        let mut session = repl::InteractiveSession::new(shell);
        session.run()
    } else {
        let mut stdin = std::io::stdin();
        repl::run_line_mode(&mut *shell, &mut stdin)
    };
    std::process::exit(status);
}

/// The effective shell choice: the flag, or the user's declared login shell.
fn shell_choice(credentials: &Credentials) -> ShellChoice {
    if credentials.user().shell().ends_with("/zsh") {
        ShellChoice::Zsh
    } else {
        ShellChoice::Bash
    }
}

/// A booted OS that exposes a Unix OS.
trait UnixBooted {
    /// The underlying Unix OS.
    fn unix(&self) -> &UnixOs;
}

impl UnixBooted for Linux {
    fn unix(&self) -> &UnixOs {
        self.unix()
    }
}

impl UnixBooted for MacOS {
    fn unix(&self) -> &UnixOs {
        self.unix()
    }
}

/// Authenticates the standard user (password equals the user name).
fn login(unix: &UnixOs, user_name: &str) -> Result<Credentials, OsError> {
    unix.users()
        .authenticate(user_name, user_name, unix.groups())
}

/// Authenticates a Windows logon.
///
/// An account without a password (a fresh install) opens without prompting;
/// an account with one takes `--password`, an interactive no-echo prompt,
/// or — when stdin is not a terminal — the first line of standard input.
fn login_windows(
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
fn prompt_password(prompt: &str) -> String {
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

/// Parses command-line flags.
fn parse_args(args: Vec<String>) -> Result<Options, String> {
    let mut os_choice = OsChoice::Linux;
    let mut shell = None;
    let mut user = None;
    let mut password = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--os" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| "missing value for --os".to_owned())?;
                os_choice = match value.as_str() {
                    "linux" => OsChoice::Linux,
                    "macos" => OsChoice::MacOS,
                    "windows" => OsChoice::Windows,
                    other => {
                        return Err(format!("unknown OS '{other}' (linux, macos, windows)"));
                    }
                };
            }
            "--shell" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| "missing value for --shell".to_owned())?;
                shell = Some(match value.as_str() {
                    "bash" => ShellChoice::Bash,
                    "zsh" => ShellChoice::Zsh,
                    "powershell" | "pwsh" => ShellChoice::PowerShell,
                    other => {
                        return Err(format!(
                            "unknown shell '{other}' (bash, zsh, powershell; the default follows the user's login shell)"
                        ));
                    }
                });
            }
            "--user" => {
                index += 1;
                user = Some(
                    args.get(index)
                        .ok_or_else(|| "missing value for --user".to_owned())?
                        .clone(),
                );
            }
            "--password" => {
                index += 1;
                password = Some(
                    args.get(index)
                        .ok_or_else(|| "missing value for --password".to_owned())?
                        .clone(),
                );
            }
            "--help" | "-h" => {
                return Err(usage());
            }
            other => {
                return Err(format!("unknown argument '{other}'\n{}", usage()));
            }
        }
        index += 1;
    }
    let boot_time = Timestamp::from_nanos(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .try_into()
            .unwrap_or(u64::MAX),
    );
    Ok(Options {
        os: os_choice,
        shell,
        user,
        password,
        boot_time,
    })
}

/// The usage message.
fn usage() -> String {
    "usage: vce [--os linux|macos|windows] [--shell bash|zsh|powershell] [--user NAME] [--password WORD]".to_owned()
}
