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
//! Interactive mode is the terminal spike: the virtual terminal
//! model is rendered onto the host console, `man`/`nano` use the alternate
//! screen, and keys are forwarded while commands run.

use std::io::IsTerminal;
use std::time::{SystemTime, UNIX_EPOCH};

use engine::Timestamp;
use os::HostIdentity;
use os::linux::Linux;
use os::macos::MacOS;
use os::windows::Windows;
use os::{OsError, UnixFlavor};
use vce::Session;

/// Which virtual OS to boot.
enum OsChoice {
    /// The Linux (Ubuntu-flavored) OS.
    Linux,
    /// The macOS OS.
    MacOS,
    /// The Windows foundation.
    Windows,
}

/// The supported command-line flags.
struct Options {
    /// The OS to boot.
    os: OsChoice,
    /// The shell to boot into; `None` follows the user's `$SHELL`.
    shell: Option<vce::ShellChoice>,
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

/// Boots Windows, authenticates, and runs the session (PowerShell by
/// default, cmd with `--shell cmd`).
fn run_windows(
    booted: Result<Windows, OsError>,
    identity: &HostIdentity,
    requested_shell: Option<vce::ShellChoice>,
    password: Option<String>,
) -> ! {
    let windows = match booted {
        Ok(windows) => windows,
        Err(error) => {
            eprintln!("boot failed: {error}");
            std::process::exit(1);
        }
    };
    let user_name = identity.username().to_owned();
    let interactive = std::io::stdin().is_terminal();
    let actor = if interactive && password.is_none() {
        // Display-manager login for Windows too, like Unix: banner + box
        // + hint. Empty-password accounts still show the screen and accept
        // an empty submission, like a real fresh install's click-to-logon.
        match vce::login_screen::run_windows(
            &windows,
            &os::OperatingSystem::display_name(&windows),
            identity.hostname(),
            &user_name,
        ) {
            Ok(actor) => actor,
            Err(message) => {
                eprintln!("{message}");
                std::process::exit(1);
            }
        }
    } else {
        match vce::login_windows(&windows, &user_name, password.as_deref(), interactive) {
            Ok(actor) => actor,
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(1);
            }
        }
    };
    let session = match Session::windows(
        &windows,
        actor,
        requested_shell.unwrap_or_else(Session::default_windows_choice),
    ) {
        Ok(session) => session,
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(1);
        }
    };
    run_session(session);
}

/// Boots a Unix-flavored OS, logs in, and runs the session.
fn run_unix(
    booted: Result<impl UnixFlavor, OsError>,
    identity: &HostIdentity,
    requested_shell: Option<vce::ShellChoice>,
) -> ! {
    let unix = match booted {
        Ok(unix) => unix,
        Err(error) => {
            eprintln!("boot failed: {error}");
            std::process::exit(1);
        }
    };
    let user_name = identity.username().to_owned();
    let interactive = std::io::stdin().is_terminal();
    let credentials = if interactive {
        // The display-manager login: banner, account, password box, hint on
        // failure. Attempts land in the wtmp/btmp records either way.
        match vce::login_screen::run(
            unix.unix(),
            &os::OperatingSystem::display_name(&unix),
            identity.hostname(),
            &user_name,
        ) {
            Ok(credentials) => credentials,
            Err(message) => {
                eprintln!("{message}");
                std::process::exit(1);
            }
        }
    } else {
        match vce::login(unix.unix(), &user_name) {
            Ok(credentials) => credentials,
            Err(error) => {
                eprintln!("login failed: {error}");
                std::process::exit(1);
            }
        }
    };

    // The shell defaults to the user's login shell (the OS declares it per
    // account: `/bin/zsh` on macOS, `/bin/bash` on Linux), overridable with
    // `--shell`.
    let choice = requested_shell.unwrap_or_else(|| Session::default_choice(&credentials));
    let session = match Session::unix(unix.unix(), credentials, choice) {
        Ok(session) => session,
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(1);
        }
    };
    run_session(session);
}

/// Runs a session interactively on a terminal, in line mode otherwise.
fn run_session<'os>(session: Session<'os>) -> ! {
    let status = if std::io::stdin().is_terminal() {
        session.run_interactive()
    } else {
        let mut stdin = std::io::stdin();
        session.run_line(&mut stdin)
    };
    std::process::exit(status);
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
                    "bash" => vce::ShellChoice::Bash,
                    "zsh" => vce::ShellChoice::Zsh,
                    "powershell" | "pwsh" => vce::ShellChoice::PowerShell,
                    "cmd" => vce::ShellChoice::Cmd,
                    other => {
                        return Err(format!(
                            "unknown shell '{other}' (bash, zsh, powershell, cmd; the default follows the OS's default shell)"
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
    "usage: vce [--os linux|macos|windows] [--shell bash|zsh|powershell|cmd] [--user NAME] [--password WORD]".to_owned()
}
