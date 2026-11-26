//! The `su` command.
//!
//! `su [user]` starts the target account's login shell reading from the
//! session's standard input; `su - [user]` does so as a login shell (the
//! target's home directory and a clean environment); `su [user] -c
//! "command"` runs a single command with the substituted identity.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Substitutes a user identity.
///
/// Root may switch to any user without a password; other users must provide
/// the target user's password, which is verified against the OS user
/// database.
pub struct Su;

impl Command for Su {
    fn name(&self) -> &'static str {
        "su"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        // Parse `su` flags: `-` / `-l` / `--login` start a login shell;
        // `-c <command>` runs one command; the first other argument names
        // the target user (default `root`).
        let mut login_shell = false;
        let mut command: Option<String> = None;
        let mut target_user: Option<&str> = None;
        let mut index = 1;
        while index < context.argv.len() {
            let argument = context.argv[index].as_str();
            match argument {
                "-" | "-l" | "--login" => login_shell = true,
                "-c" => {
                    command = context.argv.get(index + 1).cloned();
                    index += 1;
                }
                "-s" => {
                    // Accepted for compatibility; the login shell is used.
                    index += 1;
                }
                other if other.starts_with('-') => {}
                other if target_user.is_none() => target_user = Some(other),
                _ => {}
            }
            index += 1;
        }
        let target_user = target_user.unwrap_or("root");
        let target = context
            .os
            .users()
            .by_name(target_user)
            .ok_or_else(|| OsError::UnknownUser(target_user.to_owned()))?;

        if !context.credentials.is_root() && target.uid() != context.credentials.effective_uid() {
            let password = {
                let CommandContext {
                    terminal,
                    stdin,
                    stderr,
                    ..
                } = &mut *context;
                crate::unix::commands::password_prompt::read_password(
                    terminal.as_mut(),
                    &mut **stdin,
                    "Password: ",
                    *stderr,
                )
            };
            let Some(password) = password else {
                let _ = context.stderr.write(b"su: Authentication failure\n");
                return Ok(ExitStatus::FAILURE);
            };
            if !target.password().verify(&password) {
                let _ = context.stderr.write(b"su: Authentication failure\n");
                return Ok(ExitStatus::FAILURE);
            }
        }

        let elevated = context
            .credentials
            .elevate(target.uid(), target.primary_group())?;

        // The substituted session's environment follows the target account:
        // a login shell takes a fresh environment and the target's home; a
        // non-login shell keeps the caller's environment except for the
        // account identity variables.
        let environment = if login_shell {
            context.os.environment_for(&elevated)
        } else {
            let mut environment = context.environment.clone();
            environment.set("HOME", target.home());
            environment.set("USER", target.name());
            environment.set("LOGNAME", target.name());
            environment.set("SHELL", target.shell());
            environment
        };
        let cwd: engine::VirtualPath = if login_shell {
            target
                .home()
                .parse()
                .unwrap_or_else(|_| context.cwd.clone())
        } else {
            context.cwd.clone()
        };

        // With `-c`, one command runs through `sh`; otherwise the target
        // account's login shell starts, reading from standard input like a
        // real shell whose input is not a terminal. (Interactive terminal
        // passthrough to launched commands is a known gap: the launcher
        // does not yet carry a terminal.)
        let argv: Vec<String> = if let Some(command) = command {
            vec!["sh".to_owned(), "-c".to_owned(), command]
        } else {
            vec![target.shell().to_owned()]
        };

        let launcher = match context.launcher.as_mut() {
            Some(launcher) => &mut **launcher,
            None => {
                let _ = context.stderr.write(b"su: no launcher available\n");
                return Ok(ExitStatus::FAILURE);
            }
        };
        launcher.launch(
            &argv,
            &elevated,
            &cwd,
            &environment,
            context.stdin,
            context.stdout,
            context.stderr,
            context
                .terminal
                .as_mut()
                .map(|terminal| &mut **terminal as &mut dyn engine::Terminal),
        )
    }
}
