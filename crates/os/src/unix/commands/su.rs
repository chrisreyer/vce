//! The `su` command (spec §10.1).
//!
//! `su [user]` starts the target account's login shell reading from the
//! session's standard input; `su [user] -c "command"` runs a single command
//! with the substituted identity.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Substitutes a user identity (spec §10.1).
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
        let target_user = context.argv.get(1).map(String::as_str).unwrap_or("root");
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

        // Extract `-c` state and build the child argv.
        let command_index = context.argv.iter().position(|argument| argument == "-c");
        let command_arg = command_index
            .and_then(|index| context.argv.get(index + 1))
            .cloned()
            .unwrap_or_default();
        // An explicit empty `-c` command runs nothing.
        if command_index.is_some() && command_arg.is_empty() {
            return Ok(ExitStatus::SUCCESS);
        }
        // With `-c`, one command runs through `sh`; otherwise the target
        // account's login shell starts, reading from standard input like a
        // real shell whose input is not a terminal. (Interactive terminal
        // passthrough to launched commands is a known gap: the launcher
        // does not yet carry a terminal.)
        let argv: Vec<String> = if command_index.is_some() {
            vec!["sh".to_owned(), "-c".to_owned(), command_arg]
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
            context.cwd,
            context.environment,
            context.stdin,
            context.stdout,
            context.stderr,
        )
    }
}
