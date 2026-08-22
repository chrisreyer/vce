//! The `sudo` command (spec §10.1).

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::group::GroupId;
use crate::unix::user::UserId;

/// Executes a command with elevated privileges (spec §10.1).
///
/// `sudo` is a real OS command, not a shell special case. It verifies the
/// invoking user's password (unless the session is already root), checks
/// membership in the OS's privileged group, elevates the credentials to
/// root, and re-launches the target command through the launcher with the
/// elevated session's standard streams.
pub struct Sudo;

impl Command for Sudo {
    fn name(&self) -> &'static str {
        "sudo"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if context.argv.len() < 2 {
            let _ = context.stderr.write(b"sudo: missing command\n");
            return Ok(ExitStatus::FAILURE);
        }

        if !context.credentials.is_root() {
            let prompt = format!("[sudo] password for {}: ", context.credentials.username());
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
                    &prompt,
                    *stderr,
                )
            };
            let Some(password) = password else {
                let _ = context.stderr.write(b"\nsudo: incorrect password\n");
                return Ok(ExitStatus::FAILURE);
            };
            let authenticated = context
                .os
                .users()
                .by_name(context.credentials.username())
                .is_some_and(|user| user.password().verify(&password));
            if !authenticated {
                let _ = context.stderr.write(b"\nsudo: incorrect password\n");
                return Ok(ExitStatus::FAILURE);
            }
        }

        let is_sudoer = context
            .os
            .groups()
            .by_name(context.os.privileged_group())
            .is_some_and(|group| {
                group
                    .members()
                    .contains(&context.credentials.effective_uid())
            })
            || context.credentials.is_root();

        if !is_sudoer {
            let _ = context.stderr.write(
                format!(
                    "sudo: {} is not in the {} group\n",
                    context.credentials.username(),
                    context.os.privileged_group()
                )
                .as_bytes(),
            );
            return Ok(ExitStatus::FAILURE);
        }

        // `sudo -S`: read the password from standard input (the default in
        // non-terminal contexts); the flag itself is not launched.
        let target_argv: Vec<String> = context.argv[1..]
            .iter()
            .skip_while(|argument| matches!(argument.as_str(), "-S" | "-n"))
            .cloned()
            .collect();
        let elevated = context
            .credentials
            .elevate(UserId::ROOT, GroupId::ROOT)
            .map_err(|_| OsError::InvalidElevation(0))?;

        let launcher = match context.launcher.as_mut() {
            Some(launcher) => launcher,
            None => {
                let _ = context.stderr.write(b"sudo: no launcher available\n");
                return Ok(ExitStatus::FAILURE);
            }
        };

        let status = launcher.launch(
            &target_argv,
            &elevated,
            context.cwd,
            context.environment,
            context.stdin,
            context.stdout,
            context.stderr,
        )?;

        Ok(status)
    }
}
