//! The `sudo` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::group::GroupId;
use crate::unix::user::UserId;

/// Executes a command with elevated privileges.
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
        // Leading options; the rest is the command.
        let mut options = String::new();
        let mut rest = 1;
        while let Some(option) = context.argv.get(rest).and_then(|a| a.strip_prefix('-'))
            && !option.is_empty()
            && option.chars().all(|c| "SnkKv".contains(c))
        {
            options.push_str(option);
            rest += 1;
        }
        let user = context.credentials.username().to_owned();
        if options.contains('K') || (options.contains('k') && rest == context.argv.len()) {
            remove_ticket(context, &user);
            return Ok(ExitStatus::SUCCESS);
        }
        let validate_only = options.contains('v');
        if context.argv.len() == rest && !validate_only {
            let _ = context.stderr.write(b"usage: sudo -h | -K | -k | -V\n");
            return Ok(ExitStatus::FAILURE);
        }

        // The sudoers check comes first, as on a real system: a user who is
        // not permitted must be refused outright, not prompted.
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

        let fresh = !options.contains('k') && ticket_valid(context, &user);
        if !context.credentials.is_root() && !fresh {
            if options.contains('n') {
                let _ = context.stderr.write(b"sudo: a password is required\n");
                return Ok(ExitStatus::FAILURE);
            }
            // Ubuntu's sudoers sets a custom prompt; macOS keeps sudo's own.
            let prompt = if context.os.name() == "macOS" {
                "Password:".to_owned()
            } else {
                format!("[sudo] password for {}: ", context.credentials.username())
            };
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
        if !context.credentials.is_root() && !options.contains('k') {
            write_ticket(context, &user)?;
        }
        if validate_only {
            return Ok(ExitStatus::SUCCESS);
        }

        // `-S` (read the password from standard input) is how non-terminal
        // contexts always read it here.
        let target_argv: Vec<String> = context.argv[rest..].to_vec();
        let elevated = context
            .credentials
            .elevate(UserId::ROOT, GroupId::ROOT)
            .map_err(|_| OsError::InvalidElevation(0))?;

        // The elevated session takes the target account's environment plus
        // the sudo protocol variables, as a real `sudo` provides them.
        let mut environment = context.os.environment_for(&elevated);
        environment.set("SUDO_USER", context.credentials.username());
        environment.set("SUDO_COMMAND", target_argv.join(" "));

        let launcher = match context.launcher.as_mut() {
            Some(launcher) => launcher,
            None => {
                let _ = context.stderr.write(b"sudo: no launcher available\n");
                return Ok(ExitStatus::FAILURE);
            }
        };

        if target_argv.first().map(String::as_str) == Some("-l") {
            let host = crate::unix::unix_os::hostname(context.os);
            let _ = context.stdout.write(
                format!(
                    "Matching Defaults entries for {0} on {host}:\n    env_reset, mail_badpass,\n    secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\\:/snap/bin,\n    use_pty\n\nUser {0} may run the following commands on {host}:\n    (ALL : ALL) ALL\n",
                    context.credentials.username()
                )
                .as_bytes(),
            );
            return Ok(ExitStatus::SUCCESS);
        }

        match launcher.launch(
            &target_argv,
            &elevated,
            context.cwd,
            &environment,
            context.stdin,
            context.stdout,
            context.stderr,
        ) {
            Err(OsError::CannotExecute(name)) => {
                let _ = context
                    .stderr
                    .write(format!("sudo: {name}: command not found\n").as_bytes());
                Ok(ExitStatus::FAILURE)
            }
            other => other,
        }
    }
}

/// sudo's credential cache: a successful authentication refreshes
/// `/run/sudo/ts/USER`, and for the next 15 minutes (`timestamp_timeout`)
/// sudo does not ask again. `-k` ignores the ticket, `-K` removes it.
/// ponytail: one ticket per user, not per terminal (`timestamp_type=tty`).
const TICKET_DIR: &str = "/run/sudo/ts";
const ROOT: Option<engine::ActorId> = Some(UserId::ROOT.actor_id());
const TICKET_NANOS: u64 = 15 * 60 * 1_000_000_000;

fn ticket_valid(context: &CommandContext<'_, '_, '_, '_>, user: &str) -> bool {
    let engine = context.os.engine();
    let Ok(path) = format!("{TICKET_DIR}/{user}").parse() else {
        return false;
    };
    engine
        .lookup(ROOT, &path)
        .and_then(|ticket| engine.metadata(ROOT, ticket))
        .is_ok_and(|metadata| {
            engine
                .time()
                .as_nanos()
                .saturating_sub(metadata.modified().as_nanos())
                < TICKET_NANOS
        })
}

fn write_ticket(context: &CommandContext<'_, '_, '_, '_>, user: &str) -> Result<(), OsError> {
    crate::fs_util::write_root_file_with_mode(
        context.os.engine(),
        ROOT,
        &format!("{TICKET_DIR}/{user}"),
        b"",
        crate::unix::mode::FileMode::new(0o600),
    )
    .map(|_| ())
}

fn remove_ticket(context: &CommandContext<'_, '_, '_, '_>, user: &str) {
    let engine = context.os.engine();
    if let Ok(path) = format!("{TICKET_DIR}/{user}").parse()
        && let Ok(ticket) = engine.lookup(ROOT, &path)
    {
        let _ = engine.delete(ROOT, ticket);
    }
}
