//! The `sudo` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::commands::password_prompt;
use crate::unix::group::GroupId;
use crate::unix::sudoers;
use crate::unix::user::UserId;

/// Executes a command with elevated privileges.
///
/// `sudo` is a real OS command, not a shell special case. It reads the
/// sudoers policy, verifies the invoking user's own password unless the
/// credential cache or `NOPASSWD:` covers it, elevates the credentials to
/// root, and re-launches the target command through the launcher with the
/// session's streams and terminal.
pub struct Sudo;

impl Command for Sudo {
    fn name(&self) -> &'static str {
        "sudo"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        // Leading options; the rest is the command (`-l` lists the policy).
        let mut options = String::new();
        let mut rest = 1;
        while let Some(option) = context.argv.get(rest).and_then(|a| a.strip_prefix('-'))
            && !option.is_empty()
            && option.chars().all(|c| "SnkKvl".contains(c))
        {
            options.push_str(option);
            rest += 1;
        }
        let user = context.credentials.username().to_owned();
        let root = context.credentials.is_root();
        let host = crate::unix::unix_os::hostname(context.os);
        if options.contains('K') || (options.contains('k') && rest == context.argv.len()) {
            remove_ticket(context, &user);
            return Ok(ExitStatus::SUCCESS);
        }
        let list = options.contains('l');
        let validate_only = options.contains('v');
        if context.argv.len() == rest && !validate_only && !list {
            return fail(context, "usage: sudo -h | -K | -k | -V\n");
        }

        // The policy is read fresh: an edit to /etc/sudoers applies now.
        let rules = match sudoers::read(context.os) {
            Ok(rules) => rules,
            Err(error) => {
                return fail(
                    context,
                    &format!(
                        "{0}:{1}:1: syntax error\nsudo: unable to parse {0}\nsudo: no valid sudoers sources found, quitting\nsudo: error initializing audit plugin sudoers_audit\n",
                        error.file, error.line
                    ),
                );
            }
        };
        let groups = group_names(context);
        let applicable: Vec<&sudoers::Rule> = rules
            .iter()
            .filter(|rule| rule.applies_to(&user, &groups))
            .collect();

        let target_argv: Vec<String> = context.argv[rest..].to_vec();
        let elevated = context
            .credentials
            .elevate(UserId::ROOT, GroupId::ROOT)
            .map_err(|_| OsError::InvalidElevation(0))?;
        // The elevated session takes the target account's environment plus
        // the sudo protocol variables, as a real `sudo` provides them.
        let mut environment = context.os.environment_for(&elevated);
        environment.set("SUDO_USER", &user);
        environment.set("SUDO_COMMAND", target_argv.join(" "));

        // The rules that permit this command; the last match decides
        // NOPASSWD, as in sudoers.
        let path = target_argv
            .first()
            .and_then(|name| command_path(context, name, &environment));
        let permitting: Vec<&&sudoers::Rule> = match &path {
            Some(path) => applicable
                .iter()
                .filter(|rule| rule.permits(path, &target_argv[1..]))
                .collect(),
            None => applicable.iter().collect(),
        };
        let nopasswd =
            !list && !validate_only && permitting.last().is_some_and(|rule| rule.nopasswd);

        let fresh = !options.contains('k') && ticket_valid(context, &user);
        if !root && !fresh && !nopasswd {
            if options.contains('n') {
                return fail(context, "sudo: a password is required\n");
            }
            if !authenticate(context, &user) {
                return Ok(ExitStatus::FAILURE);
            }
            if !options.contains('k') {
                write_ticket(context, &user)?;
            }
        }
        if !root && applicable.is_empty() {
            return fail(
                context,
                &if list {
                    format!("Sorry, user {user} may not run sudo on {host}.\n")
                } else {
                    format!("{user} is not in the sudoers file.\n")
                },
            );
        }
        if list {
            // The Defaults line wraps like sudo's: four-space indent, ", "
            // separators, at 80 columns.
            let mut text = format!("Matching Defaults entries for {user} on {host}:\n   ");
            let mut width = 3;
            let settings = sudoers::defaults(context.os);
            for (index, setting) in settings.iter().enumerate() {
                let item = if index + 1 < settings.len() {
                    format!("{setting},")
                } else {
                    setting.clone()
                };
                if width > 3 && width + 1 + item.len() > 80 {
                    text.push_str("\n   ");
                    width = 3;
                }
                text.push(' ');
                text.push_str(&item);
                width += 1 + item.len();
            }
            text.push_str(&format!(
                "\n\nUser {user} may run the following commands on {host}:\n"
            ));
            for rule in &applicable {
                text.push_str(&format!("    {}\n", rule.listing()));
            }
            let _ = context.stdout.write(text.as_bytes());
            return Ok(ExitStatus::SUCCESS);
        }
        if validate_only {
            return Ok(ExitStatus::SUCCESS);
        }
        let Some(path) = path else {
            return fail(
                context,
                &format!("sudo: {}: command not found\n", target_argv[0]),
            );
        };
        if !root && permitting.is_empty() {
            let command = std::iter::once(path.as_str())
                .chain(target_argv[1..].iter().map(String::as_str))
                .collect::<Vec<_>>()
                .join(" ");
            return fail(
                context,
                &format!(
                    "Sorry, user {user} is not allowed to execute '{command}' as root on {host}.\n"
                ),
            );
        }

        let launcher = match context.launcher.as_mut() {
            Some(launcher) => launcher,
            None => return fail(context, "sudo: no launcher available\n"),
        };
        match launcher.launch(
            &target_argv,
            &elevated,
            context.cwd,
            &environment,
            context.stdin,
            context.stdout,
            context.stderr,
            context
                .terminal
                .as_mut()
                .map(|terminal| &mut **terminal as &mut dyn engine::Terminal),
        ) {
            Err(OsError::CannotExecute(name)) => {
                fail(context, &format!("sudo: {name}: command not found\n"))
            }
            other => other,
        }
    }
}

fn fail(
    context: &mut CommandContext<'_, '_, '_, '_>,
    message: &str,
) -> Result<ExitStatus, OsError> {
    let _ = context.stderr.write(message.as_bytes());
    Ok(ExitStatus::FAILURE)
}

/// Asks for the invoking user's own password, without echo: three tries
/// at a terminal, as sudo's `passwd_tries`; one from a pipe.
fn authenticate(context: &mut CommandContext<'_, '_, '_, '_>, user: &str) -> bool {
    // Ubuntu's sudoers sets a custom prompt; macOS keeps sudo's own.
    let prompt = if context.os.name() == "macOS" {
        "Password:".to_owned()
    } else {
        format!("[sudo] password for {user}: ")
    };
    let tries = if context.terminal.is_some() { 3 } else { 1 };
    for attempt in 1..=tries {
        let CommandContext {
            terminal,
            stdin,
            stderr,
            os,
            ..
        } = &mut *context;
        let password =
            password_prompt::read_password(terminal.as_mut(), &mut **stdin, &prompt, *stderr);
        let Some(password) = password else {
            let _ = context.stderr.write(b"sudo: no password was provided\n");
            return false;
        };
        if os
            .users()
            .by_name(user)
            .is_some_and(|account| account.password().verify(&password))
        {
            return true;
        }
        if attempt < tries {
            let _ = context.stderr.write(b"Sorry, try again.\n");
        } else {
            let plural = if tries == 1 { "" } else { "s" };
            let _ = context
                .stderr
                .write(format!("sudo: {tries} incorrect password attempt{plural}\n").as_bytes());
        }
    }
    false
}

/// The invoking user's group names: the primary group and every group
/// listing them, as sudoers `%group` matches.
fn group_names(context: &CommandContext<'_, '_, '_, '_>) -> Vec<String> {
    let groups = context.os.groups();
    let user = context.credentials.username();
    let mut names: Vec<String> = groups
        .memberships_of(user)
        .into_iter()
        .chain(
            context
                .os
                .users()
                .by_name(user)
                .map(|account| account.primary_group()),
        )
        .filter_map(|gid| groups.get(gid).map(|group| group.name().to_owned()))
        .collect();
    names.dedup();
    names
}

/// The full path sudo would run, searched along the elevated PATH.
fn command_path(
    context: &CommandContext<'_, '_, '_, '_>,
    name: &str,
    environment: &crate::Environment,
) -> Option<String> {
    let engine = context.os.engine();
    let exists = |path: &str| {
        path.parse()
            .ok()
            .is_some_and(|path| engine.lookup(ROOT, &path).is_ok())
    };
    if name.contains('/') {
        let path = context.resolve_path(name).ok()?.to_string();
        return exists(&path).then_some(path);
    }
    environment
        .get("PATH")
        .unwrap_or("/usr/sbin:/usr/bin:/sbin:/bin")
        .split(':')
        .map(|directory| format!("{}/{name}", directory.trim_end_matches('/')))
        .find(|path| exists(path))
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
