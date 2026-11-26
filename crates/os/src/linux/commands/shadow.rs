//! The shadow suite and Debian's account front-ends: `passwd`, `chpasswd`,
//! `chage`, `gpasswd`, `adduser`, and `deluser`, with Ubuntu 24.04's
//! messages. Every change goes to the account databases and is re-rendered
//! into `/etc/passwd`, `/etc/shadow`, and `/etc/group` at once.

use crate::OsError;
use crate::datetime::{format_day, parse_date};
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::bootstrap::rerender_etc;
use crate::unix::commands::password_prompt::{read_line, read_password};
use crate::unix::password::PasswordState;
use crate::unix::user::{UnixUser, day_of};

fn say(context: &mut CommandContext<'_, '_, '_, '_>, text: &str) {
    let _ = context.stdout.write(text.as_bytes());
}

fn fail(
    context: &mut CommandContext<'_, '_, '_, '_>,
    text: &str,
    code: u8,
) -> Result<ExitStatus, OsError> {
    let _ = context.stderr.write(text.as_bytes());
    Ok(ExitStatus::new(code))
}

fn today(context: &CommandContext<'_, '_, '_, '_>) -> i64 {
    day_of(context.os.engine().time())
}

/// Prompts without echo, on the terminal when there is one.
fn secret(context: &mut CommandContext<'_, '_, '_, '_>, prompt: &str) -> Option<String> {
    let CommandContext {
        terminal,
        stdin,
        stderr,
        ..
    } = context;
    read_password(terminal.as_mut(), &mut **stdin, prompt, &mut **stderr)
}

/// Prompts with echo.
fn answer(context: &mut CommandContext<'_, '_, '_, '_>, prompt: &str) -> Option<String> {
    let CommandContext {
        terminal,
        stdin,
        stdout,
        ..
    } = context;
    read_line(terminal.as_mut(), &mut **stdin, prompt, &mut **stdout)
}

/// Runs another (non-interactive) command with the same session,
/// optionally discarding its standard output: `adduser` and `deluser` drive
/// `useradd` and `userdel`.
fn run(
    context: &mut CommandContext<'_, '_, '_, '_>,
    command: &dyn Command,
    argv: &[&str],
    quiet: bool,
) -> Result<ExitStatus, OsError> {
    let argv: Vec<String> = argv.iter().map(|argument| (*argument).to_owned()).collect();
    let mut sink = engine::BytesOutput::new();
    let mut sub = CommandContext {
        os: context.os,
        credentials: context.credentials,
        cwd: context.cwd,
        argv: &argv,
        environment: context.environment,
        stdin: &mut *context.stdin,
        stdout: if quiet {
            &mut sink
        } else {
            &mut *context.stdout
        },
        stderr: &mut *context.stderr,
        terminal: None,
        launcher: None,
    };
    command.execute(&mut sub)
}

/// The PAM password-quality rule of `/etc/pam.d/common-password`:
/// `pam_pwquality` (default `minlen` 8) when present, otherwise `pam_unix`
/// (default 6). Returns the complaint for a password that fails it.
fn quality_complaint(context: &CommandContext<'_, '_, '_, '_>, password: &str) -> Option<String> {
    let root = Some(crate::unix::user::UserId::ROOT.actor_id());
    let engine = context.os.engine();
    let text = "/etc/pam.d/common-password"
        .parse()
        .ok()
        .and_then(|path| engine.lookup(root, &path).ok())
        .and_then(|object| engine.read(root, object).ok().flatten())
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    let line = |module: &str| {
        text.lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .find(|line| line.split_whitespace().any(|word| word == module))
            .map(str::to_owned)
    };
    let minlen = |line: &str, default: usize| {
        line.split_whitespace()
            .find_map(|word| word.strip_prefix("minlen="))
            .and_then(|value| value.parse().ok())
            .unwrap_or(default)
    };
    if password.is_empty() {
        return Some("No password has been supplied.".to_owned());
    }
    if let Some(line) = line("pam_pwquality.so") {
        let minimum = minlen(&line, 8);
        return (password.chars().count() < minimum)
            .then(|| format!("BAD PASSWORD: The password is shorter than {minimum} characters"));
    }
    let minimum = line("pam_unix.so").map_or(6, |line| minlen(&line, 6));
    (password.chars().count() < minimum).then(|| "You must choose a longer password.".to_owned())
}

/// Asks for a new password twice and checks it, as PAM does: three tries,
/// a weak password or a mismatch costing one. Root is warned about a weak
/// password but may set it anyway.
fn new_password(context: &mut CommandContext<'_, '_, '_, '_>) -> Result<String, &'static str> {
    const ABORTED: &str =
        "passwd: Authentication token manipulation error\npasswd: password unchanged\n";
    for _ in 0..3 {
        let first = secret(context, "New password: ").ok_or(ABORTED)?;
        if let Some(complaint) = quality_complaint(context, &first) {
            let _ = context.stderr.write(format!("{complaint}\n").as_bytes());
            if !context.credentials.is_root() || first.is_empty() {
                continue;
            }
        }
        let second = secret(context, "Retype new password: ").ok_or(ABORTED)?;
        if first == second {
            return Ok(first);
        }
        let _ = context.stderr.write(b"Sorry, passwords do not match.\n");
    }
    Err(
        "passwd: Have exhausted maximum number of retries for service\npasswd: password unchanged\n",
    )
}

fn set_password(
    context: &CommandContext<'_, '_, '_, '_>,
    name: &str,
    password: &str,
) -> Result<(), OsError> {
    let day = today(context);
    context.os.users().update(name, |user| {
        user.set_password(PasswordState::hashed(password));
        user.aging_mut().last_change = Some(day);
    });
    rerender_etc(context.os)
}

/// `passwd [options] [LOGIN]`.
pub struct Passwd;

impl Command for Passwd {
    fn name(&self) -> &'static str {
        "passwd"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut action: Option<char> = None;
        let mut aging: Vec<(char, i64)> = Vec::new();
        let mut target: Option<String> = None;
        let mut arguments = context
            .argv
            .iter()
            .skip(1)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter();
        while let Some(argument) = arguments.next() {
            let flag = match argument.as_str() {
                "-l" | "--lock" => 'l',
                "-u" | "--unlock" => 'u',
                "-d" | "--delete" => 'd',
                "-e" | "--expire" => 'e',
                "-S" | "--status" => 'S',
                "-n" | "--mindays" => 'n',
                "-x" | "--maxdays" => 'x',
                "-w" | "--warndays" => 'w',
                "-i" | "--inactive" => 'i',
                other if other.starts_with('-') => {
                    return fail(
                        context,
                        &format!("passwd: unrecognized option '{other}'\n"),
                        2,
                    );
                }
                _ => {
                    target = Some(argument);
                    continue;
                }
            };
            if "nxwi".contains(flag) {
                let Some(days) = arguments.next().and_then(|value| value.parse().ok()) else {
                    return fail(
                        context,
                        &format!("passwd: invalid numeric argument for -{flag}\n"),
                        2,
                    );
                };
                aging.push((flag, days));
            } else {
                action = Some(flag);
            }
        }
        let caller = context.credentials.username().to_owned();
        let root = context.credentials.is_root();
        let target = target.unwrap_or_else(|| caller.clone());
        let Some(user) = context.os.users().by_name(&target) else {
            return fail(
                context,
                &format!("passwd: user '{target}' does not exist\n"),
                1,
            );
        };
        if !root && target != caller {
            return fail(
                context,
                &format!("passwd: You may not view or modify password information for {target}.\n"),
                1,
            );
        }
        if action == Some('S') {
            say(context, &format!("{}\n", status_line(context, &user)));
            return Ok(ExitStatus::SUCCESS);
        }
        if action.is_some() || !aging.is_empty() {
            if !root {
                return fail(context, "passwd: Permission denied.\n", 1);
            }
            let unlocked = user.password().unlock();
            if action == Some('u') && unlocked.is_none() {
                return fail(
                    context,
                    "passwd: unlocking the password would result in a passwordless account.\nYou should set a password with usermod -p to unlock the password of this account.\n",
                    3,
                );
            }
            context.os.users().update(&target, |user| {
                match action {
                    Some('l') => user.set_password(user.password().lock()),
                    Some('u') => user.set_password(unlocked.expect("checked above")),
                    Some('d') => user.set_password(PasswordState::empty()),
                    Some('e') => user.aging_mut().last_change = Some(0),
                    _ => {}
                }
                for (flag, days) in &aging {
                    let field = match flag {
                        'n' => &mut user.aging_mut().min,
                        'x' => &mut user.aging_mut().max,
                        'w' => &mut user.aging_mut().warn,
                        _ => &mut user.aging_mut().inactive,
                    };
                    *field = (*days >= 0).then_some(*days);
                }
            });
            rerender_etc(context.os)?;
            say(context, "passwd: password changed.\n");
            return Ok(ExitStatus::SUCCESS);
        }

        // Changing the password itself.
        if !root {
            say(context, &format!("Changing password for {target}.\n"));
            let current = secret(context, "Current password: ").unwrap_or_default();
            if !user.password().verify(&current) {
                return fail(
                    context,
                    "passwd: Authentication token manipulation error\npasswd: password unchanged\n",
                    10,
                );
            }
            let aging = user.aging();
            if let (Some(min), Some(changed)) = (aging.min, aging.last_change)
                && min > 0
                && today(context) - changed < min
            {
                return fail(
                    context,
                    "You must wait longer to change your password.\npasswd: Authentication token manipulation error\npasswd: password unchanged\n",
                    10,
                );
            }
        }
        match new_password(context) {
            Ok(password) => {
                set_password(context, &target, &password)?;
                say(context, "passwd: password updated successfully\n");
                Ok(ExitStatus::SUCCESS)
            }
            Err(message) => fail(context, message, 10),
        }
    }
}

/// `passwd -S`: `name P 08/20/2026 0 99999 7 -1`.
fn status_line(context: &CommandContext<'_, '_, '_, '_>, user: &UnixUser) -> String {
    let aging = user.aging();
    let number = |value: Option<i64>| value.map_or("-1".to_owned(), |value| value.to_string());
    let changed = aging
        .last_change
        .unwrap_or_else(|| day_of(context.os.boot_time()));
    format!(
        "{} {} {} {} {} {} {}",
        user.name(),
        user.password().status(),
        format_day(changed, "%m/%d/%Y"),
        number(aging.min),
        number(aging.max),
        number(aging.warn),
        number(aging.inactive),
    )
}

/// `chpasswd`: `user:password` lines from standard input (`-e`: the
/// field is already encrypted).
pub struct Chpasswd;

impl Command for Chpasswd {
    fn name(&self) -> &'static str {
        "chpasswd"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if !context.credentials.is_root() {
            return fail(context, "chpasswd: Permission denied.\n", 1);
        }
        let encrypted = context.argv.iter().any(|a| a == "-e" || a == "--encrypted");
        let mut input = Vec::new();
        let _ = context.stdin.read_to_end(&mut input);
        let text = String::from_utf8_lossy(&input).into_owned();
        let day = today(context);
        let mut status = ExitStatus::SUCCESS;
        for (number, line) in text
            .lines()
            .enumerate()
            .filter(|(_, line)| !line.is_empty())
        {
            let Some((name, password)) = line.split_once(':') else {
                let _ = context.stderr.write(
                    format!("chpasswd: line {}: missing new password\n", number + 1).as_bytes(),
                );
                status = ExitStatus::FAILURE;
                continue;
            };
            let state = if encrypted {
                PasswordState::from_shadow_field(password)
            } else {
                PasswordState::hashed(password)
            };
            let changed = context.os.users().update(name, |user| {
                user.set_password(state);
                user.aging_mut().last_change = Some(day);
            });
            if changed.is_none() {
                let _ = context.stderr.write(
                    format!(
                        "chpasswd: (line {}, user {name}) password not changed\n",
                        number + 1
                    )
                    .as_bytes(),
                );
                status = ExitStatus::FAILURE;
            }
        }
        rerender_etc(context.os)?;
        Ok(status)
    }
}

/// `chage`: password aging per account.
pub struct Chage;

impl Command for Chage {
    fn name(&self) -> &'static str {
        "chage"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut list = false;
        let mut changes: Vec<(char, Option<i64>)> = Vec::new();
        let mut target: Option<String> = None;
        let argv: Vec<String> = context.argv.iter().skip(1).cloned().collect();
        let mut arguments = argv.iter();
        while let Some(argument) = arguments.next() {
            let flag = match argument.as_str() {
                "-l" | "--list" => {
                    list = true;
                    continue;
                }
                "-d" | "--lastday" => 'd',
                "-E" | "--expiredate" => 'E',
                "-I" | "--inactive" => 'I',
                "-m" | "--mindays" => 'm',
                "-M" | "--maxdays" => 'M',
                "-W" | "--warndays" => 'W',
                other if other.starts_with('-') => {
                    return fail(
                        context,
                        &format!("chage: unrecognized option '{other}'\n{CHAGE_USAGE}"),
                        2,
                    );
                }
                _ => {
                    target = Some(argument.clone());
                    continue;
                }
            };
            let Some(value) = arguments.next() else {
                return fail(
                    context,
                    &format!("chage: option requires an argument -- '{flag}'\n{CHAGE_USAGE}"),
                    2,
                );
            };
            // Dates are YYYY-MM-DD or a day number; -1 clears the field.
            let parsed = if value == "-1" {
                Some(None)
            } else if "dE".contains(flag) {
                parse_date(value).or_else(|| value.parse().ok()).map(Some)
            } else {
                value.parse().ok().map(Some)
            };
            let Some(parsed) = parsed else {
                let kind = if "dE".contains(flag) {
                    "date"
                } else {
                    "numeric argument"
                };
                return fail(context, &format!("chage: invalid {kind} '{value}'\n"), 2);
            };
            changes.push((flag, parsed));
        }
        let Some(target) = target else {
            return fail(context, CHAGE_USAGE, 2);
        };
        let Some(user) = context.os.users().by_name(&target) else {
            return fail(
                context,
                &format!("chage: user '{target}' does not exist in /etc/passwd\n"),
                1,
            );
        };
        let root = context.credentials.is_root();
        if !root && !(list && changes.is_empty() && target == context.credentials.username()) {
            return fail(context, "chage: Permission denied.\n", 1);
        }
        if list {
            say(context, &chage_listing(context, &user));
            return Ok(ExitStatus::SUCCESS);
        }
        if changes.is_empty() {
            return fail(context, CHAGE_USAGE, 2);
        }
        context.os.users().update(&target, |user| {
            let aging = user.aging_mut();
            for (flag, value) in changes {
                match flag {
                    'd' => aging.last_change = value,
                    'E' => aging.expire = value,
                    'I' => aging.inactive = value,
                    'm' => aging.min = value,
                    'M' => aging.max = value,
                    _ => aging.warn = value,
                }
            }
        });
        rerender_etc(context.os)?;
        Ok(ExitStatus::SUCCESS)
    }
}

const CHAGE_USAGE: &str = "Usage: chage [options] LOGIN\n\nOptions:\n  -d, --lastday LAST_DAY        set date of last password change to LAST_DAY\n  -E, --expiredate EXPIRE_DATE  set account expiration date to EXPIRE_DATE\n  -h, --help                    display this help message and exit\n  -I, --inactive INACTIVE       set password inactive after expiration\n                                to INACTIVE\n  -l, --list                    show account aging information\n  -m, --mindays MIN_DAYS        set minimum number of days before password\n                                change to MIN_DAYS\n  -M, --maxdays MAX_DAYS        set maximum number of days before password\n                                change to MAX_DAYS\n  -W, --warndays WARN_DAYS      set expiration warning days to WARN_DAYS\n\n";

/// `chage -l`, laid out with the real tool's tabs.
fn chage_listing(context: &CommandContext<'_, '_, '_, '_>, user: &UnixUser) -> String {
    let aging = user.aging();
    let date = |day: i64| format_day(day, "%b %d, %Y");
    let changed = aging
        .last_change
        .unwrap_or_else(|| day_of(context.os.boot_time()));
    let expires = aging
        .max
        .filter(|max| *max < 99_999 && changed != 0)
        .map(|max| changed + max);
    let (last, password_expires, inactive) = if changed == 0 {
        let must = "password must be changed".to_owned();
        (must.clone(), must.clone(), must)
    } else {
        (
            date(changed),
            expires.map_or("never".to_owned(), date),
            expires
                .zip(aging.inactive)
                .map_or("never".to_owned(), |(day, inactive)| date(day + inactive)),
        )
    };
    let number = |value: Option<i64>| value.map_or("-1".to_owned(), |value| value.to_string());
    format!(
        "Last password change\t\t\t\t\t: {last}\n\
         Password expires\t\t\t\t\t: {password_expires}\n\
         Password inactive\t\t\t\t\t: {inactive}\n\
         Account expires\t\t\t\t\t\t: {}\n\
         Minimum number of days between password change\t\t: {}\n\
         Maximum number of days between password change\t\t: {}\n\
         Number of days of warning before password expires\t: {}\n",
        aging.expire.map_or("never".to_owned(), date),
        number(aging.min),
        number(aging.max),
        number(aging.warn),
    )
}

/// `gpasswd -a|-d USER GROUP`, `gpasswd -M USER,... GROUP`.
pub struct Gpasswd;

impl Command for Gpasswd {
    fn name(&self) -> &'static str {
        "gpasswd"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let argv: Vec<String> = context.argv.iter().skip(1).cloned().collect();
        let (mode, value, group_name) = match argv.as_slice() {
            [flag, value, group]
                if matches!(
                    flag.as_str(),
                    "-a" | "--add" | "-d" | "--delete" | "-M" | "--members"
                ) =>
            {
                (
                    flag.trim_start_matches('-').chars().next().unwrap_or('a'),
                    value.clone(),
                    group.clone(),
                )
            }
            _ => return fail(context, GPASSWD_USAGE, 2),
        };
        if !context.credentials.is_root() {
            return fail(context, "gpasswd: Permission denied.\n", 1);
        }
        let Some(group) = context.os.groups().by_name(&group_name) else {
            return fail(
                context,
                &format!("gpasswd: group '{group_name}' does not exist in /etc/group\n"),
                3,
            );
        };
        match mode {
            'a' => {
                if context.os.users().by_name(&value).is_none() {
                    return fail(
                        context,
                        &format!("gpasswd: user '{value}' does not exist\n"),
                        3,
                    );
                }
                say(
                    context,
                    &format!("Adding user {value} to group {group_name}\n"),
                );
                context.os.groups().add_member(group.gid(), &value)?;
            }
            'd' => {
                if !group.has_member(&value) {
                    return fail(
                        context,
                        &format!("gpasswd: user '{value}' is not a member of '{group_name}'\n"),
                        3,
                    );
                }
                say(
                    context,
                    &format!("Removing user {value} from group {group_name}\n"),
                );
                context.os.groups().remove_member(group.gid(), &value)?;
            }
            _ => {
                for member in group.members() {
                    context.os.groups().remove_member(group.gid(), member)?;
                }
                for member in value.split(',').filter(|member| !member.is_empty()) {
                    if context.os.users().by_name(member).is_none() {
                        return fail(
                            context,
                            &format!("gpasswd: user '{member}' does not exist\n"),
                            3,
                        );
                    }
                    context.os.groups().add_member(group.gid(), member)?;
                }
            }
        }
        rerender_etc(context.os)?;
        Ok(ExitStatus::SUCCESS)
    }
}

const GPASSWD_USAGE: &str = "Usage: gpasswd [option] GROUP\n\nOptions:\n  -a, --add USER                add USER to GROUP\n  -d, --delete USER             remove USER from GROUP\n  -h, --help                    display this help message and exit\n  -M, --members USER,...        set the list of members of GROUP\n\n";

/// Debian's `adduser`: `adduser USER`, `adduser USER GROUP`.
pub struct AddUser;

impl Command for AddUser {
    fn name(&self) -> &'static str {
        "adduser"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if !context.credentials.is_root() {
            return fail(
                context,
                "fatal: Only root may add a user or group to the system.\n",
                1,
            );
        }
        let mut disabled_password = false;
        let mut gecos: Option<String> = None;
        let mut shell = "/bin/bash".to_owned();
        let mut operands = Vec::new();
        let argv: Vec<String> = context.argv.iter().skip(1).cloned().collect();
        let mut arguments = argv.iter();
        while let Some(argument) = arguments.next() {
            match argument.as_str() {
                "--disabled-password" | "--disabled-login" => disabled_password = true,
                "--gecos" | "--comment" => gecos = arguments.next().cloned(),
                "--shell" => shell = arguments.next().cloned().unwrap_or(shell),
                "--quiet" | "-q" => {}
                other if other.starts_with('-') => {
                    return fail(
                        context,
                        &format!("fatal: Unknown option: {}\n", other.trim_start_matches('-')),
                        1,
                    );
                }
                other => operands.push(other.to_owned()),
            }
        }
        match operands.as_slice() {
            [user, group] => {
                if context.os.users().by_name(user).is_none() {
                    return fail(
                        context,
                        &format!("fatal: The user `{user}' does not exist.\n"),
                        1,
                    );
                }
                let Some(found) = context.os.groups().by_name(group) else {
                    return fail(
                        context,
                        &format!("fatal: The group `{group}' does not exist.\n"),
                        1,
                    );
                };
                say(
                    context,
                    &format!("info: Adding user `{user}' to group `{group}' ...\n"),
                );
                context.os.groups().add_member(found.gid(), user)?;
                rerender_etc(context.os)?;
                Ok(ExitStatus::SUCCESS)
            }
            [user] => self.add(context, user, disabled_password, gecos, &shell),
            _ => fail(context, "fatal: Only one or two names allowed.\n", 1),
        }
    }
}

impl AddUser {
    fn add(
        &self,
        context: &mut CommandContext<'_, '_, '_, '_>,
        name: &str,
        disabled_password: bool,
        gecos: Option<String>,
        shell: &str,
    ) -> Result<ExitStatus, OsError> {
        if context.os.users().by_name(name).is_some() {
            return fail(
                context,
                &format!("fatal: The user `{name}' already exists.\n"),
                1,
            );
        }
        let status = run(
            context,
            &super::UserAdd,
            &["useradd", "-m", "-s", shell, name],
            true,
        )?;
        if !status.is_success() {
            return Ok(status);
        }
        let user = context
            .os
            .users()
            .by_name(name)
            .expect("useradd created the account");
        let (uid, gid) = (user.uid().get(), user.primary_group().get());
        say(
            context,
            &format!(
                "info: Adding user `{name}' ...\ninfo: Selecting UID/GID from range 1000 to 59999 ...\ninfo: Adding new group `{name}' ({gid}) ...\ninfo: Adding new user `{name}' ({uid}) with group `{name} ({gid})' ...\ninfo: Creating home directory `{}' ...\ninfo: Copying files from `/etc/skel' ...\n",
                user.home()
            ),
        );
        let mut asking = !disabled_password;
        while asking {
            match new_password(context) {
                Ok(password) => {
                    set_password(context, name, &password)?;
                    say(context, "passwd: password updated successfully\n");
                    asking = false;
                }
                Err(message) => {
                    let _ = context.stderr.write(message.as_bytes());
                    let again = answer(context, "Try again? [y/N] ").unwrap_or_default();
                    asking = again.trim().to_ascii_lowercase().starts_with('y');
                }
            }
        }
        let full_name = match gecos {
            Some(gecos) => gecos,
            None => {
                say(
                    context,
                    &format!(
                        "Changing the user information for {name}\nEnter the new value, or press ENTER for the default\n"
                    ),
                );
                let mut fields = Vec::new();
                for label in [
                    "Full Name",
                    "Room Number",
                    "Work Phone",
                    "Home Phone",
                    "Other",
                ] {
                    fields.push(answer(context, &format!("\t{label} []: ")).unwrap_or_default());
                }
                let _ = answer(context, "Is the information correct? [Y/n] ");
                let filled = fields
                    .iter()
                    .rposition(|field| !field.is_empty())
                    .map_or(0, |last| last + 1);
                fields[..filled.max(1)].join(",")
            }
        };
        context
            .os
            .users()
            .update(name, |user| user.set_gecos(&full_name));
        if let Some(users) = context.os.groups().by_name("users") {
            say(
                context,
                &format!(
                    "info: Adding new user `{name}' to supplemental / extra groups `users' ...\ninfo: Adding user `{name}' to group `users' ...\n"
                ),
            );
            context.os.groups().add_member(users.gid(), name)?;
        }
        rerender_etc(context.os)?;
        Ok(ExitStatus::SUCCESS)
    }
}

/// Debian's `deluser`: `deluser [--remove-home] USER`, `deluser USER GROUP`.
pub struct DelUser;

impl Command for DelUser {
    fn name(&self) -> &'static str {
        "deluser"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if !context.credentials.is_root() {
            return fail(
                context,
                "fatal: Only root may remove a user or group from the system.\n",
                1,
            );
        }
        let remove_home = context
            .argv
            .iter()
            .any(|a| a == "--remove-home" || a == "--remove-all-files");
        let operands: Vec<String> = context
            .argv
            .iter()
            .skip(1)
            .filter(|a| !a.starts_with('-'))
            .cloned()
            .collect();
        match operands.as_slice() {
            [user, group] => {
                let Some(found) = context.os.groups().by_name(group) else {
                    return fail(
                        context,
                        &format!("fatal: The group `{group}' does not exist.\n"),
                        1,
                    );
                };
                if !found.has_member(user) {
                    return fail(
                        context,
                        &format!("fatal: The user `{user}' is not a member of group `{group}'.\n"),
                        6,
                    );
                }
                say(
                    context,
                    &format!(
                        "info: Removing user `{user}' from group `{group}' ...\ninfo: Done.\n"
                    ),
                );
                context.os.groups().remove_member(found.gid(), user)?;
                rerender_etc(context.os)?;
                Ok(ExitStatus::SUCCESS)
            }
            [user] => {
                if context.os.users().by_name(user).is_none() {
                    return fail(
                        context,
                        &format!("fatal: The user `{user}' does not exist.\n"),
                        2,
                    );
                }
                if remove_home {
                    say(
                        context,
                        "info: Looking for files to backup/remove ...\ninfo: Removing files ...\n",
                    );
                }
                say(
                    context,
                    &format!(
                        "info: Removing crontab ...\ninfo: Removing user `{user}' ...\ninfo: Done.\n"
                    ),
                );
                let argv: Vec<&str> = if remove_home {
                    vec!["userdel", "-r", user]
                } else {
                    vec!["userdel", user]
                };
                run(context, &super::account::UserDel, &argv, true)
            }
            _ => fail(context, "fatal: Only one or two names allowed.\n", 1),
        }
    }
}
