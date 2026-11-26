//! macOS administration tools: `spctl` (Gatekeeper), `systemsetup`,
//! `scutil` (host names), and macOS `passwd`, plus the account creation
//! that `sysadminctl -addUser` and `dscl . -create` share.

use crate::OsError;
use crate::macos::plist::PlistValue;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::commands::password_prompt::read_password;
use crate::unix::group::GroupId;
use crate::unix::password::PasswordState;
use crate::unix::user::{UnixUser, UserId};

use super::{read_plist, write_plist};

const POLICY: &str = "/var/db/SystemPolicy-prefs.plist";
const LAUNCHD_DISABLED: &str = "/var/db/com.apple.xpc.launchd/disabled.plist";
const SYSTEM_CONFIGURATION: &str = "/Library/Preferences/SystemConfiguration/preferences.plist";
const SSHD: &str = "com.openssh.sshd";

fn write_err(
    context: &mut CommandContext<'_, '_, '_, '_>,
    text: &str,
    code: u8,
) -> Result<ExitStatus, OsError> {
    let _ = context.stderr.write(text.as_bytes());
    Ok(ExitStatus::new(code))
}

/// Creates a local account the way the directory service does: the next
/// uid from 501, primary group `staff`, `/Users/NAME`, zsh. `admin` also
/// joins the `admin` group.
pub(crate) fn create_account(
    context: &mut CommandContext<'_, '_, '_, '_>,
    name: &str,
    full_name: &str,
    password: Option<&str>,
    admin: bool,
) -> Result<UnixUser, OsError> {
    let users = context.os.users();
    let uid = users
        .users()
        .iter()
        .map(|user| user.uid().get())
        .filter(|uid| (501..60_000).contains(uid))
        .max()
        .map_or(501, |uid| uid + 1);
    let home = format!("/Users/{name}");
    let user = UnixUser::new(
        name,
        UserId::new(uid),
        GroupId::new(20),
        if full_name.is_empty() {
            name
        } else {
            full_name
        },
        &home,
        "/bin/zsh",
        password.map_or_else(PasswordState::locked, PasswordState::hashed),
    );
    users.add(user.clone())?;
    if let Some(staff) = context.os.groups().by_name("staff") {
        context.os.groups().add_member(staff.gid(), name)?;
    }
    if admin && let Some(group) = context.os.groups().by_name("admin") {
        context.os.groups().add_member(group.gid(), name)?;
    }
    let root = Some(UserId::ROOT.actor_id());
    let engine = context.os.engine();
    if engine.lookup(root, &home.parse()?).is_err() {
        let users_dir = engine.lookup(root, &"/Users".parse()?)?;
        let root_credentials = context
            .credentials
            .elevate(UserId::ROOT, GroupId::ROOT)
            .map_err(|_| OsError::InvalidElevation(0))?;
        let directory = context.os.create_directory(
            &root_credentials,
            users_dir,
            engine::Name::new(name)?,
            crate::unix::mode::FileMode::new(0o750),
        )?;
        context.os.chown(
            &root_credentials,
            directory,
            Some(UserId::new(uid)),
            Some(GroupId::new(20)),
        )?;
    }
    Ok(user)
}

/// `spctl`: Gatekeeper's assessment switch.
pub struct Spctl;

impl Command for Spctl {
    fn name(&self) -> &'static str {
        "spctl"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let enabled = || !matches!(read_plist(context, POLICY).get("enabled"), Some(PlistValue::String(value)) if value == "no");
        match context.argv.get(1).map(String::as_str) {
            Some("--status") => {
                let text = if enabled() {
                    "assessments enabled\n"
                } else {
                    "assessments disabled\n"
                };
                let _ = context.stdout.write(text.as_bytes());
                Ok(ExitStatus::SUCCESS)
            }
            Some(
                switch @ ("--master-enable" | "--global-enable" | "--master-disable"
                | "--global-disable"),
            ) => {
                if !context.credentials.is_root() {
                    return write_err(context, "This operation requires root.\n", 1);
                }
                let on = switch.ends_with("enable");
                if !on {
                    // macOS 15+: turning Gatekeeper off is confirmed in
                    // System Settings; from the console it only asks.
                    return write_err(
                        context,
                        "Globally disabling the assessment system needs to be confirmed in System Settings.\n",
                        0,
                    );
                }
                let mut dict = read_plist(context, POLICY);
                dict.insert("enabled".to_owned(), PlistValue::String("yes".to_owned()));
                write_plist(context, POLICY, &dict)?;
                Ok(ExitStatus::SUCCESS)
            }
            _ => write_err(
                context,
                "System Policy Basic Usage:\n       spctl --status\n       spctl --global-enable\n       spctl --global-disable\n",
                2,
            ),
        }
    }
}

/// `systemsetup`: Remote Login and the computer name.
pub struct Systemsetup;

impl Command for Systemsetup {
    fn name(&self) -> &'static str {
        "systemsetup"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if !context.credentials.is_root() {
            return write_err(
                context,
                "You need administrator access to run this tool... exiting!\n",
                1,
            );
        }
        let args: Vec<String> = context.argv.iter().skip(1).cloned().collect();
        let force = args.iter().any(|a| a == "-f");
        let words: Vec<&str> = args
            .iter()
            .map(String::as_str)
            .filter(|a| *a != "-f")
            .collect();
        match words.as_slice() {
            ["-getremotelogin"] => {
                let on = !matches!(
                    read_plist(context, LAUNCHD_DISABLED).get(SSHD),
                    Some(PlistValue::Boolean(true)) | None
                );
                let _ = context
                    .stdout
                    .write(format!("Remote Login: {}\n", if on { "On" } else { "Off" }).as_bytes());
                Ok(ExitStatus::SUCCESS)
            }
            ["-setremotelogin", state @ ("on" | "off" | "yes" | "no")] => {
                let on = matches!(*state, "on" | "yes");
                if !on && !force {
                    let _ = context.stdout.write(
                        b"Do you really want to turn remote login off? If you do, you will lose this connection and can only turn it back on locally at the server (yes/no)? ",
                    );
                    let CommandContext {
                        terminal,
                        stdin,
                        stdout,
                        ..
                    } = &mut *context;
                    let answer = crate::unix::commands::password_prompt::read_line(
                        terminal.as_mut(),
                        &mut **stdin,
                        "",
                        &mut **stdout,
                    )
                    .unwrap_or_default();
                    if answer.trim() != "yes" {
                        return Ok(ExitStatus::SUCCESS);
                    }
                }
                let mut dict = read_plist(context, LAUNCHD_DISABLED);
                dict.insert(SSHD.to_owned(), PlistValue::Boolean(!on));
                write_plist(context, LAUNCHD_DISABLED, &dict)?;
                Ok(ExitStatus::SUCCESS)
            }
            ["-getcomputername"] => {
                let name = host_name(context, "ComputerName").unwrap_or_default();
                let _ = context
                    .stdout
                    .write(format!("Computer Name: {name}\n").as_bytes());
                Ok(ExitStatus::SUCCESS)
            }
            ["-setcomputername", name] => {
                set_host_name(context, "ComputerName", name)?;
                Ok(ExitStatus::SUCCESS)
            }
            _ => write_err(
                context,
                "Usage: systemsetup -getremotelogin | -setremotelogin <on off> | -getcomputername | -setcomputername <computername>\n",
                1,
            ),
        }
    }
}

fn host_name(context: &CommandContext<'_, '_, '_, '_>, key: &str) -> Option<String> {
    match read_plist(context, SYSTEM_CONFIGURATION).get(key) {
        Some(PlistValue::String(name)) => Some(name.clone()),
        _ => None,
    }
}

fn set_host_name(
    context: &mut CommandContext<'_, '_, '_, '_>,
    key: &str,
    name: &str,
) -> Result<(), OsError> {
    let mut dict = read_plist(context, SYSTEM_CONFIGURATION);
    dict.insert(key.to_owned(), PlistValue::String(name.to_owned()));
    write_plist(context, SYSTEM_CONFIGURATION, &dict)
}

/// `scutil --get|--set ComputerName|HostName|LocalHostName`.
pub struct Scutil;

impl Command for Scutil {
    fn name(&self) -> &'static str {
        "scutil"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let args: Vec<String> = context.argv.iter().skip(1).cloned().collect();
        let words: Vec<&str> = args.iter().map(String::as_str).collect();
        let valid = |key: &str| matches!(key, "ComputerName" | "HostName" | "LocalHostName");
        match words.as_slice() {
            ["--get", key] if valid(key) => match host_name(context, key) {
                Some(name) => {
                    let _ = context.stdout.write(format!("{name}\n").as_bytes());
                    Ok(ExitStatus::SUCCESS)
                }
                None => write_err(context, &format!("{key}: not set\n"), 1),
            },
            ["--set", key, name] if valid(key) => {
                if !context.credentials.is_root() {
                    return write_err(
                        context,
                        "SCPreferencesLock() failed: Permission denied\n",
                        1,
                    );
                }
                set_host_name(context, key, name)?;
                Ok(ExitStatus::SUCCESS)
            }
            _ => write_err(
                context,
                "usage: scutil --get|--set ComputerName|HostName|LocalHostName [name]\n",
                1,
            ),
        }
    }
}

/// macOS `passwd [name]`: Open Directory's prompts, silent on success.
pub struct Passwd;

impl Command for Passwd {
    fn name(&self) -> &'static str {
        "passwd"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let caller = context.credentials.username().to_owned();
        let target = context
            .argv
            .get(1)
            .cloned()
            .unwrap_or_else(|| caller.clone());
        let Some(user) = context.os.users().by_name(&target) else {
            return write_err(
                context,
                &format!("passwd: Unknown user name '{target}'.\n"),
                1,
            );
        };
        let root = context.credentials.is_root();
        if !root && target != caller {
            return write_err(context, "passwd: Permission denied\n", 1);
        }
        let _ = context
            .stdout
            .write(format!("Changing password for {target}.\n").as_bytes());
        let ask = |context: &mut CommandContext<'_, '_, '_, '_>, prompt: &str| {
            let CommandContext {
                terminal,
                stdin,
                stderr,
                ..
            } = &mut *context;
            read_password(terminal.as_mut(), &mut **stdin, prompt, &mut **stderr)
        };
        if !root {
            let old = ask(context, "Old Password:").unwrap_or_default();
            if !user.password().verify(&old) {
                return write_err(context, "passwd: authentication token failure\n", 1);
            }
        }
        loop {
            let Some(first) = ask(context, "New Password:") else {
                return write_err(context, "passwd: password unchanged\n", 1);
            };
            let Some(second) = ask(context, "Retype New Password:") else {
                return write_err(context, "passwd: password unchanged\n", 1);
            };
            if first == second {
                context
                    .os
                    .users()
                    .set_password(&target, PasswordState::hashed(&first));
                return Ok(ExitStatus::SUCCESS);
            }
            let _ = context.stderr.write(b"Mismatch; try again, EOF to quit.\n");
        }
    }
}
