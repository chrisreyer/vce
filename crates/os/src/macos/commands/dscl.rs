//! `dscl`, `dseditgroup`, and `sysadminctl`: the macOS directory tools.
//!
//! All three operate on the OS user and group databases, so an account
//! deleted with any of them is gone for `id`, `dscl . -list`, and login
//! alike. Supported `dscl` forms on the local node (`.`): `-list`, `-read`,
//! `-delete /Users/NAME`, and `-append`/`-delete /Groups/NAME
//! GroupMembership USER`. Record creation (`-create`) is not implemented
//! and says so.

use crate::OsError;
use crate::macos::plist::PlistValue;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::group::GroupId;

/// Directory Service command line utility.
pub struct Dscl;

/// Group membership editor.
pub struct Dseditgroup;

/// System administration control.
pub struct Sysadminctl;

const NOT_FOUND: &[u8] = b"<main> attribute status: eDSRecordNotFound\n<dscl_cmd> DS Error: -14136 (eDSRecordNotFound)\n";
const PERMISSION: &[u8] = b"<main> attribute status: eDSPermissionError\n<dscl_cmd> DS Error: -14120 (eDSPermissionError)\n";
const LOGIN_WINDOW: &str = "/Library/Preferences/com.apple.loginwindow.plist";

fn fail(
    context: &mut CommandContext<'_, '_, '_, '_>,
    message: &[u8],
) -> Result<ExitStatus, OsError> {
    let _ = context.stderr.write(message);
    Ok(ExitStatus::new(40))
}

/// Deletes an account the way the directory service does: the record and
/// every group membership; the home folder stays unless asked.
fn delete_account(
    context: &mut CommandContext<'_, '_, '_, '_>,
    name: &str,
    remove_home: bool,
) -> Result<bool, OsError> {
    let Some(user) = context.os.users().by_name(name) else {
        return Ok(false);
    };
    context.os.groups().remove_from_all(user.name());
    context.os.users().delete(name);
    if remove_home {
        let actor = Some(crate::unix::user::UserId::ROOT.actor_id());
        if let Ok(home) = user.home().parse::<engine::VirtualPath>()
            && let Ok(object) = context.os.engine().lookup(actor, &home)
        {
            context.os.engine().delete(actor, object)?;
        }
    }
    Ok(true)
}

/// Adds or removes a group member by name; `false` when either is unknown.
fn edit_membership(
    context: &mut CommandContext<'_, '_, '_, '_>,
    group: &str,
    user: &str,
    add: bool,
) -> Result<bool, OsError> {
    let (Some(group), Some(user)) = (
        context.os.groups().by_name(group),
        context.os.users().by_name(user),
    ) else {
        return Ok(false);
    };
    if add {
        context.os.groups().add_member(group.gid(), user.name())?;
    } else {
        context
            .os
            .groups()
            .remove_member(group.gid(), user.name())?;
    }
    Ok(true)
}

fn sorted_names(names: impl Iterator<Item = String>) -> String {
    let mut names: Vec<String> = names.collect();
    names.sort();
    names.into_iter().map(|name| format!("{name}\n")).collect()
}

impl Command for Dscl {
    fn name(&self) -> &'static str {
        "dscl"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let args: Vec<String> = context.argv.iter().skip(1).cloned().collect();
        let words: Vec<&str> = args.iter().map(String::as_str).collect();
        let Some((node, rest)) = words.split_first() else {
            let _ = context
                .stderr
                .write(b"Usage: dscl [options] [<datasource> [<command>]]\n");
            return Ok(ExitStatus::FAILURE);
        };
        if *node != "." && *node != "/Local/Default" {
            return fail(
                context,
                b"<dscl_cmd> DS Error: -14009 (eDSUnknownNodeName)\n",
            );
        }
        let root = context.credentials.is_root();
        match rest {
            ["-list", "/Users", ..] => {
                let text = sorted_names(
                    context
                        .os
                        .users()
                        .users()
                        .into_iter()
                        .map(|user| user.name().to_owned()),
                );
                let _ = context.stdout.write(text.as_bytes());
                Ok(ExitStatus::SUCCESS)
            }
            ["-list", "/Groups", ..] => {
                let text = sorted_names(
                    context
                        .os
                        .groups()
                        .groups()
                        .into_iter()
                        .map(|group| group.name().to_owned()),
                );
                let _ = context.stdout.write(text.as_bytes());
                Ok(ExitStatus::SUCCESS)
            }
            ["-read", record, ..] => read(context, record),
            ["-delete", record] if record.starts_with("/Users/") => {
                if !root {
                    return fail(context, PERMISSION);
                }
                if delete_account(context, &record["/Users/".len()..], false)? {
                    Ok(ExitStatus::SUCCESS)
                } else {
                    fail(context, NOT_FOUND)
                }
            }
            [
                verb @ ("-append" | "-delete" | "-merge"),
                record,
                "GroupMembership",
                users @ ..,
            ] if record.starts_with("/Groups/") => {
                if !root {
                    return fail(context, PERMISSION);
                }
                let group = &record["/Groups/".len()..];
                for user in users {
                    if !edit_membership(context, group, user, *verb != "-delete")? {
                        return fail(context, NOT_FOUND);
                    }
                }
                Ok(ExitStatus::SUCCESS)
            }
            ["-create", record, attribute @ ..] if record.starts_with("/Users/") => {
                if !root {
                    return fail(context, PERMISSION);
                }
                let name = &record["/Users/".len()..];
                if context.os.users().by_name(name).is_none() {
                    super::admin::create_account(context, name, "", None, false)?;
                }
                if let [key, values @ ..] = attribute {
                    let value = values.join(" ");
                    let applied = context.os.users().update(name, |user| match *key {
                        "UniqueID" => value
                            .parse()
                            .map(|uid| user.set_uid(crate::unix::user::UserId::new(uid)))
                            .is_ok(),
                        "PrimaryGroupID" => value
                            .parse()
                            .map(|gid| user.set_primary_group(GroupId::new(gid)))
                            .is_ok(),
                        "RealName" => {
                            user.set_gecos(&value);
                            true
                        }
                        "NFSHomeDirectory" => {
                            user.set_home(&value);
                            true
                        }
                        "UserShell" => {
                            user.set_shell(&value);
                            true
                        }
                        // Other attributes are stored by the real service
                        // and have no effect modeled here.
                        _ => true,
                    });
                    if applied != Some(true) {
                        return fail(
                            context,
                            b"<dscl_cmd> DS Error: -14136 (eDSInvalidAttributeValue)\n",
                        );
                    }
                }
                Ok(ExitStatus::SUCCESS)
            }
            ["-create", record, ..] if record.starts_with("/Groups/") => {
                if !root {
                    return fail(context, PERMISSION);
                }
                let name = &record["/Groups/".len()..];
                if context.os.groups().by_name(name).is_none() {
                    let gid = context.os.groups().next_gid();
                    context.os.groups().add(crate::unix::group::UnixGroup::new(
                        name,
                        GroupId::new(gid),
                        [],
                    ))?;
                }
                Ok(ExitStatus::SUCCESS)
            }
            ["-passwd", record, passwords @ ..] if record.starts_with("/Users/") => {
                let name = &record["/Users/".len()..];
                let Some(user) = context.os.users().by_name(name) else {
                    return fail(context, NOT_FOUND);
                };
                let new = match passwords {
                    [new] if root => *new,
                    [old, new] if user.password().verify(old) => *new,
                    [_, _] => return fail(context, b"Permission denied. Please enter user's old password:\n<dscl_cmd> DS Error: -14090 (eDSAuthFailed)\n"),
                    _ => return fail(context, PERMISSION),
                };
                context
                    .os
                    .users()
                    .set_password(name, crate::unix::password::PasswordState::hashed(new));
                Ok(ExitStatus::SUCCESS)
            }
            ["-change", ..] => {
                let _ = context
                    .stderr
                    .write(b"dscl: -change is not available; use -create to replace a value\n");
                Ok(ExitStatus::FAILURE)
            }
            _ => {
                let _ = context
                    .stderr
                    .write(b"Usage: dscl [options] [<datasource> [<command>]]\n");
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}

fn read(context: &mut CommandContext<'_, '_, '_, '_>, record: &str) -> Result<ExitStatus, OsError> {
    if let Some(name) = record.strip_prefix("/Users/") {
        let Some(user) = context.os.users().by_name(name) else {
            return fail(context, NOT_FOUND);
        };
        let _ = context.stdout.write(
            format!(
                "NFSHomeDirectory: {}\nPrimaryGroupID: {}\nRealName:\n {}\nRecordName: {}\nUniqueID: {}\nUserShell: {}\n",
                user.home(),
                user.primary_group().get(),
                user.gecos(),
                user.name(),
                user.uid().get(),
                user.shell()
            )
            .as_bytes(),
        );
        return Ok(ExitStatus::SUCCESS);
    }
    if let Some(name) = record.strip_prefix("/Groups/") {
        let Some(group) = context.os.groups().by_name(name) else {
            return fail(context, NOT_FOUND);
        };
        let members: Vec<String> = group.members().to_vec();
        let membership = if members.is_empty() {
            String::new()
        } else {
            format!("GroupMembership: {}\n", members.join(" "))
        };
        let _ = context.stdout.write(
            format!(
                "{membership}PrimaryGroupID: {}\nRecordName: {}\n",
                group.gid().get(),
                group.name()
            )
            .as_bytes(),
        );
        return Ok(ExitStatus::SUCCESS);
    }
    fail(context, NOT_FOUND)
}

impl Command for Dseditgroup {
    fn name(&self) -> &'static str {
        "dseditgroup"
    }

    /// `dseditgroup -o edit -a|-d USER -t user GROUP` and
    /// `dseditgroup -o checkmember -m USER GROUP`.
    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let args: Vec<String> = context.argv.iter().skip(1).cloned().collect();
        let value = |flag: &str| {
            args.iter()
                .position(|arg| arg == flag)
                .and_then(|index| args.get(index + 1).cloned())
        };
        let group = args.last().cloned().unwrap_or_default();
        match value("-o").as_deref() {
            Some("checkmember") => {
                let user = value("-m").unwrap_or_default();
                let member = context.os.groups().by_name(&group).is_some_and(|group| {
                    context
                        .os
                        .users()
                        .by_name(&user)
                        .is_some_and(|user| group.has_member(user.name()))
                });
                let verdict = if member {
                    format!("yes {user} is a member of {group}\n")
                } else {
                    format!("no {user} is NOT a member of {group}\n")
                };
                let _ = context.stdout.write(verdict.as_bytes());
                Ok(if member {
                    ExitStatus::SUCCESS
                } else {
                    ExitStatus::new(67)
                })
            }
            Some("edit") => {
                if !context.credentials.is_root() {
                    let _ = context
                        .stderr
                        .write(b"Username and password must be provided.\n");
                    return Ok(ExitStatus::new(64));
                }
                let (user, add) = match (value("-a"), value("-d")) {
                    (Some(user), _) => (user, true),
                    (None, Some(user)) => (user, false),
                    _ => {
                        let _ = context.stderr.write(b"Group not edited: no member given\n");
                        return Ok(ExitStatus::new(64));
                    }
                };
                if edit_membership(context, &group, &user, add)? {
                    Ok(ExitStatus::SUCCESS)
                } else {
                    let _ = context
                        .stderr
                        .write(format!("Record was not found: {group}\n").as_bytes());
                    Ok(ExitStatus::new(64))
                }
            }
            _ => {
                let _ = context.stderr.write(
                    b"Usage: dseditgroup [-pqv] [-o edit] [-a recordname] [-d recordname] [-t recordtype] groupname\n",
                );
                Ok(ExitStatus::new(64))
            }
        }
    }
}

impl Command for Sysadminctl {
    fn name(&self) -> &'static str {
        "sysadminctl"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let args: Vec<String> = context.argv.iter().skip(1).cloned().collect();
        let words: Vec<&str> = args.iter().map(String::as_str).collect();
        match words.as_slice() {
            ["-listUsers", ..] => {
                let text = sorted_names(
                    context
                        .os
                        .users()
                        .users()
                        .into_iter()
                        .map(|user| user.name().to_owned()),
                );
                let _ = context.stdout.write(text.as_bytes());
                Ok(ExitStatus::SUCCESS)
            }
            ["-deleteUser", name, ..] => {
                if !context.credentials.is_root() {
                    let _ = context.stderr.write(
                        b"### Error:-14120 File:SysadminctlCommandDeleteUser.m Description: Operation requires root privileges\n",
                    );
                    return Ok(ExitStatus::FAILURE);
                }
                if delete_account(context, name, true)? {
                    let _ = context
                        .stderr
                        .write(format!("Deleting record for {name}\n").as_bytes());
                    Ok(ExitStatus::SUCCESS)
                } else {
                    let _ = context
                        .stderr
                        .write(format!("Unknown user {name}\n").as_bytes());
                    Ok(ExitStatus::FAILURE)
                }
            }
            ["-addUser", name, options @ ..] => {
                if !context.credentials.is_root() {
                    let _ = context.stderr.write(b"### Error:-14120 File:SysadminctlCommandAddUser.m Description: Operation requires root privileges\n");
                    return Ok(ExitStatus::FAILURE);
                }
                let option = |flag: &str| {
                    options
                        .iter()
                        .position(|o| *o == flag)
                        .and_then(|i| options.get(i + 1))
                        .copied()
                };
                let stamp = format!(
                    "{} sysadminctl[{}:{}]",
                    crate::datetime::format_timestamp(
                        context.os.engine().time(),
                        "%Y-%m-%d %H:%M:%S.000"
                    ),
                    1204,
                    8811
                );
                if context.os.users().by_name(name).is_some() {
                    let _ = context
                        .stderr
                        .write(format!("{stamp} Error:-14135 Record already exists\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                }
                let user = super::admin::create_account(
                    context,
                    name,
                    option("-fullName").unwrap_or(""),
                    option("-password"),
                    options.contains(&"-admin"),
                )?;
                let _ = context.stderr.write(
                    format!(
                        "{stamp} Creating user record…\n{stamp} Assigning UID: {} GID: 20\n{stamp} Creating home directory at {}\n",
                        user.uid().get(),
                        user.home()
                    )
                    .as_bytes(),
                );
                Ok(ExitStatus::SUCCESS)
            }
            ["-resetPasswordFor", name, "-newPassword", password, ..] => {
                if !context.credentials.is_root() {
                    let _ = context
                        .stderr
                        .write(b"### Error:-14120 Operation requires root privileges\n");
                    return Ok(ExitStatus::FAILURE);
                }
                if context
                    .os
                    .users()
                    .set_password(name, crate::unix::password::PasswordState::hashed(password))
                    .is_none()
                {
                    let _ = context
                        .stderr
                        .write(format!("Unknown user {name}\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                }
                Ok(ExitStatus::SUCCESS)
            }
            ["-guestAccount", "status"] => {
                let enabled = super::read_plist(context, LOGIN_WINDOW)
                    .get("GuestEnabled")
                    .is_some_and(|value| matches!(value, PlistValue::Boolean(true)));
                let _ = context.stderr.write(
                    format!(
                        "Guest account {}\n",
                        if enabled { "enabled." } else { "disabled." }
                    )
                    .as_bytes(),
                );
                Ok(ExitStatus::SUCCESS)
            }
            ["-guestAccount", state @ ("on" | "off")] => {
                if !context.credentials.is_root() {
                    let _ = context
                        .stderr
                        .write(b"### Error: Operation requires root privileges\n");
                    return Ok(ExitStatus::FAILURE);
                }
                let mut dict = super::read_plist(context, LOGIN_WINDOW);
                dict.insert(
                    "GuestEnabled".to_owned(),
                    PlistValue::Boolean(*state == "on"),
                );
                super::write_plist(context, LOGIN_WINDOW, &dict)?;
                Ok(ExitStatus::SUCCESS)
            }
            _ => {
                let _ = context.stderr.write(
                    b"Usage: sysadminctl -addUser <user name> [-fullName <full name>] [-password <user password>] [-admin]\n       sysadminctl -deleteUser <user name> [-secure]\n       sysadminctl -resetPasswordFor <user name> -newPassword <new password>\n       sysadminctl -listUsers\n       sysadminctl -guestAccount <on | off | status>\n",
                );
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}
