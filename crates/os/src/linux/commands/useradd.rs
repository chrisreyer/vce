//! The `useradd` command (Linux).

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::group::GroupId;
use crate::unix::password::PasswordState;
use crate::unix::user::{UnixUser, UserId};

/// Creates a new user account.
///
/// Supports the common real forms: `useradd name`, `useradd -m name`
/// (create the home directory), `useradd -g group [-m] name` (primary
/// group), `useradd -u uid name`, and `useradd -s shell name`.
pub struct UserAdd;

impl Command for UserAdd {
    fn name(&self) -> &'static str {
        "useradd"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if !context.credentials.is_root() {
            let _ = context.stderr.write(b"useradd: only root may add a user\n");
            return Ok(ExitStatus::FAILURE);
        }

        // Split options from operands. Value-taking options consume the
        // following argument; combined short options are not accepted by
        // the real useradd either.
        let mut create_home = false;
        let mut primary_group: Option<&str> = None;
        let mut shell: Option<&str> = None;
        let mut requested_uid: Option<&str> = None;
        let mut operands: Vec<&str> = Vec::new();
        let mut arguments = context.argv.iter().skip(1).peekable();
        while let Some(argument) = arguments.next() {
            match argument.as_str() {
                "-m" => create_home = true,
                "-M" => create_home = false,
                "-g" | "--gid" => primary_group = arguments.next().map(String::as_str),
                "-s" | "--shell" => shell = arguments.next().map(String::as_str),
                "-u" | "--uid" => requested_uid = arguments.next().map(String::as_str),
                other if other.starts_with("--uid=") => {
                    requested_uid = other.split_once('=').map(|(_, value)| value);
                }
                other if other.starts_with('-') && other.len() > 1 => {
                    let _ = context
                        .stderr
                        .write(format!("useradd: invalid option '{other}'\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                }
                other => operands.push(other),
            }
        }
        let Some(username) = operands.first().copied() else {
            let _ = context.stderr.write(b"useradd: missing username\n");
            return Ok(ExitStatus::FAILURE);
        };
        if context.os.users().by_name(username).is_some() {
            let _ = context
                .stderr
                .write(format!("useradd: user '{username}' already exists\n").as_bytes());
            return Ok(ExitStatus::FAILURE);
        }

        // The next uid is one past the highest in use, at least one past the
        // first regular user (Debian's UID_MIN convention).
        let next_id = context
            .os
            .users()
            .users()
            .into_iter()
            .map(|user| user.uid().get())
            .max()
            .unwrap_or(crate::unix::user::FIRST_SYSTEM_UID)
            + 1;
        let uid = match requested_uid {
            Some(value) => match value.parse::<u32>() {
                Ok(value) if context.os.users().get(UserId::new(value)).is_none() => {
                    UserId::new(value)
                }
                Ok(value) => {
                    let _ = context
                        .stderr
                        .write(format!("useradd: UID {value} is not unique\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                }
                Err(_) => {
                    let _ = context
                        .stderr
                        .write(format!("useradd: invalid user ID '{value}'\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                }
            },
            None => UserId::new(next_id),
        };

        // The primary group: an explicit `-g` must name an existing group;
        // otherwise a per-user group is created, as on Ubuntu.
        let (gid, per_user_group) = match primary_group {
            Some(name) => match context.os.groups().by_name(name) {
                Some(group) => (group.gid(), false),
                None => {
                    let _ = context
                        .stderr
                        .write(format!("useradd: group '{name}' does not exist\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                }
            },
            None => {
                let preferred = GroupId::new(uid.get());
                let gid = if context.os.groups().get(preferred).is_some() {
                    GroupId::new(context.os.groups().next_gid())
                } else {
                    preferred
                };
                (gid, true)
            }
        };

        let home = format!("/home/{username}");
        let user = UnixUser::new(
            username,
            uid,
            gid,
            username,
            &home,
            shell.unwrap_or("/bin/bash"),
            PasswordState::hashed(username),
        );
        if per_user_group {
            let group = crate::unix::group::UnixGroup::new(username, gid, []);
            context.os.groups().add(group)?;
        }
        context.os.users().add(user)?;

        // Create the home directory only when asked, like the real
        // useradd without CREATE_HOME.
        if create_home {
            let home_path: engine::VirtualPath = home.parse().expect("valid home path");
            let parent_path = home_path.parent().expect("home has parent").clone();
            let home_name = home_path.name().expect("home has name").to_owned();
            let parent = context
                .os
                .engine()
                .lookup(Some(context.credentials.actor()), &parent_path)?;
            let name = engine::Name::new(&home_name)?;
            context.os.create_directory(
                context.credentials,
                parent,
                name,
                crate::unix::mode::FileMode::DIR_755,
            )?;
        }

        // Re-render /etc files to reflect the new user.
        crate::unix::bootstrap::rerender_etc(context.os)?;

        Ok(ExitStatus::SUCCESS)
    }
}
