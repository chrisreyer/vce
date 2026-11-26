//! Linux account administration: `userdel`, `groupadd`, `groupdel`.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The `userdel` command: removes a user account.
pub struct UserDel;

impl Command for UserDel {
    fn name(&self) -> &'static str {
        "userdel"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if !context.credentials.is_root() {
            let _ = context.stderr.write(b"userdel: Permission denied.\n");
            return Ok(ExitStatus::FAILURE);
        }
        let mut remove_home = false;
        let mut username: Option<String> = None;
        for argument in context.argv.iter().skip(1) {
            match argument.as_str() {
                "-r" | "-f" => remove_home = true,
                other if other.starts_with('-') => {
                    let _ = context
                        .stderr
                        .write(format!("userdel: invalid option -- '{other}'\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                }
                other => username = Some(other.to_owned()),
            }
        }
        let Some(username) = username else {
            let _ = context.stderr.write(b"userdel: missing username\n");
            return Ok(ExitStatus::FAILURE);
        };
        let user = context.os.users().by_name(&username);
        if user.is_none() {
            let _ = context
                .stderr
                .write(format!("userdel: user '{username}' does not exist\n").as_bytes());
            return Ok(ExitStatus::FAILURE);
        }
        // Remove the primary group of the same name and every supplementary
        // membership, like the real tool: a uid left in a member list would
        // grant its groups to whichever account reuses the uid.
        context.os.groups().delete(&username);
        if let Some(user) = &user {
            context.os.groups().remove_from_all(user.name());
        }
        if remove_home {
            let home: engine::VirtualPath = user
                .as_ref()
                .map(|user| user.home().parse())
                .unwrap_or_else(|| "/home".parse())
                .unwrap_or_else(|_| engine::VirtualPath::root());
            let actor = Some(context.credentials.actor());
            if let Ok(object) = context.os.engine().lookup(actor, &home) {
                let _ = context.os.engine().delete(actor, object);
            }
        }
        context.os.users().delete(&username);
        crate::unix::bootstrap::rerender_etc(context.os)?;
        Ok(ExitStatus::SUCCESS)
    }
}

/// The `groupadd` command: creates a group.
pub struct GroupAdd;

impl Command for GroupAdd {
    fn name(&self) -> &'static str {
        "groupadd"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if !context.credentials.is_root() {
            let _ = context.stderr.write(b"groupadd: Permission denied.\n");
            return Ok(ExitStatus::FAILURE);
        }
        let Some(group_name) = context.argv.get(1) else {
            let _ = context.stderr.write(b"groupadd: missing group name\n");
            return Ok(ExitStatus::FAILURE);
        };
        if context.os.groups().by_name(group_name).is_some() {
            let _ = context
                .stderr
                .write(format!("groupadd: group '{group_name}' already exists\n").as_bytes());
            return Ok(ExitStatus::FAILURE);
        }
        let gid = crate::unix::group::GroupId::new(context.os.groups().next_gid());
        let group = crate::unix::group::UnixGroup::new(group_name, gid, []);
        context.os.groups().add(group)?;
        Ok(ExitStatus::SUCCESS)
    }
}

/// The `groupdel` command: removes a group.
pub struct GroupDel;

impl Command for GroupDel {
    fn name(&self) -> &'static str {
        "groupdel"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if !context.credentials.is_root() {
            let _ = context.stderr.write(b"groupdel: Permission denied.\n");
            return Ok(ExitStatus::FAILURE);
        }
        let Some(group_name) = context.argv.get(1) else {
            let _ = context.stderr.write(b"groupdel: missing group name\n");
            return Ok(ExitStatus::FAILURE);
        };
        if !context.os.groups().delete(group_name) {
            let _ = context
                .stderr
                .write(format!("groupdel: group '{group_name}' does not exist\n").as_bytes());
            return Ok(ExitStatus::FAILURE);
        }
        Ok(ExitStatus::SUCCESS)
    }
}
