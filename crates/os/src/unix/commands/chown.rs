//! The `chown` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::group::GroupId;
use crate::unix::user::UserId;

/// Changes file owner and group.
pub struct Chown;

impl Command for Chown {
    fn name(&self) -> &'static str {
        "chown"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if context.argv.len() < 3 {
            let _ = context.stderr.write(b"chown: missing operand\n");
            return Ok(ExitStatus::FAILURE);
        }

        let owner_spec = context.argv[1].clone();
        let (user_part, group_part) = parse_owner_spec(&owner_spec);

        let user = if let Some(user_str) = user_part {
            let user = resolve_user(context, &user_str)?;
            Some(user)
        } else {
            None
        };
        let group = if let Some(group_str) = group_part {
            let group = resolve_group(context, &group_str)?;
            Some(group)
        } else {
            None
        };

        let mut exit_status = ExitStatus::SUCCESS;
        for path_str in context.argv.iter().skip(2) {
            let path = context.resolve_path(path_str)?;
            let object = match context
                .os
                .engine()
                .lookup(Some(context.credentials.actor()), &path)
            {
                Ok(object) => object,
                Err(error) => {
                    let _ = context
                        .stderr
                        .write(format!("chown: cannot access '{path_str}': {error}\n").as_bytes());
                    exit_status = ExitStatus::FAILURE;
                    continue;
                }
            };

            if let Err(error) = context.os.chown(context.credentials, object, user, group) {
                let _ = context.stderr.write(
                    format!("chown: changing ownership of '{path_str}': {error}\n").as_bytes(),
                );
                exit_status = ExitStatus::FAILURE;
            }
        }

        Ok(exit_status)
    }
}

fn parse_owner_spec(spec: &str) -> (Option<String>, Option<String>) {
    if let Some((user, group)) = spec.split_once(':') {
        let user = if user.is_empty() {
            None
        } else {
            Some(user.to_owned())
        };
        let group = if group.is_empty() {
            None
        } else {
            Some(group.to_owned())
        };
        (user, group)
    } else if let Some((user, group)) = spec.split_once('.') {
        let user = if user.is_empty() {
            None
        } else {
            Some(user.to_owned())
        };
        let group = if group.is_empty() {
            None
        } else {
            Some(group.to_owned())
        };
        (user, group)
    } else {
        (Some(spec.to_owned()), None)
    }
}

fn resolve_user(
    context: &mut CommandContext<'_, '_, '_, '_>,
    spec: &str,
) -> Result<UserId, OsError> {
    if let Ok(uid) = spec.parse::<u32>() {
        let uid = UserId::new(uid);
        context
            .os
            .users()
            .get(uid)
            .ok_or(OsError::UnknownUserId(uid.get()))?;
        return Ok(uid);
    }
    let user = context
        .os
        .users()
        .by_name(spec)
        .ok_or_else(|| OsError::UnknownUser(spec.to_owned()))?;
    Ok(user.uid())
}

fn resolve_group(
    context: &mut CommandContext<'_, '_, '_, '_>,
    spec: &str,
) -> Result<GroupId, OsError> {
    if let Ok(gid) = spec.parse::<u32>() {
        let gid = GroupId::new(gid);
        context
            .os
            .groups()
            .get(gid)
            .ok_or(OsError::UnknownGroupId(gid.get()))?;
        return Ok(gid);
    }
    let group = context
        .os
        .groups()
        .by_name(spec)
        .ok_or_else(|| OsError::UnknownGroup(spec.to_owned()))?;
    Ok(group.gid())
}
