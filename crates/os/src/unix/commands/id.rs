//! The `id` and `groups` commands: identity reporting from the user and
//! group databases.

use crate::unix::group::GroupId;

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The `id` command: uid, gid, and group memberships of a user.
pub struct Id;

impl Command for Id {
    fn name(&self) -> &'static str {
        "id"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let name = match context.argv.get(1) {
            Some(name) => name.clone(),
            None => context.credentials.username().to_owned(),
        };
        let Some(user) = context.os.users().by_name(&name) else {
            let _ = context
                .stderr
                .write(format!("id: '{name}': no such user\n").as_bytes());
            return Ok(ExitStatus::FAILURE);
        };
        let groups = group_names(context, user.uid(), user.primary_group());
        let primary = context.os.groups().get(user.primary_group());
        let primary_label = match &primary {
            Some(group) => format!("{}({})", group.gid().get(), group.name()),
            None => format!("{}", user.primary_group().get()),
        };
        let _ = context.stdout.write(
            format!(
                "uid={}({}) gid={} groups={}\n",
                user.uid().get(),
                user.name(),
                primary_label,
                groups.join(",")
            )
            .as_bytes(),
        );
        Ok(ExitStatus::SUCCESS)
    }
}

/// The `groups` command: the names of a user's groups.
pub struct Groups;

impl Command for Groups {
    fn name(&self) -> &'static str {
        "groups"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let name = match context.argv.get(1) {
            Some(name) => name.clone(),
            None => context.credentials.username().to_owned(),
        };
        let Some(user) = context.os.users().by_name(&name) else {
            let _ = context
                .stderr
                .write(format!("groups: '{name}': no such user\n").as_bytes());
            return Ok(ExitStatus::FAILURE);
        };
        let names = group_names(context, user.uid(), user.primary_group());
        // Real `groups` prints `name : list` for the invoking user and just
        // the list when an operand is given.
        match context.argv.get(1) {
            Some(_) => {
                let _ = context
                    .stdout
                    .write(format!("{}\n", names.join(" ")).as_bytes());
            }
            None => {
                let _ = context
                    .stdout
                    .write(format!("{name} : {}\n", names.join(" ")).as_bytes());
            }
        }
        Ok(ExitStatus::SUCCESS)
    }
}

/// A user's group memberships as names: the primary group plus every
/// supplementary membership recorded by the group database.
fn group_names(
    context: &CommandContext<'_, '_, '_, '_>,
    uid: crate::unix::user::UserId,
    primary: GroupId,
) -> Vec<String> {
    let name = context
        .os
        .users()
        .get(uid)
        .map(|user| user.name().to_owned())
        .unwrap_or_default();
    let mut gids = context.os.groups().memberships_of(&name);
    if !gids.contains(&primary) {
        // The primary group is always reported first, like real id.
        gids.insert(0, primary);
    }
    gids.iter()
        .map(|gid| {
            context
                .os
                .groups()
                .get(*gid)
                .map(|group| group.name().to_owned())
                .unwrap_or_else(|| gid.get().to_string())
        })
        .collect()
}
