//! The `usermod` command (Linux).

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Modifies a user account.
///
/// Supports appending supplementary group memberships
/// (`usermod -a -G g1,g2 user`), which is recorded in the group database and
/// reflected in `/etc/group`.
pub struct UserMod;

impl Command for UserMod {
    fn name(&self) -> &'static str {
        "usermod"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if !context.credentials.is_root() {
            let _ = context
                .stderr
                .write(b"usermod: only root may modify a user\n");
            return Ok(ExitStatus::FAILURE);
        }
        if context.argv.len() < 5 || context.argv[1] != "-a" || context.argv[2] != "-G" {
            let _ = context
                .stderr
                .write(b"usermod: usage: usermod -a -G g1,g2 user\n");
            return Ok(ExitStatus::FAILURE);
        }

        let username = context.argv.last().expect("length checked above").clone();
        let user = context
            .os
            .users()
            .by_name(&username)
            .ok_or_else(|| OsError::UnknownUser(username.clone()))?;
        let mut exit_status = ExitStatus::SUCCESS;

        for group_name in context.argv[3].split(',') {
            let group_name = group_name.trim();
            if group_name.is_empty() {
                continue;
            }
            let group = match context.os.groups().by_name(group_name) {
                Some(group) => group,
                None => {
                    let _ = context.stderr.write(
                        format!("usermod: group '{group_name}' does not exist\n").as_bytes(),
                    );
                    exit_status = ExitStatus::FAILURE;
                    continue;
                }
            };
            context.os.groups().add_member(group.gid(), user.uid())?;
            let _ = context
                .stdout
                .write(format!("usermod: added {username} to group {group_name}\n").as_bytes());
        }

        // Re-render /etc files to reflect the new membership.
        crate::unix::bootstrap::rerender_etc(context.os)?;
        Ok(exit_status)
    }
}
