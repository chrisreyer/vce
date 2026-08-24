//! The `usermod` command (Linux).

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Modifies a user account.
///
/// Supports appending supplementary group memberships in the real forms —
/// `usermod -a -G g1,g2 user` and `usermod -aG g1,g2 user` — recorded in the
/// group database and reflected in `/etc/group`.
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
        // Options may combine (`-aG`) and appear before or after the group
        // list, as on a real system; clusters are parsed one flag letter at
        // a time, with `-G`'s value either glued (`-aGg1,g2`) or following
        // (`-aG g1,g2`). `-a` appends; without it the group set would be
        // replaced, which this model does not support.
        let mut append = false;
        let mut groups: Option<&str> = None;
        let mut operands: Vec<&str> = Vec::new();
        let mut arguments = context.argv.iter().skip(1);
        while let Some(argument) = arguments.next() {
            let argument = argument.as_str();
            match argument {
                "-a" => append = true,
                "-G" | "--groups" => groups = arguments.next().map(String::as_str),
                _ if argument.starts_with("--") => {
                    let _ = context
                        .stderr
                        .write(format!("usermod: unrecognized option '{argument}'\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                }
                _ if argument.starts_with('-') && argument.len() > 1 => {
                    for (index, flag) in argument.char_indices().skip(1) {
                        match flag {
                            'a' => append = true,
                            'G' => {
                                // The value is the rest of this token, or
                                // the next token when nothing follows.
                                let after = index + flag.len_utf8();
                                groups = if after < argument.len() {
                                    Some(&argument[after..])
                                } else {
                                    arguments.next().map(String::as_str)
                                };
                                break;
                            }
                            unsupported => {
                                let _ = context.stderr.write(
                                    format!("usermod: unsupported option '-{unsupported}'\n")
                                        .as_bytes(),
                                );
                                return Ok(ExitStatus::FAILURE);
                            }
                        }
                    }
                }
                other => operands.push(other),
            }
        }
        let (Some(groups), Some(username), true) = (
            groups,
            operands.first().copied(),
            append && operands.len() == 1,
        ) else {
            let _ = context
                .stderr
                .write(b"usermod: usage: usermod [-a] -G g1,g2 user\n");
            return Ok(ExitStatus::FAILURE);
        };

        let username = username.to_owned();
        let user = context
            .os
            .users()
            .by_name(&username)
            .ok_or_else(|| OsError::UnknownUser(username.clone()))?;
        let mut exit_status = ExitStatus::SUCCESS;

        for group_name in groups.split(',') {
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
