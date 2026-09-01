//! The `getent` command: query the Unix account databases.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Queries databases configured through the OS name-service switch.
pub struct Getent;

impl Command for Getent {
    fn name(&self) -> &'static str {
        "getent"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let Some(database) = context.argv.get(1).map(String::as_str) else {
            let _ = context.stderr.write(b"Usage: getent database [key ...]\n");
            return Ok(ExitStatus::USAGE);
        };
        let keys = &context.argv[2..];
        match database {
            "passwd" => {
                let users = context.os.users().users();
                let mut found = keys.is_empty();
                for user in users {
                    if keys.is_empty()
                        || keys.iter().any(|key| {
                            key == user.name() || key.parse::<u32>().ok() == Some(user.uid().get())
                        })
                    {
                        found = true;
                        let _ = context.stdout.write(
                            format!(
                                "{}:x:{}:{}:{}:{}:{}\n",
                                user.name(),
                                user.uid().get(),
                                user.primary_group().get(),
                                user.gecos(),
                                user.home(),
                                user.shell()
                            )
                            .as_bytes(),
                        );
                    }
                }
                Ok(if found {
                    ExitStatus::SUCCESS
                } else {
                    ExitStatus::new(2)
                })
            }
            "group" => {
                let groups = context.os.groups().groups();
                let users = context.os.users();
                let mut found = keys.is_empty();
                for group in groups {
                    if keys.is_empty()
                        || keys.iter().any(|key| {
                            key == group.name()
                                || key.parse::<u32>().ok() == Some(group.gid().get())
                        })
                    {
                        found = true;
                        let members = group
                            .members()
                            .iter()
                            .filter_map(|uid| users.get(*uid))
                            .map(|user| user.name().to_owned())
                            .collect::<Vec<_>>()
                            .join(",");
                        let _ = context.stdout.write(
                            format!("{}:x:{}:{}\n", group.name(), group.gid().get(), members)
                                .as_bytes(),
                        );
                    }
                }
                Ok(if found {
                    ExitStatus::SUCCESS
                } else {
                    ExitStatus::new(2)
                })
            }
            _ => {
                let _ = context
                    .stderr
                    .write(format!("Unknown database: {database}\n").as_bytes());
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}
