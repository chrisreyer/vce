//! The `who` and `last` commands: readers of the login-record files
//! (the files in [`crate::unix::login_records`] are the only
//! record — these are views).

use crate::OsError;
use crate::datetime;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The `who` command: successful logins, oldest first.
pub struct Who;

impl Command for Who {
    fn name(&self) -> &'static str {
        "who"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let entries = context.os.login_entries();
        for entry in entries {
            let when = datetime::format_timestamp(entry.time, "%Y-%m-%d %H:%M");
            let _ = context.stdout.write(
                format!(
                    "{:<16} {:<10} {}\n",
                    entry.user,
                    crate::unix::login_records::CONSOLE,
                    when
                )
                .as_bytes(),
            );
        }
        Ok(ExitStatus::SUCCESS)
    }
}

/// The `last` command: successful logins, newest first, like real `last`
/// reading `wtmp`.
pub struct Last;

impl Command for Last {
    fn name(&self) -> &'static str {
        "last"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut entries = context.os.login_entries();
        entries.reverse();
        for entry in entries {
            let when = datetime::format_timestamp(entry.time, "%a %b %d %H:%M");
            let _ = context.stdout.write(
                format!(
                    "{:<16} {:<10} {}  still logged in\n",
                    entry.user,
                    crate::unix::login_records::CONSOLE,
                    when
                )
                .as_bytes(),
            );
        }
        // Real `last` ends with its own footer line naming the file.
        let _ = context.stdout.write(
            format!(
                "began {}",
                datetime::format_timestamp(context.os.boot_time(), "%a %b %d %H:%M")
            )
            .as_bytes(),
        );
        let _ = context.stdout.write(b"\n");
        Ok(ExitStatus::SUCCESS)
    }
}
