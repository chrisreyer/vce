//! The `sysadminctl` command (macOS): system administration control.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// System administration control.
pub struct Sysadminctl;

impl Command for Sysadminctl {
    fn name(&self) -> &'static str {
        "sysadminctl"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if context.argv.get(1).is_some_and(|flag| flag == "-listUsers") {
            for user in context.os.users().users() {
                let _ = context
                    .stdout
                    .write(format!("{}\n", user.name()).as_bytes());
            }
            return Ok(ExitStatus::SUCCESS);
        }
        let _ = context.stderr.write(
            b"Usage: sysadminctl -resetPasswordFor <local user> [-adminUser <local admin>] [-adminPassword <admin password>]\n       sysadminctl -deleteUser <user> [-adminUser <admin>] [-adminPassword <password>] [-secure]\n       sysadminctl -listUsers\n       sysadminctl -guestAccount <on | off>\n       sysadminctl -setPasswordAlgorithm <PBKDF2 | SMB-PBKDF2 | SALTED-SHA512-PBKDF2> [-adminUser <admin>] [-adminPassword <password>]\n",
        );
        Ok(ExitStatus::FAILURE)
    }
}
