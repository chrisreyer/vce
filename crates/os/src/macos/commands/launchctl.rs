//! The `launchctl` command (macOS): the launchd control tool.
//!
//! The virtual system models no launchd jobs, so `launchctl list` reports
//! the real empty job table.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The `launchctl` command.
pub struct Launchctl;

impl Command for Launchctl {
    fn name(&self) -> &'static str {
        "launchctl"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        match context.argv.get(1).map(String::as_str) {
            Some("list") => {
                let _ = context.stdout.write(b"PID\tStatus\tLabel\n");
                Ok(ExitStatus::SUCCESS)
            }
            _ => {
                let _ = context.stderr.write(b"launchctl: usage: launchctl list\n");
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}
