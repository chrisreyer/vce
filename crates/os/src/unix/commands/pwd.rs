//! The `pwd` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Prints the working directory.
pub struct Pwd;

impl Command for Pwd {
    fn name(&self) -> &'static str {
        "pwd"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let line = format!("{}\n", context.cwd);
        let _ = context.stdout.write(line.as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}
