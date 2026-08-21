//! The `echo` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Writes arguments to standard output.
pub struct Echo;

impl Command for Echo {
    fn name(&self) -> &'static str {
        "echo"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut no_newline = false;
        let mut start = 1;

        if context.argv.get(1).is_some_and(|argument| argument == "-n") {
            no_newline = true;
            start = 2;
        }

        let output = context.argv[start..].join(" ");
        let _ = context.stdout.write(output.as_bytes());
        if !no_newline {
            let _ = context.stdout.write(b"\n");
        }
        Ok(ExitStatus::SUCCESS)
    }
}
