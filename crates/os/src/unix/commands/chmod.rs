//! The `chmod` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::mode::FileMode;

/// Changes file modes.
pub struct Chmod;

impl Command for Chmod {
    fn name(&self) -> &'static str {
        "chmod"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if context.argv.len() < 3 {
            let _ = context.stderr.write(b"chmod: missing operand\n");
            return Ok(ExitStatus::FAILURE);
        }

        let mode_str = context.argv[1].clone();
        let mode = FileMode::from_octal(&mode_str).map_err(|_| {
            let _ = context
                .stderr
                .write(format!("chmod: invalid mode '{mode_str}'\n").as_bytes());
            OsError::InvalidMode(mode_str.clone())
        })?;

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
                        .write(format!("chmod: cannot access '{path_str}': {error}\n").as_bytes());
                    exit_status = ExitStatus::FAILURE;
                    continue;
                }
            };

            if let Err(error) = context.os.chmod(context.credentials, object, mode) {
                let _ = context.stderr.write(
                    format!("chmod: changing permissions of '{path_str}': {error}\n").as_bytes(),
                );
                exit_status = ExitStatus::FAILURE;
            }
        }

        Ok(exit_status)
    }
}
