//! The `cat` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Concatenates files to standard output (spec §20).
///
/// Each path argument is resolved against the working directory. When no
/// path is given, standard input is copied to standard output. Missing files
/// are reported on stderr and cause a failure exit status, but remaining
/// files are still processed.
pub struct Cat;

impl Command for Cat {
    fn name(&self) -> &'static str {
        "cat"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if context.argv.len() == 1 {
            // No arguments: copy stdin to stdout.
            let mut buffer = [0u8; 4096];
            loop {
                let read = context
                    .stdin
                    .read(&mut buffer)
                    .map_err(|error| OsError::InvalidPathArgument(error.to_string()))?;
                if read == 0 {
                    break;
                }
                context
                    .stdout
                    .write(&buffer[..read])
                    .map_err(|error| OsError::InvalidPathArgument(error.to_string()))?;
            }
            return Ok(ExitStatus::SUCCESS);
        }

        let mut exit_status = ExitStatus::SUCCESS;
        for path_str in context.argv.iter().skip(1) {
            let path = context.resolve_path(path_str)?;
            let object = match context
                .os
                .engine()
                .lookup(Some(context.credentials.actor()), &path)
            {
                Ok(object) => object,
                Err(error) => {
                    let message = format!("cat: {path_str}: {error}\n");
                    let _ = context.stderr.write(message.as_bytes());
                    exit_status = ExitStatus::FAILURE;
                    continue;
                }
            };

            let content = match context
                .os
                .engine()
                .read(Some(context.credentials.actor()), object)
            {
                Ok(content) => content,
                Err(error) => {
                    let message = format!("cat: {path_str}: {error}\n");
                    let _ = context.stderr.write(message.as_bytes());
                    exit_status = ExitStatus::FAILURE;
                    continue;
                }
            };

            if let Some(bytes) = content {
                let _ = context.stdout.write(&bytes);
            }
        }

        Ok(exit_status)
    }
}
