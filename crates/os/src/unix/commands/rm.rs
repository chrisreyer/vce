//! The `rm` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Removes files and directories.
pub struct Rm;

impl Command for Rm {
    fn name(&self) -> &'static str {
        "rm"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut recursive = false;
        let mut force = false;
        let mut operands: Vec<String> = Vec::new();

        for argument in context.argv.iter().skip(1) {
            if argument == "-r" || argument == "-R" || argument == "--recursive" {
                recursive = true;
            } else if argument == "-f" || argument == "--force" {
                force = true;
            } else if argument == "-rf" || argument == "-fr" {
                recursive = true;
                force = true;
            } else if argument.starts_with('-') {
                // Handle combined flags like -rf.
                let mut unknown = false;
                for ch in argument.chars().skip(1) {
                    match ch {
                        'r' | 'R' => recursive = true,
                        'f' => force = true,
                        _ => unknown = true,
                    }
                }
                if unknown {
                    let message = format!("rm: invalid option -- {argument}\n");
                    let _ = context.stderr.write(message.as_bytes());
                    let _ = context.stderr.write(
                        b"usage: rm [-f | -i] [-dIPRrvWx] file ...\n       unlink [--] file\n",
                    );
                    return Ok(ExitStatus::USAGE);
                }
            } else {
                operands.push(argument.clone());
            }
        }

        if operands.is_empty() {
            if force {
                return Ok(ExitStatus::SUCCESS);
            }
            let _ = context.stderr.write(b"rm: missing operand\n");
            return Ok(ExitStatus::FAILURE);
        }

        let mut exit_status = ExitStatus::SUCCESS;

        for path_str in operands {
            let path = context.resolve_path(&path_str)?;
            let object = match context
                .os
                .engine()
                .lookup(Some(context.credentials.actor()), &path)
            {
                Ok(object) => object,
                Err(error) => {
                    if !force {
                        let _ = context
                            .stderr
                            .write(format!("rm: cannot remove '{path_str}': {error}\n").as_bytes());
                        exit_status = ExitStatus::FAILURE;
                    }
                    continue;
                }
            };

            let is_directory = context
                .os
                .engine()
                .children(Some(context.credentials.actor()), object)
                .is_ok();

            if is_directory && !recursive {
                let _ = context
                    .stderr
                    .write(format!("rm: cannot remove '{path_str}': Is a directory\n").as_bytes());
                exit_status = ExitStatus::FAILURE;
                continue;
            }

            if let Err(error) = context
                .os
                .engine()
                .delete(Some(context.credentials.actor()), object)
            {
                let _ = context
                    .stderr
                    .write(format!("rm: cannot remove '{path_str}': {error}\n").as_bytes());
                exit_status = ExitStatus::FAILURE;
            }
        }

        Ok(exit_status)
    }
}
