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
        // Options: -b -e -n -s -t -u -v (BSD); `-n` numbers the output
        // lines, the rest are accepted for compatibility.
        let mut number_lines = false;
        let mut file_args: Vec<String> = Vec::new();
        for argument in context.argv.iter().skip(1) {
            if argument.starts_with('-') && argument.len() > 1 {
                for ch in argument.chars().skip(1) {
                    match ch {
                        'n' => number_lines = true,
                        'b' | 'e' | 's' | 't' | 'u' | 'v' => {}
                        _ => {
                            let _ = context
                                .stderr
                                .write(format!("cat: illegal option -- {ch}\n").as_bytes());
                            let _ = context.stderr.write(b"usage: cat [-belnstuv] [file ...]\n");
                            return Ok(ExitStatus::USAGE);
                        }
                    }
                }
            } else {
                file_args.push(argument.clone());
            }
        }
        if file_args.is_empty() {
            // No arguments: copy stdin to stdout, numbered if asked.
            let mut buffer = [0u8; 4096];
            loop {
                let read = context
                    .stdin
                    .read(&mut buffer)
                    .map_err(|error| OsError::InvalidPathArgument(error.to_string()))?;
                if read == 0 {
                    break;
                }
                let bytes = &buffer[..read];
                if number_lines {
                    let text = String::from_utf8_lossy(bytes);
                    let mut number = 1;
                    for line in text.split_inclusive('\n') {
                        if line.trim_end() == "\n" || line.trim_end().is_empty() {
                            let _ = context.stdout.write(line.as_bytes());
                        } else {
                            let _ = context
                                .stdout
                                .write(format!("{number:6}\t{line}").as_bytes());
                            number += 1;
                        }
                    }
                } else {
                    context
                        .stdout
                        .write(bytes)
                        .map_err(|error| OsError::InvalidPathArgument(error.to_string()))?;
                }
            }
            return Ok(ExitStatus::SUCCESS);
        }

        let mut exit_status = ExitStatus::SUCCESS;
        for path_str in &file_args {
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
