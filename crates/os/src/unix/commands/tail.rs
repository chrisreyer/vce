//! The `tail` command.
//!
//! Prints the last lines of files or standard input, like the BSD tool:
//! `-n` with attached or separate counts, the GNU-style `-NUM` shorthand,
//! and `==> file <==` headers when several files are named.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Prints the last lines of files or standard input.
pub struct Tail;

impl Command for Tail {
    fn name(&self) -> &'static str {
        "tail"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut lines = 10usize;
        let mut files: Vec<String> = Vec::new();
        let mut index = 1usize;
        while index < context.argv.len() {
            let argument = &context.argv[index];
            if argument == "-n" {
                index += 1;
                let count = context
                    .argv
                    .get(index)
                    .ok_or_else(|| OsError::MissingArgument {
                        command: "tail".to_owned(),
                        index,
                    })?;
                lines = count
                    .parse::<usize>()
                    .map_err(|_| OsError::InvalidPathArgument(count.clone()))?;
            } else if argument.starts_with("-n") && argument.len() > 2 {
                lines = argument[2..]
                    .parse::<usize>()
                    .map_err(|_| OsError::InvalidPathArgument(argument.clone()))?;
            } else if argument.len() > 1
                && argument.starts_with('-')
                && argument[1..].chars().all(|ch| ch.is_ascii_digit())
            {
                // The BSD `-NUM` shorthand for `-n NUM`.
                lines = argument[1..]
                    .parse::<usize>()
                    .map_err(|_| OsError::InvalidPathArgument(argument.clone()))?;
            } else if argument.starts_with('-') {
                let _ = context.stderr.write(
                    format!(
                        "tail: illegal option -- {}\n",
                        argument.strip_prefix('-').unwrap_or(argument)
                    )
                    .as_bytes(),
                );
                let _ = context.stderr.write(b"usage: tail [-n lines] [file ...]\n");
                return Ok(ExitStatus::USAGE);
            } else {
                files.push(argument.clone());
            }
            index += 1;
        }

        if files.is_empty() {
            let mut content = Vec::new();
            let _ = context.stdin.read_to_end(&mut content);
            let _ = context.stdout.write(select(&content, lines).as_bytes());
            return Ok(ExitStatus::SUCCESS);
        }

        let multiple = files.len() > 1;
        let mut exit_status = ExitStatus::SUCCESS;
        for file in &files {
            if multiple {
                let _ = context.stdout.write(format!("==> {file} <==\n").as_bytes());
            }
            let path = context.resolve_path(file)?;
            let object = match context
                .os
                .engine()
                .lookup(Some(context.credentials.actor()), &path)
            {
                Ok(object) => object,
                Err(error) => {
                    let _ = context
                        .stderr
                        .write(format!("tail: {file}: {error}\n").as_bytes());
                    exit_status = ExitStatus::FAILURE;
                    continue;
                }
            };
            let Some(bytes) = context
                .os
                .engine()
                .read(Some(context.credentials.actor()), object)?
            else {
                continue;
            };
            let _ = context.stdout.write(select(&bytes, lines).as_bytes());
        }
        Ok(exit_status)
    }
}

/// Selects the last `limit` lines of `content`.
fn select(content: &[u8], limit: usize) -> String {
    let all: Vec<String> = String::from_utf8_lossy(content)
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    all.iter()
        .rev()
        .take(limit)
        .rev()
        .map(|line| format!("{line}\n"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_takes_last_lines() {
        let content = b"a\nb\nc\nd\n";
        assert_eq!(select(content, 2), "c\nd\n");
        assert_eq!(select(content, 10), "a\nb\nc\nd\n");
    }
}
