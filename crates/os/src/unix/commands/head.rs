//! The `head` command.
//!
//! Prints the first lines or bytes of files or standard input, like the BSD
//! tool: `-n`/`-c` with attached or separate counts, the GNU-style `-NUM`
//! shorthand, `==> file <==` headers when several files are named, and
//! multi-file totals.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Prints the first lines of files or standard input.
pub struct Head;

impl Command for Head {
    fn name(&self) -> &'static str {
        "head"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut lines: Option<usize> = None;
        let mut bytes: Option<usize> = None;
        let mut files: Vec<String> = Vec::new();
        let mut index = 1usize;
        while index < context.argv.len() {
            let argument = &context.argv[index];
            match argument.as_str() {
                "-n" | "-c" => {
                    let mode = if argument == "-n" {
                        Mode::Lines
                    } else {
                        Mode::Bytes
                    };
                    index += 1;
                    let count =
                        context
                            .argv
                            .get(index)
                            .ok_or_else(|| OsError::MissingArgument {
                                command: "head".to_owned(),
                                index,
                            })?;
                    set_count(mode, count, &mut lines, &mut bytes)?;
                }
                _ if argument.starts_with("-n") && argument.len() > 2 => {
                    set_count(Mode::Lines, &argument[2..], &mut lines, &mut bytes)?;
                }
                _ if argument.starts_with("-c") && argument.len() > 2 => {
                    set_count(Mode::Bytes, &argument[2..], &mut lines, &mut bytes)?;
                }
                _ if argument.len() > 1
                    && argument.starts_with('-')
                    && argument[1..].chars().all(|ch| ch.is_ascii_digit()) =>
                {
                    // The BSD `-NUM` shorthand for `-n NUM`.
                    let count = argument[1..]
                        .parse::<usize>()
                        .map_err(|_| OsError::InvalidPathArgument(argument.clone()))?;
                    lines = Some(count);
                }
                _ if argument.starts_with('-') => {
                    let _ = context.stderr.write(
                        format!(
                            "head: illegal option -- {}\n",
                            argument.strip_prefix('-').unwrap_or(argument)
                        )
                        .as_bytes(),
                    );
                    let _ = context
                        .stderr
                        .write(b"usage: head [-n lines | -c bytes] [file ...]\n");
                    return Ok(ExitStatus::USAGE);
                }
                _ => files.push(argument.clone()),
            }
            index += 1;
        }

        if files.is_empty() {
            let mut content = Vec::new();
            let _ = context.stdin.read_to_end(&mut content);
            let _ = context
                .stdout
                .write(select(&content, lines, bytes).as_bytes());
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
                        .write(format!("head: {file}: {error}\n").as_bytes());
                    exit_status = ExitStatus::FAILURE;
                    continue;
                }
            };
            let Some(file_bytes) = context
                .os
                .engine()
                .read(Some(context.credentials.actor()), object)?
            else {
                continue;
            };
            let _ = context
                .stdout
                .write(select(&file_bytes, lines, bytes).as_bytes());
        }
        Ok(exit_status)
    }
}

/// The counting mode of a `-n`/`-c` option.
enum Mode {
    /// Count lines.
    Lines,
    /// Count bytes.
    Bytes,
}

/// Applies a `-n N` or `-c N` count.
fn set_count(
    mode: Mode,
    count: &str,
    lines: &mut Option<usize>,
    bytes: &mut Option<usize>,
) -> Result<(), OsError> {
    let value = count
        .parse::<usize>()
        .map_err(|_| OsError::InvalidPathArgument(count.to_owned()))?;
    match mode {
        Mode::Lines => *lines = Some(value),
        Mode::Bytes => *bytes = Some(value),
    }
    Ok(())
}

/// Selects the head of `content` by line or byte count.
fn select(content: &[u8], lines: Option<usize>, bytes: Option<usize>) -> String {
    if let Some(limit) = bytes {
        let mut out = String::new();
        for byte in content.iter().take(limit) {
            out.push(*byte as char);
        }
        return out;
    }
    let limit = lines.unwrap_or(10);
    String::from_utf8_lossy(content)
        .lines()
        .take(limit)
        .map(|line| format!("{line}\n"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_takes_lines_or_bytes() {
        let content = b"a\nb\nc\nd\n";
        assert_eq!(select(content, Some(2), None), "a\nb\n");
        assert_eq!(select(content, None, Some(3)), "a\nb");
        assert_eq!(select(content, None, None), "a\nb\nc\nd\n");
    }
}
