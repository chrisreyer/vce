//! The `sed` command: stream editing of text files.
//!
//! The common forms real administrators use for configuration hardening:
//! `sed -i 's/old/new/' FILE`, `sed -i 's/old/new/g' FILE`, and
//! `sed -i '/pattern/d' FILE` (line deletion), applied in-place. Reading
//! without `-i` prints the transformed stream.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The `sed` command.
pub struct Sed;

impl Command for Sed {
    fn name(&self) -> &'static str {
        "sed"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let args: Vec<String> = context.argv.iter().skip(1).cloned().collect();
        let mut in_place = false;
        let mut expression: Option<String> = None;
        let mut target: Option<String> = None;
        let mut index = 0;
        while index < args.len() {
            match args[index].as_str() {
                "-i" | "--in-place" => in_place = true,
                "-E" | "-r" => {}
                other if other.starts_with('-') => {
                    let _ = context
                        .stderr
                        .write(format!("sed: invalid option -- '{other}'\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                }
                other if expression.is_none() => expression = Some(other.to_owned()),
                other => target = Some(other.to_owned()),
            }
            index += 1;
        }
        let (Some(expression), Some(target)) = (expression, target) else {
            let _ = context
                .stderr
                .write(b"sed: usage: sed [-i] 's/old/new/[g]' FILE\n");
            return Ok(ExitStatus::FAILURE);
        };
        // Only the two real forms are supported; anything else is the real
        // tool's error rather than a silent misread.
        let Some(command) = parse_command(&expression) else {
            let _ = context
                .stderr
                .write(b"sed: -e expression #1, char 1: unknown command\n");
            return Ok(ExitStatus::FAILURE);
        };
        let path = context.resolve_path(&target)?;
        let object = context
            .os
            .engine()
            .lookup(Some(context.credentials.actor()), &path)?;
        let Some(content) = context
            .os
            .engine()
            .read(Some(context.credentials.actor()), object)?
        else {
            return Ok(ExitStatus::SUCCESS);
        };
        let text = String::from_utf8_lossy(&content);
        let transformed = match command {
            SedCommand::Substitute {
                pattern,
                replacement,
                global,
            } => {
                let replacement = replacement.replace('&', "\\0");
                if global {
                    text.replace(&pattern, &replacement)
                } else {
                    match text.split_once(&pattern) {
                        Some((before, after)) => format!("{before}{replacement}{after}"),
                        None => text.into_owned(),
                    }
                }
            }
            SedCommand::Delete { pattern } => text
                .lines()
                .filter(|line| !line.contains(&pattern))
                .collect::<Vec<_>>()
                .join("\n"),
        };
        if in_place {
            context.os.engine().write(
                Some(context.credentials.actor()),
                object,
                transformed.into_bytes(),
            )?;
        } else {
            let _ = context.stdout.write(transformed.as_bytes());
            if !transformed.ends_with('\n') {
                let _ = context.stdout.write(b"\n");
            }
        }
        Ok(ExitStatus::SUCCESS)
    }
}

/// A parsed `sed` command.
#[derive(Debug, PartialEq, Eq)]
enum SedCommand {
    /// `s/pattern/replacement/[g]`.
    Substitute {
        /// The search pattern.
        pattern: String,
        /// The replacement text.
        replacement: String,
        /// Whether the `g` flag replaces every occurrence.
        global: bool,
    },
    /// `/pattern/d`: delete matching lines.
    Delete {
        /// The pattern lines must match to be deleted.
        pattern: String,
    },
}

/// Parses `s/pattern/replacement/[g]` or `/pattern/d`, tolerating `|` and
/// `#` as delimiters. Escaped delimiters are not supported (an honest
/// subset).
fn parse_command(expression: &str) -> Option<SedCommand> {
    if let Some(rest) = expression.strip_prefix('s') {
        let delimiter = rest.chars().next()?;
        if !matches!(delimiter, '/' | '|' | '#') {
            return None;
        }
        let body = &rest[delimiter.len_utf8()..];
        let mut parts = body.splitn(3, delimiter);
        let pattern = parts.next()?;
        let replacement = parts.next()?;
        let flags = parts.next().unwrap_or("");
        if !flags.chars().all(|flag| flag == 'g') {
            return None;
        }
        return Some(SedCommand::Substitute {
            pattern: pattern.to_owned(),
            replacement: replacement.to_owned(),
            global: flags.contains('g'),
        });
    }
    let (pattern, command) = expression.split_at(1);
    let delimiter = pattern.chars().next()?;
    if !matches!(delimiter, '/' | '|' | '#') {
        return None;
    }
    let command = command.strip_suffix('d')?;
    let body = command.strip_suffix(delimiter)?;
    if body.contains(delimiter) {
        return None;
    }
    Some(SedCommand::Delete {
        pattern: body.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::{SedCommand, parse_command};

    #[test]
    fn parses_substitutions() {
        assert!(matches!(
            parse_command("s/old/new/"),
            Some(SedCommand::Substitute { global: false, .. })
        ));
        assert!(matches!(
            parse_command("s/old/new/g"),
            Some(SedCommand::Substitute { global: true, .. })
        ));
        assert!(matches!(
            parse_command("s|old|new|g"),
            Some(SedCommand::Substitute { global: true, .. })
        ));
        assert!(matches!(
            parse_command("/pattern/d"),
            Some(SedCommand::Delete { .. })
        ));
        assert_eq!(parse_command("old"), None);
        assert_eq!(parse_command("s/old/new/x"), None);
    }
}
