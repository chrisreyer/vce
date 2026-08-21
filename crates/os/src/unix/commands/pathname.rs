//! The `basename` and `dirname` commands.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Prints the final component of a path.
pub struct Basename;

impl Command for Basename {
    fn name(&self) -> &'static str {
        "basename"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut suffix: Option<String> = None;
        let mut start = 1usize;
        if context.argv.get(1).is_some_and(|argument| argument == "-s") {
            suffix = context.argv.get(2).cloned();
            start = 3;
        }
        let Some(path) = context.argv.get(start) else {
            let _ = context.stderr.write(b"basename: missing operand\n");
            return Ok(ExitStatus::USAGE);
        };
        let trimmed = path.trim_end_matches('/');
        let base = trimmed.rsplit('/').next().unwrap_or("");
        let mut base = base.to_owned();
        if let Some(suffix) = suffix
            && let Some(stripped) = base.strip_suffix(suffix.as_str())
        {
            base = stripped.to_owned();
        } else if let Some(suffix) = context.argv.get(start + 1)
            && let Some(stripped) = base.strip_suffix(suffix.as_str())
        {
            base = stripped.to_owned();
        }
        let _ = context.stdout.write(format!("{base}\n").as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}

/// Prints the directory part of a path.
pub struct Dirname;

impl Command for Dirname {
    fn name(&self) -> &'static str {
        "dirname"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let Some(path) = context.argv.get(1) else {
            let _ = context.stderr.write(b"dirname: missing operand\n");
            return Ok(ExitStatus::USAGE);
        };
        let trimmed = path.trim_end_matches('/');
        let dir = match trimmed.rsplit_once('/') {
            Some((head, _)) if !head.is_empty() => head.to_owned(),
            Some((_, _)) => "/".to_owned(),
            None => ".".to_owned(),
        };
        let _ = context.stdout.write(format!("{dir}\n").as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}
