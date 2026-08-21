//! The `uniq` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Filters adjacent duplicate lines.
pub struct Uniq;

impl Command for Uniq {
    fn name(&self) -> &'static str {
        "uniq"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut count = false;
        let mut files: Vec<String> = Vec::new();
        for argument in context.argv.iter().skip(1) {
            match argument.as_str() {
                "-c" => count = true,
                _ if argument.starts_with('-') => {
                    let _ = context
                        .stderr
                        .write(format!("uniq: invalid option -- {argument}\n").as_bytes());
                    let _ = context.stderr.write(
                            b"usage: uniq [-cdiu] [-D[septype]] [-f fields] [-s chars] [input [output]]\n",
                        );
                    return Ok(ExitStatus::USAGE);
                }
                _ => files.push(argument.clone()),
            }
        }

        let mut content = Vec::new();
        if files.is_empty() {
            let _ = context.stdin.read_to_end(&mut content);
        } else {
            for file in &files {
                let path = context.resolve_path(file)?;
                if let Ok(object) = context
                    .os
                    .engine()
                    .lookup(Some(context.credentials.actor()), &path)
                    && let Some(bytes) = context
                        .os
                        .engine()
                        .read(Some(context.credentials.actor()), object)?
                {
                    if !content.is_empty() {
                        content.push(b'\n');
                    }
                    content.extend(bytes);
                }
            }
        }

        let mut previous: Option<String> = None;
        let mut run = 0usize;
        for line in String::from_utf8_lossy(&content).lines() {
            if previous.as_deref() == Some(line) {
                run += 1;
            } else {
                if let Some(prev) = previous.take() {
                    if count {
                        let _ = context
                            .stdout
                            .write(format!("{run:>4} {prev}\n").as_bytes());
                    } else {
                        let _ = context.stdout.write(format!("{prev}\n").as_bytes());
                    }
                }
                previous = Some(line.to_owned());
                run = 1;
            }
        }
        if let Some(prev) = previous {
            if count {
                let _ = context
                    .stdout
                    .write(format!("{run:>4} {prev}\n").as_bytes());
            } else {
                let _ = context.stdout.write(format!("{prev}\n").as_bytes());
            }
        }
        Ok(ExitStatus::SUCCESS)
    }
}
