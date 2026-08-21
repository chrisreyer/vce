//! The `sort` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Sorts lines of text.
pub struct Sort;

impl Command for Sort {
    fn name(&self) -> &'static str {
        "sort"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut reverse = false;
        let mut numeric = false;
        let mut files: Vec<String> = Vec::new();
        for argument in context.argv.iter().skip(1) {
            match argument.as_str() {
                "-r" => reverse = true,
                "-n" => numeric = true,
                _ if argument.starts_with('-') => {
                    let _ = context
                        .stderr
                        .write(format!("sort: invalid option -- {argument}\n").as_bytes());
                    let _ = context.stderr.write(b"Usage: sort [-bcCdfigMmnrsuz] [-kPOS1[,POS2] ... ] [+POS1 [-POS2]]\n            [-S memsize] [-T tmpdir] [-t separator] [-o outfile] [file ...]\n");
                    return Ok(ExitStatus::USAGE);
                }
                _ => files.push(argument.clone()),
            }
        }

        let mut lines: Vec<String> = Vec::new();
        if files.is_empty() {
            let mut content = Vec::new();
            let _ = context.stdin.read_to_end(&mut content);
            lines.extend(
                String::from_utf8_lossy(&content)
                    .lines()
                    .map(ToOwned::to_owned),
            );
        } else {
            for file in &files {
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
                            .write(format!("sort: {file}: {error}\n").as_bytes());
                        return Ok(ExitStatus::FAILURE);
                    }
                };
                let Some(bytes) = context
                    .os
                    .engine()
                    .read(Some(context.credentials.actor()), object)?
                else {
                    continue;
                };
                lines.extend(
                    String::from_utf8_lossy(&bytes)
                        .lines()
                        .map(ToOwned::to_owned),
                );
            }
        }

        if numeric {
            lines.sort_by(|a, b| {
                let na = a.trim().parse::<f64>().unwrap_or(f64::MIN);
                let nb = b.trim().parse::<f64>().unwrap_or(f64::MIN);
                na.total_cmp(&nb)
            });
        } else {
            lines.sort();
        }
        if reverse {
            lines.reverse();
        }
        for line in lines {
            let _ = context.stdout.write(format!("{line}\n").as_bytes());
        }
        Ok(ExitStatus::SUCCESS)
    }
}
