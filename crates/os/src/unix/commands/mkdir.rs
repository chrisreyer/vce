//! The `mkdir` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::mode::FileMode;

use engine::Name;

/// Creates directories (spec §20).
///
/// Supports `-p` (parents) which creates missing parents as needed. Without
/// `-p`, a missing parent is an error.
pub struct Mkdir;

impl Command for Mkdir {
    fn name(&self) -> &'static str {
        "mkdir"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut parents = false;
        let mut paths: Vec<String> = Vec::new();

        for argument in context.argv.iter().skip(1) {
            if argument == "-p" {
                parents = true;
            } else if let Some(stripped) = argument.strip_prefix('-') {
                let message = format!("mkdir: invalid option -- {}\n", stripped);
                let _ = context.stderr.write(message.as_bytes());
                let _ = context
                    .stderr
                    .write(b"usage: mkdir [-pv] [-m mode] directory_name ...\n");
                return Ok(ExitStatus::USAGE);
            } else {
                paths.push(argument.clone());
            }
        }

        if paths.is_empty() {
            let _ = context.stderr.write(b"mkdir: missing operand\n");
            return Ok(ExitStatus::FAILURE);
        }

        let mut exit_status = ExitStatus::SUCCESS;

        for path_str in paths {
            let path = context.resolve_path(&path_str)?;
            if parents {
                if let Err(error) = ensure_parents(context, &path) {
                    let message = format!("mkdir: cannot create directory '{path_str}': {error}\n");
                    let _ = context.stderr.write(message.as_bytes());
                    exit_status = ExitStatus::FAILURE;
                }
            } else {
                let Some(parent_path) = path.parent() else {
                    let _ = context
                        .stderr
                        .write(b"mkdir: cannot create directory '/': File exists\n");
                    exit_status = ExitStatus::FAILURE;
                    continue;
                };
                let name_str = path.name().expect("non-root path has name");
                let name = match Name::new(name_str) {
                    Ok(name) => name,
                    Err(error) => {
                        let message =
                            format!("mkdir: cannot create directory '{path_str}': {error}\n");
                        let _ = context.stderr.write(message.as_bytes());
                        exit_status = ExitStatus::FAILURE;
                        continue;
                    }
                };
                let parent = match context
                    .os
                    .engine()
                    .lookup(Some(context.credentials.actor()), &parent_path)
                {
                    Ok(parent) => parent,
                    Err(error) => {
                        let message =
                            format!("mkdir: cannot create directory '{path_str}': {error}\n");
                        let _ = context.stderr.write(message.as_bytes());
                        exit_status = ExitStatus::FAILURE;
                        continue;
                    }
                };
                if let Err(error) = context.os.create_directory(
                    context.credentials,
                    parent,
                    name,
                    FileMode::DIR_755,
                ) {
                    let message = format!("mkdir: cannot create directory '{path_str}': {error}\n");
                    let _ = context.stderr.write(message.as_bytes());
                    exit_status = ExitStatus::FAILURE;
                }
            }
        }

        Ok(exit_status)
    }
}

/// Ensures the directory chain for `path` exists (mkdir -p semantics).
fn ensure_parents(
    context: &mut CommandContext<'_, '_, '_, '_>,
    path: &engine::VirtualPath,
) -> Result<(), OsError> {
    if path.is_root() {
        return Ok(());
    }

    // Check if it already exists.
    if context
        .os
        .engine()
        .lookup(Some(context.credentials.actor()), path)
        .is_ok()
    {
        return Ok(());
    }

    let parent_path = path.parent().expect("non-root has parent");
    ensure_parents(context, &parent_path)?;

    let name_str = path.name().expect("non-root has name").to_owned();
    let name = Name::new(&name_str)?;
    let parent = context
        .os
        .engine()
        .lookup(Some(context.credentials.actor()), &parent_path)?;
    context
        .os
        .create_directory(context.credentials, parent, name, FileMode::DIR_755)?;
    Ok(())
}
