//! The `mv` command.

use engine::Name;

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Moves or renames files and directories.
pub struct Mv;

impl Command for Mv {
    fn name(&self) -> &'static str {
        "mv"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut operands: Vec<String> = Vec::new();
        let mut interactive = false;
        let mut force = false;
        let mut no_clobber = false;
        let mut verbose = false;
        for argument in context.argv.iter().skip(1) {
            match argument.as_str() {
                "-i" => interactive = true,
                "-f" => force = true,
                "-n" => no_clobber = true,
                "-v" => verbose = true,
                "--" => {}
                other if other.starts_with('-') => {
                    let _ = context.stderr.write(
                        format!(
                            "mv: invalid option -- '{}'\n",
                            other.trim_start_matches('-')
                        )
                        .as_bytes(),
                    );
                    let _ = context
                        .stderr
                        .write(b"usage: mv [-f | -i | -n] [-v] source target\n");
                    return Ok(ExitStatus::FAILURE);
                }
                _ => operands.push(argument.clone()),
            }
        }
        if operands.len() < 2 {
            let _ = context.stderr.write(b"mv: missing destination\n");
            return Ok(ExitStatus::FAILURE);
        }

        let destination_str = operands.last().expect("destination exists").clone();
        let sources = &operands[..operands.len() - 1];

        let destination_path = context.resolve_path(&destination_str)?;
        let destination_lookup = context
            .os
            .engine()
            .lookup(Some(context.credentials.actor()), &destination_path);

        if sources.len() > 1 {
            let directory = match destination_lookup {
                Ok(object)
                    if context
                        .os
                        .engine()
                        .children(Some(context.credentials.actor()), object)
                        .is_ok() =>
                {
                    object
                }
                Ok(_) => {
                    let _ = context.stderr.write(
                        format!("mv: target '{destination_str}' is not a directory\n").as_bytes(),
                    );
                    return Ok(ExitStatus::FAILURE);
                }
                Err(_) => {
                    let _ = context.stderr.write(
                        format!("mv: target '{destination_str}' is not a directory\n").as_bytes(),
                    );
                    return Ok(ExitStatus::FAILURE);
                }
            };
            let mut exit_status = ExitStatus::SUCCESS;
            for source_str in sources {
                if let Err(error) = move_one(context, source_str, directory, None, verbose) {
                    let _ = context
                        .stderr
                        .write(format!("mv: cannot move '{source_str}': {error}\n").as_bytes());
                    exit_status = ExitStatus::FAILURE;
                }
            }
            return Ok(exit_status);
        }

        let source_str = &sources[0];
        let source_path = context.resolve_path(source_str)?;
        let source_object = match context
            .os
            .engine()
            .lookup(Some(context.credentials.actor()), &source_path)
        {
            Ok(object) => object,
            Err(error) => {
                let _ = context
                    .stderr
                    .write(format!("mv: cannot stat '{source_str}': {error}\n").as_bytes());
                return Ok(ExitStatus::FAILURE);
            }
        };

        // If destination is an existing directory, move into it.
        if let Ok(destination_object) = destination_lookup {
            // POSIX: moving a file onto itself succeeds and changes
            // nothing — the destructive replace path must never run.
            if destination_object == source_object {
                return Ok(ExitStatus::SUCCESS);
            }
            if context
                .os
                .engine()
                .children(Some(context.credentials.actor()), destination_object)
                .is_ok()
            {
                return move_one(context, source_str, destination_object, None, verbose)
                    .map(|()| ExitStatus::SUCCESS)
                    .or_else(|error| {
                        let _ = context.stderr.write(
                            format!(
                                "mv: cannot move '{source_str}' to '{destination_str}': {error}\n"
                            )
                            .as_bytes(),
                        );
                        Ok(ExitStatus::FAILURE)
                    });
            }
            // Destination is an existing file: replace it, as `mv` does. A
            // directory cannot replace a file, and a file cannot replace a
            // directory.
            let source_is_directory = context
                .os
                .engine()
                .children(Some(context.credentials.actor()), source_object)
                .is_ok();
            if source_is_directory {
                let _ = context.stderr.write(
                    format!(
                        "mv: cannot overwrite non-directory '{destination_str}' with a directory\n"
                    )
                    .as_bytes(),
                );
                return Ok(ExitStatus::FAILURE);
            }
            if no_clobber && !force {
                let _ = context
                    .stderr
                    .write(format!("mv: not replacing '{destination_str}'\n").as_bytes());
                return Ok(ExitStatus::FAILURE);
            }
            // POSIX: `mv f f` succeeds without changing anything; the
            // destructive delete-then-move path below must never see it.
            if destination_object == source_object {
                return Ok(ExitStatus::SUCCESS);
            }
            if interactive && !force {
                let _ = context
                    .stdout
                    .write(format!("mv: overwrite '{destination_str}'? ").as_bytes());
                let mut answer = String::new();
                let confirmed = match context.stdin.read_line(&mut answer) {
                    Ok(true) => {
                        let answer = answer.trim().to_ascii_lowercase();
                        answer == "y" || answer == "yes"
                    }
                    _ => true,
                };
                if !confirmed {
                    return Ok(ExitStatus::SUCCESS);
                }
            }
            if let Err(error) = context
                .os
                .engine()
                .delete(Some(context.credentials.actor()), destination_object)
            {
                let _ = context.stderr.write(
                    format!("mv: cannot move '{source_str}' to '{destination_str}': {error}\n")
                        .as_bytes(),
                );
                return Ok(ExitStatus::FAILURE);
            }
            let destination_name = destination_path
                .name()
                .expect("destination has name")
                .to_owned();
            let name = Name::new(&destination_name)
                .map_err(|_| OsError::InvalidPathArgument(destination_name.clone()))?;
            let parent_path = destination_path
                .parent()
                .expect("destination has parent")
                .clone();
            let parent = match context
                .os
                .engine()
                .lookup(Some(context.credentials.actor()), &parent_path)
            {
                Ok(parent) => parent,
                Err(error) => {
                    let _ = context.stderr.write(
                        format!("mv: cannot move '{source_str}' to '{destination_str}': {error}\n")
                            .as_bytes(),
                    );
                    return Ok(ExitStatus::FAILURE);
                }
            };
            if let Err(error) = context.os.engine().move_object(
                Some(context.credentials.actor()),
                source_object,
                parent,
                Some(name),
            ) {
                let _ = context.stderr.write(
                    format!("mv: cannot move '{source_str}' to '{destination_str}': {error}\n")
                        .as_bytes(),
                );
                return Ok(ExitStatus::FAILURE);
            }
            if verbose {
                let _ = context
                    .stdout
                    .write(format!("renamed '{source_str}' -> '{destination_str}'\n").as_bytes());
            }
            return Ok(ExitStatus::SUCCESS);
        }

        // Destination does not exist: move with new parent/name.
        let parent_path = destination_path
            .parent()
            .expect("destination has parent")
            .clone();
        let new_name_str = destination_path
            .name()
            .expect("destination has name")
            .to_owned();
        let new_name = Name::new(&new_name_str)
            .map_err(|_| OsError::InvalidPathArgument(new_name_str.clone()))?;
        let parent = match context
            .os
            .engine()
            .lookup(Some(context.credentials.actor()), &parent_path)
        {
            Ok(parent) => parent,
            Err(error) => {
                let _ = context.stderr.write(
                    format!("mv: cannot move '{source_str}' to '{destination_str}': {error}\n")
                        .as_bytes(),
                );
                return Ok(ExitStatus::FAILURE);
            }
        };

        if let Err(error) = context.os.engine().move_object(
            Some(context.credentials.actor()),
            source_object,
            parent,
            Some(new_name),
        ) {
            let _ = context.stderr.write(
                format!("mv: cannot move '{source_str}' to '{destination_str}': {error}\n")
                    .as_bytes(),
            );
            return Ok(ExitStatus::FAILURE);
        }
        if verbose {
            let _ = context
                .stdout
                .write(format!("renamed '{source_str}' -> '{destination_str}'\n").as_bytes());
        }

        Ok(ExitStatus::SUCCESS)
    }
}

fn move_one(
    context: &mut CommandContext<'_, '_, '_, '_>,
    source_str: &str,
    destination_directory: engine::ObjectId,
    new_name: Option<Name>,
    verbose: bool,
) -> Result<(), OsError> {
    let source_path = context.resolve_path(source_str)?;
    let source_object = context
        .os
        .engine()
        .lookup(Some(context.credentials.actor()), &source_path)?;
    let destination_name = new_name
        .as_ref()
        .map(|name| name.to_string())
        .unwrap_or_else(|| {
            source_path
                .name()
                .map(|name| name.to_string())
                .unwrap_or_default()
        });
    context.os.engine().move_object(
        Some(context.credentials.actor()),
        source_object,
        destination_directory,
        new_name,
    )?;
    if verbose {
        let destination_directory_name = context
            .os
            .engine()
            .metadata(Some(context.credentials.actor()), destination_directory)
            .map(|metadata| metadata.name().as_str().to_owned())
            .unwrap_or_default();
        let _ = context.stdout.write(
            format!(
                "renamed '{source_str}' -> '{destination_directory_name}/{destination_name}'\n"
            )
            .as_bytes(),
        );
    }
    Ok(())
}
