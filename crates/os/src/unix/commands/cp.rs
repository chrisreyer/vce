//! The `cp` command.

use engine::Name;

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Copies files and directories.
pub struct Cp;

impl Command for Cp {
    fn name(&self) -> &'static str {
        "cp"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut recursive = false;
        let mut operands: Vec<String> = Vec::new();

        for argument in context.argv.iter().skip(1) {
            if argument == "-r" || argument == "-R" || argument == "--recursive" {
                recursive = true;
            } else if let Some(stripped) = argument.strip_prefix('-') {
                let message = format!("cp: invalid option -- {}\n", stripped);
                let _ = context.stderr.write(message.as_bytes());
                let _ = context.stderr.write(b"usage: cp [-R [-H | -L | -P]] [-fi | -n] [-aclpSsvXx] source_file target_file\n       cp [-R [-H | -L | -P]] [-fi | -n] [-aclpSsvXx] source_file ... target_directory\n");
                return Ok(ExitStatus::USAGE);
            } else {
                operands.push(argument.clone());
            }
        }

        if operands.len() < 2 {
            let _ = context.stderr.write(b"cp: missing destination\n");
            return Ok(ExitStatus::FAILURE);
        }

        let destination_str = operands.pop().expect("at least one destination");
        let sources = operands;

        // Resolve destination.
        let destination_path = context.resolve_path(&destination_str)?;
        let destination_lookup = context
            .os
            .engine()
            .lookup(Some(context.credentials.actor()), &destination_path);

        // If multiple sources, destination must be a directory.
        if sources.len() > 1 {
            let directory = match destination_lookup {
                Ok(object) => {
                    if context
                        .os
                        .engine()
                        .children(Some(context.credentials.actor()), object)
                        .is_err()
                    {
                        let _ = context.stderr.write(
                            format!("cp: target '{destination_str}' is not a directory\n")
                                .as_bytes(),
                        );
                        return Ok(ExitStatus::FAILURE);
                    }
                    object
                }
                Err(_) => {
                    let _ = context.stderr.write(
                        format!("cp: target '{destination_str}' is not a directory\n").as_bytes(),
                    );
                    return Ok(ExitStatus::FAILURE);
                }
            };
            let mut exit_status = ExitStatus::SUCCESS;
            for source_str in sources {
                if let Err(error) = copy_one(
                    context,
                    &source_str,
                    &destination_str,
                    directory,
                    recursive,
                    None,
                ) {
                    let _ = context
                        .stderr
                        .write(format!("cp: cannot copy '{source_str}': {error}\n").as_bytes());
                    exit_status = ExitStatus::FAILURE;
                }
            }
            return Ok(exit_status);
        }

        // Single source.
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
                    .write(format!("cp: cannot stat '{source_str}': {error}\n").as_bytes());
                return Ok(ExitStatus::FAILURE);
            }
        };

        let source_is_directory = context
            .os
            .engine()
            .children(Some(context.credentials.actor()), source_object)
            .is_ok();

        if source_is_directory && !recursive {
            let _ = context.stderr.write(
                format!("cp: -r not specified; omitting directory '{source_str}'\n").as_bytes(),
            );
            return Ok(ExitStatus::FAILURE);
        }

        // If destination exists and is a directory, copy into it.
        if let Ok(destination_object) = destination_lookup
            && context
                .os
                .engine()
                .children(Some(context.credentials.actor()), destination_object)
                .is_ok()
        {
            let name = source_path.name().expect("source has name").to_owned();
            return copy_one(
                context,
                source_str,
                &destination_str,
                destination_object,
                recursive,
                Some(name),
            )
            .map(|()| ExitStatus::SUCCESS)
            .or_else(|error| {
                let _ = context.stderr.write(
                    format!("cp: cannot copy '{source_str}' to '{destination_str}': {error}\n")
                        .as_bytes(),
                );
                Ok(ExitStatus::FAILURE)
            });
        }

        // Destination does not exist or is a file: copy with destination name.
        let destination_parent_path = destination_path
            .parent()
            .expect("destination has parent")
            .clone();
        let destination_name_str = destination_path
            .name()
            .expect("destination has name")
            .to_owned();
        let destination_parent = match context
            .os
            .engine()
            .lookup(Some(context.credentials.actor()), &destination_parent_path)
        {
            Ok(parent) => parent,
            Err(error) => {
                let _ = context
                    .stderr
                    .write(format!("cp: cannot create '{destination_str}': {error}\n").as_bytes());
                return Ok(ExitStatus::FAILURE);
            }
        };
        let destination_name = Name::new(&destination_name_str)
            .map_err(|_| OsError::InvalidPathArgument(destination_name_str.clone()))?;

        let new_object = match context.os.engine().copy_object(
            Some(context.credentials.actor()),
            source_object,
            destination_parent,
            destination_name,
        ) {
            Ok(object) => object,
            Err(error) => {
                let _ = context.stderr.write(
                    format!("cp: cannot copy '{source_str}' to '{destination_str}': {error}\n")
                        .as_bytes(),
                );
                return Ok(ExitStatus::FAILURE);
            }
        };
        if let Some(launcher) = context.launcher.as_mut()
            && let Some(binding) = launcher.binding(source_object)
        {
            launcher.register(new_object, binding);
        }

        Ok(ExitStatus::SUCCESS)
    }
}

fn copy_one(
    context: &mut CommandContext<'_, '_, '_, '_>,
    source_str: &str,
    destination_str: &str,
    destination_directory: engine::ObjectId,
    _recursive: bool,
    forced_name: Option<String>,
) -> Result<(), OsError> {
    let source_path = context.resolve_path(source_str)?;
    let source_object = context
        .os
        .engine()
        .lookup(Some(context.credentials.actor()), &source_path)?;
    let name_str =
        forced_name.unwrap_or_else(|| source_path.name().expect("source has name").to_owned());
    let name = Name::new(&name_str)?;
    let new_object = context.os.engine().copy_object(
        Some(context.credentials.actor()),
        source_object,
        destination_directory,
        name,
    )?;
    // Preserve executable behavior for the copy (spec §22).
    if let Some(launcher) = context.launcher.as_mut()
        && let Some(binding) = launcher.binding(source_object)
    {
        launcher.register(new_object, binding);
    }
    let _ = destination_str;
    Ok(())
}
