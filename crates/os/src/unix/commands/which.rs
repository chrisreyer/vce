//! The `which` command (spec §52).

use engine::Operation;

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Locates executables in `PATH` (spec §52).
///
/// `which` performs the same resolution the shell does: absolute paths are
/// looked up directly, otherwise each `PATH` entry is tried. A candidate
/// only qualifies when it exists *and* the session may execute it (the
/// execute bit, per the OS policy), matching real `which` behavior. A match
/// is printed to stdout; failure to find an executable is reported on
/// stderr and returns a failure status.
pub struct Which;

impl Command for Which {
    fn name(&self) -> &'static str {
        "which"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if context.argv.len() < 2 {
            let _ = context.stderr.write(b"which: missing argument\n");
            return Ok(ExitStatus::FAILURE);
        }

        let mut exit_status = ExitStatus::SUCCESS;

        for name in context.argv.iter().skip(1) {
            let path = if name.contains('/') {
                let resolved = context.resolve_path_name(name)?;
                let executable = context
                    .os
                    .engine()
                    .lookup(Some(context.credentials.actor()), &resolved)
                    .is_ok_and(|object| {
                        context
                            .os
                            .engine()
                            .check(
                                Some(context.credentials.actor()),
                                Operation::Execute,
                                object,
                            )
                            .is_ok()
                    });
                if executable { Some(resolved) } else { None }
            } else {
                let mut found = None;
                for directory in context.environment.path_entries() {
                    let candidate = directory.join(
                        &engine::Name::new(name)
                            .map_err(|_| OsError::InvalidPathArgument(name.clone()))?,
                    );
                    if context
                        .os
                        .engine()
                        .lookup(Some(context.credentials.actor()), &candidate)
                        .is_ok_and(|object| {
                            context
                                .os
                                .engine()
                                .check(
                                    Some(context.credentials.actor()),
                                    Operation::Execute,
                                    object,
                                )
                                .is_ok()
                        })
                    {
                        found = Some(candidate);
                        break;
                    }
                }
                found
            };

            if let Some(path) = path {
                let line = format!("{path}\n");
                let _ = context.stdout.write(line.as_bytes());
            } else {
                let _ = context
                    .stderr
                    .write(format!("which: no {name} in PATH\n").as_bytes());
                exit_status = ExitStatus::FAILURE;
            }
        }

        Ok(exit_status)
    }
}
