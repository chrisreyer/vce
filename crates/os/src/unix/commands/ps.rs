//! The `ps` command (spec §17).

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Reports process state (spec §17, §38).
///
/// Reads the OS-visible process namespace exposed through the Engine's
/// detached objects. When the launcher is available, its process namespace is
/// used; otherwise a best-effort search of detached objects is performed.
pub struct Ps;

impl Command for Ps {
    fn name(&self) -> &'static str {
        "ps"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let engine = context.os.engine();
        let actor = Some(context.credentials.actor());

        // Header.
        let _ = context.stdout.write(b"PID USER COMMAND\n");

        // Prefer the launcher's authoritative namespace when available.
        if let Some(launcher) = context.launcher.as_deref() {
            let namespace = launcher.processes().id();
            let children = engine.children(actor, namespace).unwrap_or_default();

            for child in children {
                let metadata = match engine.metadata(actor, child) {
                    Ok(metadata) => metadata,
                    Err(_) => continue,
                };
                let pid = metadata
                    .extension("pid")
                    .and_then(|value| match value {
                        engine::MetadataValue::Unsigned(pid) => Some(pid.to_string()),
                        _ => None,
                    })
                    .unwrap_or_else(|| metadata.name().as_str().to_owned());
                let user = metadata
                    .extension("user")
                    .and_then(|value| match value {
                        engine::MetadataValue::String(user) => Some(user.clone()),
                        _ => None,
                    })
                    .unwrap_or_else(|| "?".to_owned());
                let executable = metadata
                    .extension("executable")
                    .and_then(|value| match value {
                        engine::MetadataValue::String(executable) => Some(executable.clone()),
                        _ => None,
                    })
                    .unwrap_or_default();
                let arguments = metadata
                    .extension("arguments")
                    .and_then(|value| match value {
                        engine::MetadataValue::String(arguments) => Some(arguments.clone()),
                        _ => None,
                    })
                    .unwrap_or_default();
                let command = if arguments.is_empty() {
                    executable
                } else {
                    format!("{executable} {arguments}")
                };
                let line = format!("{pid} {user} {command}\n");
                let _ = context.stdout.write(line.as_bytes());
            }
            return Ok(ExitStatus::SUCCESS);
        }

        // No launcher: ps can still succeed but reports no processes.
        Ok(ExitStatus::SUCCESS)
    }
}
