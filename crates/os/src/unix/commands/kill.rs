//! The `kill` command (spec §17).

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Sends a signal to a process (virtual).
///
/// The virtual implementation removes the process object from the process
/// namespace, as observed by `ps`. Signal numbers are accepted but ignored
/// beyond removal.
pub struct Kill;

impl Command for Kill {
    fn name(&self) -> &'static str {
        "kill"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if context.argv.len() < 2 {
            let _ = context.stderr.write(b"kill: missing operand\n");
            return Ok(ExitStatus::FAILURE);
        }

        // Collect pids, skipping leading -SIGNAL forms.
        let mut pids: Vec<u32> = Vec::new();
        for argument in context.argv.iter().skip(1) {
            if argument.starts_with('-') && argument.len() > 1 {
                // -9, -TERM etc: ignored except to skip.
                continue;
            }
            match argument.parse::<u32>() {
                Ok(pid) => pids.push(pid),
                Err(_) => {
                    let _ = context
                        .stderr
                        .write(format!("kill: invalid pid '{argument}'\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                }
            }
        }

        if pids.is_empty() {
            let _ = context.stderr.write(b"kill: missing pid\n");
            return Ok(ExitStatus::FAILURE);
        }

        let launcher = match context.launcher.as_deref() {
            Some(launcher) => launcher,
            None => {
                let _ = context.stderr.write(b"kill: no process namespace\n");
                return Ok(ExitStatus::FAILURE);
            }
        };
        let namespace = launcher.processes().id();
        let engine = context.os.engine();
        let actor = Some(context.credentials.actor());
        let mut exit_status = ExitStatus::SUCCESS;

        for pid in pids {
            let name = pid.to_string();
            let path: engine::VirtualPath = format!("/proc/{pid}").parse().unwrap_or_else(|_| {
                // Fall back to detached namespace lookup: find child by name.
                engine::VirtualPath::root()
            });

            // Try to find the process object via the namespace's children by name.
            let children = engine.children(actor, namespace).unwrap_or_default();
            let target = children.into_iter().find(|child| {
                engine
                    .metadata(actor, *child)
                    .is_ok_and(|metadata| metadata.name().as_str() == name)
            });

            if let Some(object) = target {
                if let Err(error) = engine.delete(actor, object) {
                    let _ = context
                        .stderr
                        .write(format!("kill: cannot kill {pid}: {error}\n").as_bytes());
                    exit_status = ExitStatus::FAILURE;
                }
            } else {
                // Also try resolving via /proc if it was materialized as filesystem (future).
                let _ = path;
                let _ = context
                    .stderr
                    .write(format!("kill: ({pid}) - No such process\n").as_bytes());
                exit_status = ExitStatus::FAILURE;
            }
        }

        Ok(exit_status)
    }
}
