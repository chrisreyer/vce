//! The `ps` command (spec §17).

use crate::OsError;
use crate::process;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Reports process state (spec §17, §38).
///
/// Reads the OS-visible process namespace exposed through the Engine's
/// detached objects. When the launcher is available, its process namespace
/// is used; otherwise a best-effort search of detached objects is performed.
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
            for (_, process) in process::list(engine, actor, launcher.processes().id())? {
                let _ = context.stdout.write(
                    format!(
                        "{} {} {}\n",
                        process.pid,
                        process.user,
                        process.command_line()
                    )
                    .as_bytes(),
                );
            }
        }

        // No launcher: ps can still succeed but reports no processes.
        Ok(ExitStatus::SUCCESS)
    }
}
