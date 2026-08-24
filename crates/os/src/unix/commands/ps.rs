//! The `ps` command.

use crate::OsError;
use crate::process;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Reports process state.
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
        let _ = context.stdout.write(b"  PID USER      STAT COMMAND\n");

        // Prefer the launcher's authoritative namespace when available.
        if let Some(launcher) = context.launcher.as_deref() {
            // Observers reconcile first, so what they report agrees with
            // the virtual clock.
            let _ = process::reconcile(
                engine,
                Some(crate::unix::user::UserId::ROOT.actor_id()),
                launcher.processes().id(),
            );
            for (_, process) in process::list(engine, actor, launcher.processes().id())? {
                // Like real `ps`, finished invocations have left the table;
                // a background invocation stays listed until its scheduled
                // completion time arrives.
                if process.state != process::STATE_RUNNING {
                    continue;
                }
                let _ = context.stdout.write(
                    format!(
                        "{:>5} {:<9} {:<4} {}\n",
                        process.pid,
                        process.user,
                        "R",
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
