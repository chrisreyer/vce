//! The `kill` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The exit status convention for a process terminated by SIGTERM
/// (`128 + signal`), matching what real shells report.
const TERMINATED_BY_SIGTERM: u8 = 143;

/// Sends a signal to a process (virtual).
///
/// The virtual implementation marks the process object completed in the
/// authoritative process namespace, exactly as `ps` observes it. Signal
/// numbers are accepted but ignored beyond the termination itself.
///
/// Permissions mirror real Unix: a user may signal their own processes,
/// root may signal anyone, and anything else fails with EPERM.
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
        let mut saw_signal = false;
        for argument in context.argv.iter().skip(1) {
            if argument.starts_with('-') && argument.len() > 1 && pids.is_empty() {
                // -9, -TERM etc: accepted; the outcome is the same here.
                saw_signal = true;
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

        if !saw_signal && pids.is_empty() {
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
        let engine = context.os.engine();
        let actor = Some(context.credentials.actor());
        let namespace = launcher.processes().id();
        let root = Some(crate::unix::user::UserId::ROOT.actor_id());
        let caller_is_root = context.credentials.actor().get() == 0;
        let mut exit_status = ExitStatus::SUCCESS;

        for pid in pids {
            let target = crate::process::find_by_pid(engine, actor, namespace, pid)?;
            match target {
                Some(object) => {
                    let permitted = caller_is_root
                        || engine
                            .metadata(actor, object)
                            .ok()
                            .and_then(|metadata| metadata.owner())
                            .is_some_and(|owner| owner == context.credentials.actor());
                    if !permitted {
                        let _ = context
                            .stderr
                            .write(format!("kill: ({pid}) - Operation not permitted\n").as_bytes());
                        exit_status = ExitStatus::FAILURE;
                        continue;
                    }
                    // Finalize in the authoritative namespace as root: the
                    // terminator may not own the victim's process object.
                    if let Err(error) =
                        crate::process::finalize(engine, root, object, TERMINATED_BY_SIGTERM)
                    {
                        let _ = context
                            .stderr
                            .write(format!("kill: cannot kill {pid}: {error}\n").as_bytes());
                        exit_status = ExitStatus::FAILURE;
                    }
                }
                None => {
                    let _ = context
                        .stderr
                        .write(format!("kill: ({pid}) - No such process\n").as_bytes());
                    exit_status = ExitStatus::FAILURE;
                }
            }
        }

        Ok(exit_status)
    }
}
