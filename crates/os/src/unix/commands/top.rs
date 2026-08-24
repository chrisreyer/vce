//! The `top` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Displays process information (similar to `ps` but interactive).
///
/// Reads the OS-visible process namespace and renders a process
/// table, on the alternate screen when a terminal is present.
pub struct Top;

impl Command for Top {
    fn name(&self) -> &'static str {
        "top"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut table = String::from("PID USER COMMAND\n");
        if let Some(launcher) = context.launcher.as_deref() {
            let engine = context.os.engine();
            let actor = Some(context.credentials.actor());
            // Observers reconcile first, so the table agrees with `ps`.
            let _ = crate::process::reconcile(
                engine,
                Some(crate::unix::user::UserId::ROOT.actor_id()),
                launcher.processes().id(),
            );
            let mut rows: Vec<String> = Vec::new();
            for child in engine
                .children(actor, launcher.processes().id())
                .unwrap_or_default()
            {
                let Ok(metadata) = engine.metadata(actor, child) else {
                    continue;
                };
                // Like real `top`, finished invocations have left the table.
                let running = metadata
                    .extension(crate::process::STATE_KEY)
                    .is_some_and(|value| {
                        matches!(value,
                            engine::MetadataValue::String(state)
                                if state == crate::process::STATE_RUNNING)
                    });
                if !running {
                    continue;
                }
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
                rows.push(format!("{pid} {user} {command}\n"));
            }
            rows.sort();
            for row in rows {
                table.push_str(&row);
            }
        }

        if let Some(terminal) = context.terminal.as_mut() {
            terminal.enter_alternate_screen();
            terminal.write(table.as_bytes());
            terminal.write(b"\nPress q to quit\n");
            while let Some(event) = terminal.next_key() {
                if event.character == Some('q') || event.is_ctrl_c() {
                    break;
                }
            }
            terminal.leave_alternate_screen();
        } else {
            let _ = context.stdout.write(table.as_bytes());
        }

        Ok(ExitStatus::SUCCESS)
    }
}
