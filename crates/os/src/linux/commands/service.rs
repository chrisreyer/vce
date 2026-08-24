//! The `service` command: the SysV-style front end to unit state.
//!
//! Real systems keep `service` alongside `systemctl` as two spellings of
//! one fact, and so does this OS: both commands read and mutate the same
//! [`crate::unix::service_state`] view (one fact, one authority). `service
//! --status-all` lists every installed unit; `status`/`start`/`stop`/
//! `restart` report and change a unit's runtime state.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::service_state::ServiceState;

/// The `service` command.
pub struct Service;

impl Command for Service {
    fn name(&self) -> &'static str {
        "service"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let actor = Some(context.credentials.actor());
        let Ok(services) = context.os.service_state() else {
            let _ = context
                .stderr
                .write(b"service: unit state is unavailable\n");
            return Ok(ExitStatus::FAILURE);
        };

        match (
            context.argv.get(1).map(String::as_str),
            context.argv.get(2).map(String::as_str),
        ) {
            // `service --status-all`: every installed unit, marked by its
            // runtime state like real Debian output.
            (Some("--status-all"), _) | (None, None) => {
                for name in services.unit_names(actor)? {
                    let mark = if services.state(actor, &name) == "active" {
                        "+"
                    } else {
                        "-"
                    };
                    let _ = context
                        .stdout
                        .write(format!(" [ {mark} ]  {name}\n").as_bytes());
                }
                Ok(ExitStatus::SUCCESS)
            }
            (Some(name), Some(action)) => run_action(context, &services, name, action),
            (Some(_), None) => {
                let _ = context.stderr.write(
                    b"Usage: service <unit> <status|start|stop|restart> | service --status-all\n",
                );
                Ok(ExitStatus::USAGE)
            }
            (None, Some(_)) => {
                let _ = context.stderr.write(
                    b"Usage: service <unit> <status|start|stop|restart> | service --status-all\n",
                );
                Ok(ExitStatus::USAGE)
            }
        }
    }
}

/// Runs one unit action, reporting with the classic `[ ok ]` lines.
fn run_action(
    context: &mut CommandContext<'_, '_, '_, '_>,
    services: &ServiceState<'_>,
    name: &str,
    action: &str,
) -> Result<ExitStatus, OsError> {
    let actor = Some(context.credentials.actor());
    if !services.exists(actor, name) {
        let _ = context
            .stderr
            .write(format!("service: unrecognized service: {name}\n").as_bytes());
        return Ok(ExitStatus::FAILURE);
    }
    match action {
        "status" => {
            let state = services.state(actor, name);
            let line = if state == "active" {
                format!("{name} is running\n")
            } else {
                format!("{name} is not running\n")
            };
            let _ = context.stdout.write(line.as_bytes());
            Ok(if state == "active" {
                ExitStatus::SUCCESS
            } else {
                ExitStatus::FAILURE
            })
        }
        "start" | "stop" | "restart" => {
            // Restart passes through stopped on the way up, like the real
            // script; the observable facts are the state before and after.
            services.set_state(actor, name, "inactive")?;
            if action != "stop" {
                services.set_state(actor, name, "active")?;
            }
            let verb = match action {
                "start" => "Starting",
                "stop" => "Stopping",
                _ => "Restarting",
            };
            let _ = context
                .stdout
                .write(format!("[ ok ] {verb} {name}\n").as_bytes());
            Ok(ExitStatus::SUCCESS)
        }
        _ => {
            let _ = context
                .stderr
                .write(format!("Usage: service {name} <status|start|stop|restart>\n").as_bytes());
            Ok(ExitStatus::USAGE)
        }
    }
}
