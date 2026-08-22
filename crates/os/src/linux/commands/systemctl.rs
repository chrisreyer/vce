//! The `systemctl` command (Linux, spec §46): systemd unit control over the
//! unit state namespace.
//!
//! Units are objects whose content is `active` or `inactive`; `enable`/
//! `disable` flip the `start_type` metadata. Output mirrors the real
//! `systemctl` closely enough that the familiar forms read the same.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The `systemctl` command.
pub struct Systemctl;

impl Command for Systemctl {
    fn name(&self) -> &'static str {
        "systemctl"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let subcommand = context.argv.get(1).map(String::as_str).unwrap_or("status");
        match subcommand {
            "status" => self.status(context),
            "start" | "stop" | "restart" | "enable" | "disable" => {
                if !context.credentials.is_root() {
                    let _ = context.stderr.write(
                        format!(
                            "Failed to {subcommand} {}.service: Access denied\n",
                            context
                                .argv
                                .get(2)
                                .map(String::as_str)
                                .unwrap_or("")
                                .trim_end_matches(".service")
                        )
                        .as_bytes(),
                    );
                    return Ok(ExitStatus::FAILURE);
                }
                if subcommand == "enable" || subcommand == "disable" {
                    self.enable(context, subcommand == "enable")
                } else {
                    self.transition(
                        context,
                        subcommand,
                        if subcommand == "stop" {
                            "inactive"
                        } else {
                            "active"
                        },
                    )
                }
            }
            "is-active" => self.is_state(context, "active"),
            "is-enabled" => self.is_state(context, "enabled"),
            "daemon-reload" => Ok(ExitStatus::SUCCESS),
            "list-unit-files" => self.list_unit_files(context),
            _ => {
                let _ = context
                    .stderr
                    .write(format!("systemctl: unknown operation '{subcommand}'\n").as_bytes());
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}

impl Systemctl {
    /// Resolves a unit argument (`ssh` or `ssh.service`) to a namespace
    /// object, plus its canonical name.
    fn find_unit(
        &self,
        context: &CommandContext<'_, '_, '_, '_>,
        argument: &str,
    ) -> Result<Option<(engine::ObjectId, String)>, OsError> {
        let actor = Some(context.credentials.actor());
        let services = context.os.service_state()?;
        // The suffix is tolerated: `systemctl status ssh.service` and
        // `systemctl status ssh` name the same unit.
        let name = argument.strip_suffix(".service").unwrap_or(argument);
        let Some(object) = services.find(actor, name)? else {
            return Ok(None);
        };
        let canonical = services
            .entries(actor)?
            .into_iter()
            .find(|(_, entry_object)| *entry_object == object)
            .map(|(entry, _)| entry)
            .unwrap_or_else(|| name.to_owned());
        Ok(Some((object, canonical)))
    }

    /// The `services` namespace view of this OS.
    ///
    /// The view borrows only the OS, never the whole context, so commands
    /// can hold it while writing to the context's streams.
    fn services<'os>(
        &self,
        context: &CommandContext<'os, '_, '_, '_>,
    ) -> Result<crate::service_state::ServiceState<'os>, OsError> {
        context.os.service_state()
    }

    /// `systemctl status [unit]`: one unit, or the whole table.
    fn status(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if let Some(argument) = context.argv.get(2) {
            let Some((object, name)) = self.find_unit(context, argument)? else {
                let _ = context.stderr.write(
                    format!(
                        "Unit {}.service could not be found.\n",
                        argument.trim_end_matches(".service")
                    )
                    .as_bytes(),
                );
                return Ok(ExitStatus::FAILURE);
            };
            let services = self.services(context)?;
            let actor = Some(context.credentials.actor());
            let _ = context.stdout.write(
                format!(
                    "● {}.service - {}\n     Loaded: loaded (/etc/systemd/system/{}.service; {}; preset: enabled)\n     Active: {} ({}) since Mon 2026-08-21 12:00:00 UTC; 1h 0min ago\n",
                    name,
                    services.description(actor, object),
                    name,
                    services.start_type(actor, object),
                    if services.state(actor, object) == "active" { "active" } else { "inactive" },
                    if services.state(actor, object) == "active" { "running" } else { "dead" }
                )
                .as_bytes(),
            );
            return Ok(ExitStatus::SUCCESS);
        }
        let actor = Some(context.credentials.actor());
        let services = self.services(context)?;
        let mut output = String::new();
        for (entry, object) in services.entries(actor)? {
            let name = entry.trim_end_matches(".service");
            let state = services.state(actor, object);
            output.push_str(&format!(
                "● {name}.service - {}\n     Loaded: loaded (/etc/systemd/system/{name}.service; {}; preset: enabled)\n     Active: {} ({}) since Mon 2026-08-21 12:00:00 UTC; 1h 0min ago\n\n",
                services.description(actor, object),
                services.start_type(actor, object),
                if state == "active" { "active" } else { "inactive" },
                if state == "active" { "running" } else { "dead" }
            ));
        }
        let _ = context.stdout.write(output.as_bytes());
        Ok(ExitStatus::SUCCESS)
    }

    /// `systemctl start|stop|restart <unit>`.
    fn transition(
        &self,
        context: &mut CommandContext<'_, '_, '_, '_>,
        verb: &str,
        target: &str,
    ) -> Result<ExitStatus, OsError> {
        let Some(argument) = context.argv.get(2) else {
            let _ = context
                .stderr
                .write(format!("systemctl: missing unit name for '{verb}'\n").as_bytes());
            return Ok(ExitStatus::FAILURE);
        };
        let Some((object, _)) = self.find_unit(context, argument)? else {
            let _ = context.stderr.write(
                format!(
                    "Failed to {verb} {}.service: Unit {}.service not found.\n",
                    argument.trim_end_matches(".service"),
                    argument.trim_end_matches(".service")
                )
                .as_bytes(),
            );
            return Ok(ExitStatus::FAILURE);
        };
        self.services(context)?
            .set_state(Some(context.credentials.actor()), object, target)?;
        Ok(ExitStatus::SUCCESS)
    }

    /// `systemctl enable|disable <unit>`.
    fn enable(
        &self,
        context: &mut CommandContext<'_, '_, '_, '_>,
        enable: bool,
    ) -> Result<ExitStatus, OsError> {
        let Some(argument) = context.argv.get(2) else {
            let _ = context
                .stderr
                .write(b"systemctl: missing unit name for 'enable'\n");
            return Ok(ExitStatus::FAILURE);
        };
        let Some((object, name)) = self.find_unit(context, argument)? else {
            let _ = context.stderr.write(
                format!(
                    "Failed to enable unit: Unit {}.service not found.\n",
                    argument.trim_end_matches(".service")
                )
                .as_bytes(),
            );
            return Ok(ExitStatus::FAILURE);
        };
        let start_type = if enable { "enabled" } else { "disabled" };
        self.services(context)?.set_start_type(
            Some(context.credentials.actor()),
            object,
            start_type,
        )?;
        let _ = name;
        let unit = context
            .argv
            .get(2)
            .unwrap_or(argument)
            .trim_end_matches(".service");
        if enable {
            let _ = context.stdout.write(
                format!(
                    "Created symlink /etc/systemd/system/multi-user.target.wants/{unit}.service → /lib/systemd/system/{unit}.service.\n"
                )
                .as_bytes(),
            );
        } else {
            let _ = context.stdout.write(
                format!("Removed /etc/systemd/system/multi-user.target.wants/{unit}.service.\n")
                    .as_bytes(),
            );
        }
        Ok(ExitStatus::SUCCESS)
    }

    /// `systemctl is-active <unit>` and `systemctl is-enabled <unit>`.
    fn is_state(
        &self,
        context: &mut CommandContext<'_, '_, '_, '_>,
        key: &str,
    ) -> Result<ExitStatus, OsError> {
        let Some(argument) = context.argv.get(2) else {
            let _ = context
                .stderr
                .write(format!("systemctl: missing unit name for 'is-{key}'\n").as_bytes());
            return Ok(ExitStatus::FAILURE);
        };
        let Some((object, _)) = self.find_unit(context, argument)? else {
            let _ = context.stderr.write(
                format!("unknown unit '{}'\n", argument.trim_end_matches(".service")).as_bytes(),
            );
            return Ok(ExitStatus::FAILURE);
        };
        let services = self.services(context)?;
        let actor = Some(context.credentials.actor());
        let value = if key == "active" {
            services.state(actor, object)
        } else {
            services.start_type(actor, object)
        };
        let _ = context.stdout.write(format!("{value}\n").as_bytes());
        if value == key {
            Ok(ExitStatus::SUCCESS)
        } else {
            Ok(ExitStatus::FAILURE)
        }
    }

    /// `systemctl list-unit-files`: every unit and its start type.
    fn list_unit_files(
        &self,
        context: &mut CommandContext<'_, '_, '_, '_>,
    ) -> Result<ExitStatus, OsError> {
        let actor = Some(context.credentials.actor());
        let services = self.services(context)?;
        let _ = context
            .stdout
            .write(b"UNIT FILE                              STATE   \n");
        for (entry, object) in services.entries(actor)? {
            let _ = context.stdout.write(
                format!(
                    "{:<40} {}\n",
                    format!("{}.service", entry.trim_end_matches(".service")),
                    services.start_type(actor, object)
                )
                .as_bytes(),
            );
        }
        let _ = context.stdout.write(b"\n9 unit files listed.\n");
        Ok(ExitStatus::SUCCESS)
    }
}
