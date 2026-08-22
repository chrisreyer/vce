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
        let engine = context.os.engine();
        let services = context.os.namespace("services")?;
        for (entry, object) in engine.list(actor, services)? {
            if entry.as_str() == argument {
                return Ok(Some((object, entry.as_str().to_owned())));
            }
            if let Some(base) = argument.strip_suffix(".service")
                && entry.as_str() == base
            {
                return Ok(Some((object, entry.as_str().to_owned())));
            }
            if entry.as_str() == format!("{argument}.service") {
                return Ok(Some((object, entry.as_str().to_owned())));
            }
        }
        Ok(None)
    }

    /// Reads a unit's content (`active`/`inactive`).
    fn unit_state(
        &self,
        context: &CommandContext<'_, '_, '_, '_>,
        object: engine::ObjectId,
    ) -> String {
        context
            .os
            .engine()
            .read(Some(context.credentials.actor()), object)
            .ok()
            .flatten()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_else(|| "inactive".to_owned())
    }

    /// Reads a unit's metadata extension.
    fn unit_extension(
        &self,
        context: &CommandContext<'_, '_, '_, '_>,
        object: engine::ObjectId,
        key: &str,
    ) -> String {
        context
            .os
            .engine()
            .metadata(Some(context.credentials.actor()), object)
            .ok()
            .and_then(|metadata| {
                metadata
                    .extension(key)
                    .cloned()
                    .and_then(|value| match value {
                        engine::MetadataValue::String(text) => Some(text),
                        _ => None,
                    })
            })
            .unwrap_or_default()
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
            let _ = context.stdout.write(
                format!(
                    "● {}.service - {}\n     Loaded: loaded (/etc/systemd/system/{}.service; {}; preset: enabled)\n     Active: {} ({}) since Mon 2026-08-21 12:00:00 UTC; 1h 0min ago\n",
                    name,
                    self.unit_extension(context, object, "description"),
                    name,
                    self.unit_extension(context, object, "start_type"),
                    if self.unit_state(context, object) == "active" { "active" } else { "inactive" },
                    if self.unit_state(context, object) == "active" { "running" } else { "dead" }
                )
                .as_bytes(),
            );
            return Ok(ExitStatus::SUCCESS);
        }
        let actor = Some(context.credentials.actor());
        let engine = context.os.engine();
        let services = context.os.namespace("services")?;
        let mut output = String::new();
        for (entry, object) in engine.list(actor, services)? {
            let name = entry.as_str().trim_end_matches(".service");
            let state = self.unit_state(context, object);
            output.push_str(&format!(
                "● {name}.service - {}\n     Loaded: loaded (/etc/systemd/system/{name}.service; {}; preset: enabled)\n     Active: {} ({}) since Mon 2026-08-21 12:00:00 UTC; 1h 0min ago\n\n",
                self.unit_extension(context, object, "description"),
                self.unit_extension(context, object, "start_type"),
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
        context.os.engine().write(
            Some(context.credentials.actor()),
            object,
            target.as_bytes().to_vec(),
        )?;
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
        let patch = engine::MetadataPatch {
            extensions: [(
                "start_type".to_owned(),
                Some(engine::MetadataValue::String(start_type.to_owned())),
            )]
            .into(),
            ..engine::MetadataPatch::default()
        };
        context
            .os
            .engine()
            .update_metadata(Some(context.credentials.actor()), object, &patch)?;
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
        let value = if key == "active" {
            self.unit_state(context, object)
        } else {
            self.unit_extension(context, object, "start_type")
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
        let engine = context.os.engine();
        let services = context.os.namespace("services")?;
        let _ = context
            .stdout
            .write(b"UNIT FILE                              STATE   \n");
        for (entry, object) in engine.list(actor, services)? {
            let _ = context.stdout.write(
                format!(
                    "{:<40} {}\n",
                    format!("{}.service", entry.as_str().trim_end_matches(".service")),
                    self.unit_extension(context, object, "start_type")
                )
                .as_bytes(),
            );
        }
        let _ = context.stdout.write(b"\n9 unit files listed.\n");
        Ok(ExitStatus::SUCCESS)
    }
}
