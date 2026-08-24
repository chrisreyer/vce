//! The `systemctl` command (Linux): systemd unit control over the unit
//! state files.
//!
//! Units are files: a definition under `/lib/systemd/system`, a wants
//! entry when enabled, and a runtime-state file under `/run/systemd`;
//! `enable`/`disable` create or remove the wants entry. Output mirrors
//! the real `systemctl` closely enough that the familiar forms read the
//! same.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The `systemctl` command.
pub struct Systemctl;

impl Command for Systemctl {
    fn name(&self) -> &'static str {
        "systemctl"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        // Options may appear in any position (`systemctl disable --now
        // vsftpd`, `systemctl --quiet status ssh`, ...); everything that is
        // not an option is an operation or a unit name.
        let mut now = false;
        let mut positional: Vec<&str> = Vec::new();
        for argument in &context.argv[1..] {
            match argument.as_str() {
                "--now" => now = true,
                "--quiet" | "-q" | "--no-block" | "--full" | "-l" | "--no-pager" => {}
                other if other.starts_with('-') && other.len() > 1 => {
                    let _ = context
                        .stderr
                        .write(format!("systemctl: unrecognized option '{other}'\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                }
                other => positional.push(other),
            }
        }
        let subcommand = positional.first().copied().unwrap_or("status");
        let unit = positional.get(1).copied();
        match subcommand {
            "status" => self.status(context, unit),
            "start" | "stop" | "restart" | "enable" | "disable" => {
                if !context.credentials.is_root() {
                    let _ = context.stderr.write(
                        format!(
                            "Failed to {subcommand} {}.service: Access denied\n",
                            unit.unwrap_or("").trim_end_matches(".service")
                        )
                        .as_bytes(),
                    );
                    return Ok(ExitStatus::FAILURE);
                }
                if subcommand == "enable" || subcommand == "disable" {
                    self.enable(context, subcommand == "enable", unit, now)
                } else {
                    self.transition(
                        context,
                        subcommand,
                        if subcommand == "stop" {
                            "inactive"
                        } else {
                            "active"
                        },
                        unit,
                    )
                }
            }
            "is-active" => self.is_state(context, "active", unit),
            "is-enabled" => self.is_state(context, "enabled", unit),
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
    /// The `Active:` line's tail, derived from the machine's own virtual
    /// clock — no fixed timestamp. A frozen clock reports zero uptime,
    /// which is simply what this machine knows.
    fn uptime_tail(context: &CommandContext<'_, '_, '_, '_>) -> String {
        let now = context.os.engine().time().as_nanos();
        let boot = context.os.boot_time().as_nanos();
        let since =
            crate::datetime::format_timestamp(context.os.boot_time(), "%a %Y-%m-%d %H:%M:%S");
        let seconds = now.saturating_sub(boot) / 1_000_000_000;
        let minutes = seconds / 60;
        let hours = minutes / 60;
        format!("since {since} UTC; {hours}h {}min ago", minutes % 60)
    }

    /// Resolves a unit argument (`ssh` or `ssh.service`) to its canonical
    /// name, requiring that the unit is installed.
    fn canonical_unit(
        &self,
        context: &CommandContext<'_, '_, '_, '_>,
        argument: &str,
    ) -> Result<Option<String>, OsError> {
        let actor = Some(context.credentials.actor());
        let services = context.os.service_state()?;
        // The suffix is tolerated: `systemctl status ssh.service` and
        // `systemctl status ssh` name the same unit.
        let name = argument.strip_suffix(".service").unwrap_or(argument);
        Ok(services
            .unit_names(actor)?
            .into_iter()
            .find(|installed| installed.eq_ignore_ascii_case(name)))
    }

    /// The unit-file view of this OS.
    ///
    /// The view borrows only the OS, never the whole context, so commands
    /// can hold it while writing to the context's streams.
    fn services<'os>(
        &self,
        context: &CommandContext<'os, '_, '_, '_>,
    ) -> Result<crate::unix::service_state::ServiceState<'os>, OsError> {
        context.os.service_state()
    }

    /// `systemctl status [unit]`: one unit, or the whole table.
    fn status(
        &self,
        context: &mut CommandContext<'_, '_, '_, '_>,
        unit: Option<&str>,
    ) -> Result<ExitStatus, OsError> {
        if let Some(argument) = unit {
            let Some(name) = self.canonical_unit(context, argument)? else {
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
            let state = services.state(actor, &name);
            let _ = context.stdout.write(
                format!(
                    "● {}.service - {}\n     Loaded: loaded (/lib/systemd/system/{}.service; {}; preset: enabled)\n     Active: {} ({}) {}\n",
                    name,
                    services.description(actor, &name),
                    name,
                    services.start_type(actor, &name),
                    if state == "active" { "active" } else { "inactive" },
                    if state == "active" { "running" } else { "dead" },
                    Self::uptime_tail(context)
                )
                .as_bytes(),
            );
            return Ok(ExitStatus::SUCCESS);
        }
        let actor = Some(context.credentials.actor());
        let services = self.services(context)?;
        let mut output = String::new();
        for name in services.unit_names(actor)? {
            let state = services.state(actor, &name);
            output.push_str(&format!(
                "● {name}.service - {}\n     Loaded: loaded (/lib/systemd/system/{name}.service; {}; preset: enabled)\n     Active: {} ({}) {}\n\n",
                services.description(actor, &name),
                services.start_type(actor, &name),
                if state == "active" { "active" } else { "inactive" },
                if state == "active" { "running" } else { "dead" },
                Self::uptime_tail(context)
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
        unit: Option<&str>,
    ) -> Result<ExitStatus, OsError> {
        let Some(argument) = unit else {
            let _ = context
                .stderr
                .write(format!("systemctl: missing unit name for '{verb}'\n").as_bytes());
            return Ok(ExitStatus::FAILURE);
        };
        let Some(name) = self.canonical_unit(context, argument)? else {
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
            .set_state(Some(context.credentials.actor()), &name, target)?;
        Ok(ExitStatus::SUCCESS)
    }

    /// `systemctl enable|disable [--now] <unit>`.
    ///
    /// `--now` also transitions the unit (`enable --now` starts it,
    /// `disable --now` stops it), as on a real systemd.
    fn enable(
        &self,
        context: &mut CommandContext<'_, '_, '_, '_>,
        enable: bool,
        unit: Option<&str>,
        now: bool,
    ) -> Result<ExitStatus, OsError> {
        let Some(argument) = unit else {
            let _ = context
                .stderr
                .write(b"systemctl: missing unit name for 'enable'\n");
            return Ok(ExitStatus::FAILURE);
        };
        let Some(name) = self.canonical_unit(context, argument)? else {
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
        {
            let services = self.services(context)?;
            let actor = Some(context.credentials.actor());
            services.set_start_type(actor, &name, start_type)?;
            if now {
                services.set_state(actor, &name, if enable { "active" } else { "inactive" })?;
            }
        }
        let unit = name;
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
        unit: Option<&str>,
    ) -> Result<ExitStatus, OsError> {
        let Some(argument) = unit else {
            let _ = context
                .stderr
                .write(format!("systemctl: missing unit name for 'is-{key}'\n").as_bytes());
            return Ok(ExitStatus::FAILURE);
        };
        let Some(name) = self.canonical_unit(context, argument)? else {
            let _ = context.stderr.write(
                format!("unknown unit '{}'\n", argument.trim_end_matches(".service")).as_bytes(),
            );
            return Ok(ExitStatus::FAILURE);
        };
        let services = self.services(context)?;
        let actor = Some(context.credentials.actor());
        let value = if key == "active" {
            services.state(actor, &name)
        } else {
            services.start_type(actor, &name)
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
        let names = services.unit_names(actor)?;
        let _ = context
            .stdout
            .write(b"UNIT FILE                              STATE   \n");
        for name in &names {
            let _ = context.stdout.write(
                format!(
                    "{:<40} {}\n",
                    format!("{name}.service"),
                    services.start_type(actor, name)
                )
                .as_bytes(),
            );
        }
        let _ = context
            .stdout
            .write(format!("\n{} unit files listed.\n", names.len()).as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}
