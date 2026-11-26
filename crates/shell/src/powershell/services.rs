//! Services: `Get-Service`, `Start-`/`Stop-`/`Restart-Service`, and
//! `Set-Service`, over the same service database as `sc.exe`.

#[allow(clippy::wildcard_imports)]
use super::*;

/// `running` -> `Running`, as the ServiceControllerStatus enum prints.
fn status_name(state: &str) -> String {
    let mut characters = state.chars();
    characters
        .next()
        .map(|first| first.to_uppercase().chain(characters).collect())
        .unwrap_or_default()
}

impl PowerShell<'_> {
    /// The service database, or its error on stderr.
    pub(super) fn services(
        &self,
        cmdlet: &str,
        stderr: &mut dyn Output,
    ) -> Option<os::windows::service_state::ServiceState<'_>> {
        match self.os.service_state() {
            Ok(services) => Some(services),
            Err(error) => {
                let _ = stderr.write(format!("{cmdlet} : {error}\n").as_bytes());
                None
            }
        }
    }

    /// `Get-Service` (`gsv`): all services, or the named ones.
    pub(super) fn builtin_get_service(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(argv, &["Name*"], &[], stderr) else {
            return ExitStatus::FAILURE;
        };
        let Some(services) = self.services("Get-Service", stderr) else {
            return ExitStatus::FAILURE;
        };
        let entries = services.entries().unwrap_or_default();
        let names = bound.values("Name");
        let mut status = ExitStatus::SUCCESS;
        let selected: Vec<(String, engine::ObjectId)> = if names.is_empty() {
            entries
        } else {
            let mut selected = Vec::new();
            for name in &names {
                match services.find(name).ok().flatten() {
                    Some(object) => selected.extend(
                        entries
                            .iter()
                            .filter(|(_, entry)| *entry == object)
                            .cloned(),
                    ),
                    None => {
                        let _ = stderr.write(format!("Get-Service : Cannot find any service with service name '{name}'.\n").as_bytes());
                        status = ExitStatus::FAILURE;
                    }
                }
            }
            selected
        };
        if !selected.is_empty() {
            let rows: Vec<Vec<String>> = selected
                .iter()
                .map(|(name, object)| {
                    vec![
                        status_name(&services.state(*object)),
                        name.clone(),
                        services.display_name(*object),
                    ]
                })
                .collect();
            let _ = stdout.write(
                accounts::format_table(&["Status", "Name", "DisplayName"], &rows).as_bytes(),
            );
        }
        status
    }

    /// `Start-Service`, `Stop-Service`, `Restart-Service` (`-Name a,b`).
    pub(super) fn builtin_control_service(
        &self,
        argv: &[String],
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let cmdlet = argv.first().cloned().unwrap_or_default();
        let Some(bound) = self.params(argv, &["Name*"], &["Force", "PassThru", "NoWait"], stderr)
        else {
            return ExitStatus::FAILURE;
        };
        let Some(services) = self.services(&cmdlet, stderr) else {
            return ExitStatus::FAILURE;
        };
        let verb = cmdlet.to_ascii_lowercase();
        let mut status = ExitStatus::SUCCESS;
        for name in bound.values("Name") {
            let Some(object) = services.find(&name).ok().flatten() else {
                let _ = stderr.write(
                    format!("{cmdlet} : Cannot find any service with service name '{name}'.\n")
                        .as_bytes(),
                );
                status = ExitStatus::FAILURE;
                continue;
            };
            let display = format!("{} ({name})", services.display_name(object));
            if !self.os.is_administrator(self.actor) {
                let action = if verb.starts_with("stop") {
                    "stopped"
                } else {
                    "started"
                };
                let _ = stderr.write(
                    format!("{cmdlet} : Service '{display}' cannot be {action} due to the following error: Cannot open {name} service on computer '.'.\n")
                        .as_bytes(),
                );
                status = ExitStatus::FAILURE;
                continue;
            }
            if !verb.starts_with("stop") && services.start_type(object) == "disabled" {
                let _ = stderr.write(
                    format!("{cmdlet} : Service '{display}' cannot be started due to the following error: Cannot start service {name} on computer '.'.\n")
                        .as_bytes(),
                );
                status = ExitStatus::FAILURE;
                continue;
            }
            let state = if verb.starts_with("stop") {
                "stopped"
            } else {
                "running"
            };
            if let Err(error) = services.set_state(object, state) {
                let _ = stderr.write(format!("{cmdlet} : {error}\n").as_bytes());
                status = ExitStatus::FAILURE;
            }
        }
        status
    }

    /// `Set-Service -Name N [-StartupType Automatic|Manual|Disabled]
    /// [-Status Running|Stopped]`.
    pub(super) fn builtin_set_service(
        &self,
        argv: &[String],
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(
            argv,
            &[
                "Name",
                "StartupType",
                "Status",
                "DisplayName",
                "Description",
            ],
            &["PassThru", "Force"],
            stderr,
        ) else {
            return ExitStatus::FAILURE;
        };
        let Some(services) = self.services("Set-Service", stderr) else {
            return ExitStatus::FAILURE;
        };
        let name = bound.value("Name").unwrap_or_default();
        let Some(object) = services.find(&name).ok().flatten() else {
            let _ = stderr.write(
                format!("Set-Service : Service {name} was not found on computer '.'.\n").as_bytes(),
            );
            return ExitStatus::FAILURE;
        };
        if !self.os.is_administrator(self.actor) {
            let _ = stderr.write(
                format!(
                    "Set-Service : Service '{} ({name})' cannot be configured due to the following error: Access is denied\n",
                    services.display_name(object)
                )
                .as_bytes(),
            );
            return ExitStatus::FAILURE;
        }
        if let Some(kind) = bound.value("StartupType") {
            let start = match kind.to_ascii_lowercase().as_str() {
                "automatic" | "automaticdelayedstart" => "auto",
                "manual" => "demand",
                "disabled" => "disabled",
                _ => {
                    let _ = stderr.write(
                        format!("Set-Service : Cannot bind parameter 'StartupType'. Cannot convert value \"{kind}\" to type \"Microsoft.PowerShell.Commands.ServiceStartupType\".\n")
                            .as_bytes(),
                    );
                    return ExitStatus::FAILURE;
                }
            };
            if let Err(error) = services.set_start_type(object, start) {
                let _ = stderr.write(format!("Set-Service : {error}\n").as_bytes());
                return ExitStatus::FAILURE;
            }
        }
        if let Some(state) = bound.value("Status") {
            let state = match state.to_ascii_lowercase().as_str() {
                "running" => "running",
                "stopped" => "stopped",
                _ => "paused",
            };
            if let Err(error) = services.set_state(object, state) {
                let _ = stderr.write(format!("Set-Service : {error}\n").as_bytes());
                return ExitStatus::FAILURE;
            }
        }
        ExitStatus::SUCCESS
    }
}
