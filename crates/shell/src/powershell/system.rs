//! Session and process cmdlets (`Get-Process`, `Get-Alias`, `Get-Date`, ...).

#[allow(clippy::wildcard_imports)]
use super::*;

impl PowerShell<'_> {
    /// `Clear-Host`: clears the terminal screen (`cls`, `clear`).
    ///
    /// Writes the standard clear sequence; the terminal model interprets it
    /// and the screen is redrawn empty.
    pub(super) fn builtin_clear_host(&self, stdout: &mut dyn Output) -> ExitStatus {
        let _ = stdout.write(b"\x1b[3J\x1b[H\x1b[2J");
        ExitStatus::SUCCESS
    }

    /// `Start-Sleep` (`sleep`): advances the virtual clock.
    pub(super) fn builtin_start_sleep(
        &self,
        argv: &[String],
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(argv, &["Seconds", "Milliseconds"], &[], stderr) else {
            return ExitStatus::FAILURE;
        };
        let number = |name: &str| {
            bound
                .value(name)
                .and_then(|value| value.trim().parse::<f64>().ok())
                .filter(|v| *v >= 0.0)
        };
        let seconds = number("Seconds").or_else(|| number("Milliseconds").map(|ms| ms / 1000.0));
        let Some(seconds) = seconds else {
            let _ = stderr.write(b"Start-Sleep : Cannot bind argument to parameter 'Seconds' because it is an empty string.\n");
            return ExitStatus::FAILURE;
        };
        self.os
            .engine()
            .advance_time(std::time::Duration::from_secs_f64(seconds));
        ExitStatus::SUCCESS
    }

    /// `Get-Date`: the current virtual time, as the console shows a
    /// `DateTime` (`Thursday, August 20, 2026 9:00:00 AM`).
    pub(super) fn builtin_get_date(&self, stdout: &mut dyn Output) -> ExitStatus {
        let now = self.os.engine().time();
        let days = now.as_nanos() / 86_400_000_000_000;
        let weekday = [
            "Thursday",
            "Friday",
            "Saturday",
            "Sunday",
            "Monday",
            "Tuesday",
            "Wednesday",
        ][(days % 7) as usize];
        let (_, month, _) = os::datetime::civil_from_days(i64::try_from(days).unwrap_or(0));
        let month = [
            "January",
            "February",
            "March",
            "April",
            "May",
            "June",
            "July",
            "August",
            "September",
            "October",
            "November",
            "December",
        ][month as usize - 1];
        let rest = os::datetime::format_timestamp(now, "%-d, %Y %-I:%M:%S %p");
        let _ = stdout.write(format!("\n{weekday}, {month} {rest}\n\n\n").as_bytes());
        ExitStatus::SUCCESS
    }

    /// `Get-Process`: the process table (`ps`).
    pub(super) fn builtin_get_process(
        &self,
        _argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let actor = Some(self.actor);
        let engine = self.os.engine();
        let processes = match self.os.processes() {
            Ok(processes) => processes,
            Err(error) => {
                let _ = stderr.write(format!("Get-Process : {error}\n").as_bytes());
                return ExitStatus::FAILURE;
            }
        };
        let processes = match os::process::list(engine, actor, processes.id()) {
            Ok(processes) => processes,
            Err(error) => {
                let _ = stderr.write(format!("Get-Process : {error}\n").as_bytes());
                return ExitStatus::FAILURE;
            }
        };
        let _ = stdout.write(
            b"Handles  NPM(K)    PM(K)      WS(K)     CPU(s)     Id  ProcessName\n-------  ------    -----      -----     ------     --  -----------\n",
        );
        for (_, process) in processes {
            let _ = stdout.write(
                format!(
                    "      0       0         0          0       0.00 {:>5} {}\n",
                    process.pid, process.executable
                )
                .as_bytes(),
            );
        }
        ExitStatus::SUCCESS
    }

    /// `Stop-Process` (`kill`, `spps`): by `-Id` or `-Name`.
    pub(super) fn builtin_stop_process(
        &self,
        argv: &[String],
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(argv, &["Id*", "Name*"], &["Force"], stderr) else {
            return ExitStatus::FAILURE;
        };
        let ids: Vec<u32> = bound
            .values("Id")
            .iter()
            .filter_map(|id| id.parse().ok())
            .collect();
        let names = bound.values("Name");
        let actor = Some(self.actor);
        let engine = self.os.engine();
        let processes = match self
            .os
            .processes()
            .and_then(|namespace| os::process::list(engine, actor, namespace.id()))
        {
            Ok(processes) => processes,
            Err(error) => {
                let _ = stderr.write(format!("Stop-Process : {error}\n").as_bytes());
                return ExitStatus::FAILURE;
            }
        };
        let mut status = ExitStatus::SUCCESS;
        for id in &ids {
            match processes.iter().find(|(_, process)| process.pid == *id) {
                Some((object, _)) => {
                    let _ = engine.delete(actor, *object);
                }
                None => {
                    let _ = stderr.write(format!("Stop-Process : Cannot find a process with the process identifier {id}.\n").as_bytes());
                    status = ExitStatus::FAILURE;
                }
            }
        }
        for name in &names {
            let matching: Vec<_> = processes
                .iter()
                .filter(|(_, process)| {
                    let executable = process
                        .executable
                        .rsplit(['\\', '/'])
                        .next()
                        .unwrap_or(&process.executable);
                    executable.eq_ignore_ascii_case(name)
                        || executable
                            .strip_suffix(".exe")
                            .is_some_and(|base| base.eq_ignore_ascii_case(name))
                })
                .collect();
            if matching.is_empty() {
                let _ = stderr.write(format!("Stop-Process : Cannot find a process with the name \"{name}\". Verify the process name and call the cmdlet again.\n").as_bytes());
                status = ExitStatus::FAILURE;
            }
            for (object, _) in matching {
                let _ = engine.delete(actor, *object);
            }
        }
        if ids.is_empty() && names.is_empty() {
            let _ = stderr.write(
                b"Stop-Process : Cannot bind argument to parameter 'Id' because it is null.\n",
            );
            return ExitStatus::FAILURE;
        }
        status
    }

    /// `Get-Alias` (`gal`): every alias, or the named ones.
    pub(super) fn builtin_get_alias(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(argv, &["Name*"], &[], stderr) else {
            return ExitStatus::FAILURE;
        };
        let names = bound.values("Name");
        let mut rows = Vec::new();
        let mut status = ExitStatus::SUCCESS;
        if names.is_empty() {
            rows.extend(
                self.aliases
                    .iter()
                    .map(|(name, target)| format!("{name} -> {target}")),
            );
        }
        for name in names {
            match self.aliases.get(&name.to_lowercase()) {
                Some(target) => rows.push(format!("{} -> {target}", name.to_lowercase())),
                None => {
                    let _ = stderr.write(format!("Get-Alias : This command cannot find a matching alias because an alias with the name '{name}' does not exist.\n").as_bytes());
                    status = ExitStatus::FAILURE;
                }
            }
        }
        if !rows.is_empty() {
            let mut text = String::from(
                "\nCommandType     Name                                               Version    Source\n-----------     ----                                               -------    ------\n",
            );
            for row in rows {
                text.push_str(&format!("Alias           {row}\n"));
            }
            text.push('\n');
            let _ = stdout.write(text.as_bytes());
        }
        status
    }

    /// `Set-Alias` (`sal`): `Set-Alias [-Name] name [-Value] command`.
    pub(super) fn builtin_set_alias(
        &mut self,
        argv: &[String],
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(
            argv,
            &["Name", "Value", "Scope", "Option", "Description"],
            &["Force", "PassThru"],
            stderr,
        ) else {
            return ExitStatus::FAILURE;
        };
        let (Some(name), Some(value)) = (bound.value("Name"), bound.value("Value")) else {
            let _ = stderr.write(
                b"Set-Alias : Cannot bind argument to parameter 'Value' because it is null.\n",
            );
            return ExitStatus::FAILURE;
        };
        self.aliases.insert(name.to_lowercase(), value);
        ExitStatus::SUCCESS
    }

    /// `Get-History`: prints the session's command history, numbered like
    /// the real cmdlet.
    pub(super) fn builtin_history(&self, stdout: &mut dyn Output) -> ExitStatus {
        for (index, line) in self.history.iter().enumerate() {
            let _ = stdout.write(format!("{:5}  {}\n", index + 1, line).as_bytes());
        }
        ExitStatus::SUCCESS
    }

    pub(super) fn builtin_echo(&self, argv: &[String], stdout: &mut dyn Output) -> ExitStatus {
        let text = params::unmarked(&argv[1..]).join(" ");
        let _ = stdout.write(format!("{text}\n").as_bytes());
        ExitStatus::SUCCESS
    }
}
