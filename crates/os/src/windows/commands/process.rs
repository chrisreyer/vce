//! The `tasklist` and `taskkill` commands (spec §38).
//!
//! Every command invocation on Windows is recorded as an object in the
//! process namespace (see `Windows::record_process`), so the process table
//! is genuine OS state: `tasklist` reports it and `taskkill` removes it,
//! mirroring `ps` and `kill` on Unix.

use engine::Input;

use crate::OperatingSystem;
use crate::OsError;
use crate::runtime::ExitStatus;
use crate::windows::command::{WindowsCommand, WindowsCommandContext};

/// The `tasklist` command: reports the running processes.
pub struct Tasklist;

impl WindowsCommand for Tasklist {
    fn name(&self) -> &'static str {
        "tasklist"
    }

    fn execute(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let mut no_header = false;
        for argument in context.argv.iter().skip(1) {
            let argument_lower = argument.to_ascii_lowercase();
            match argument_lower.as_str() {
                "/NH" => no_header = true,
                "/FO" => {
                    let _ = context
                        .stderr
                        .write(b"ERROR: Invalid argument/option - '/FO'.\n");
                    return Ok(ExitStatus::FAILURE);
                }
                other => {
                    let _ = context
                        .stderr
                        .write(format!("ERROR: Invalid argument/option - '{other}'.\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                }
            }
        }
        if !no_header {
            let _ = context.stdout.write(
                b"Image Name                     PID Session Name        Session#    Mem Usage\n========================= ======== ================ =========== ============\n",
            );
        }
        let actor = Some(context.actor);
        let engine = context.os.engine();
        let processes = context.os.processes()?;
        let mut entries = Vec::new();
        for (name, object) in engine.list(actor, processes.id())? {
            let metadata = engine.metadata(actor, object)?;
            let pid = metadata
                .extension("pid")
                .and_then(|value| match value {
                    engine::MetadataValue::Unsigned(pid) => Some(*pid as u32),
                    _ => None,
                })
                .unwrap_or(0);
            let executable = metadata
                .extension("executable")
                .and_then(|value| match value {
                    engine::MetadataValue::String(executable) => Some(executable.clone()),
                    _ => None,
                })
                .unwrap_or_else(|| name.as_str().to_owned());
            entries.push((executable, pid));
        }
        entries.sort_by_key(|entry| entry.1);
        for (executable, pid) in entries {
            let _ = context.stdout.write(
                format!(
                    "{:<25}{:>8} Console                   1      0 K\n",
                    executable, pid
                )
                .as_bytes(),
            );
        }
        Ok(ExitStatus::SUCCESS)
    }
}

/// The `taskkill` command: terminates a process (spec §38).
///
/// Virtual semantics mirror Unix `kill`: the process object is removed from
/// the process namespace, so `tasklist` no longer reports it.
pub struct Taskkill;

impl WindowsCommand for Taskkill {
    fn name(&self) -> &'static str {
        "taskkill"
    }

    fn execute(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let mut pid: Option<u32> = None;
        let mut image: Option<String> = None;
        for argument in context.argv.iter().skip(1) {
            if argument.eq_ignore_ascii_case("/PID") {
                pid = context
                    .argv
                    .iter()
                    .skip(2)
                    .find(|value| !value.starts_with('/'))
                    .and_then(|value| value.parse::<u32>().ok());
            } else if argument.eq_ignore_ascii_case("/IM") {
                image = context
                    .argv
                    .iter()
                    .skip(2)
                    .find(|value| !value.starts_with('/'))
                    .cloned();
            } else if argument.starts_with('/') {
                let _ = context.stderr.write(
                    format!(
                        "ERROR: Invalid argument/option - '{}'.\n",
                        argument.trim_start_matches('/')
                    )
                    .as_bytes(),
                );
                return Ok(ExitStatus::FAILURE);
            }
        }
        if pid.is_none() && image.is_none() {
            let _ = context
                .stderr
                .write(b"Invalid syntax. Type \"taskkill /?\" for help.\n");
            return Ok(ExitStatus::FAILURE);
        }

        let actor = Some(context.actor);
        let engine = context.os.engine();
        let processes = context.os.processes()?;
        let children = engine.list(actor, processes.id())?;
        let mut terminated_pids: Vec<u32> = Vec::new();
        for (_name, object) in children {
            let metadata = engine.metadata(actor, object)?;
            let process_pid = metadata
                .extension("pid")
                .and_then(|value| match value {
                    engine::MetadataValue::Unsigned(value) => Some(*value as u32),
                    _ => None,
                })
                .unwrap_or(0);
            let matches = if let Some(pid) = pid {
                process_pid == pid
            } else if let Some(image) = &image {
                metadata
                    .extension("executable")
                    .and_then(|value| match value {
                        engine::MetadataValue::String(executable) => {
                            Some(executable.eq_ignore_ascii_case(image))
                        }
                        _ => None,
                    })
                    .unwrap_or(false)
            } else {
                false
            };
            if matches {
                terminated_pids.push(process_pid);
                let _ = engine.delete(actor, object);
            }
        }
        if let Some(pid) = pid {
            if terminated_pids.is_empty() {
                let _ = context
                    .stderr
                    .write(format!("ERROR: The process with PID {pid} not found.\n").as_bytes());
                return Ok(ExitStatus::FAILURE);
            }
            let _ = context.stdout.write(
                format!("SUCCESS: The process with PID {pid} has been terminated.\n").as_bytes(),
            );
            return Ok(ExitStatus::SUCCESS);
        }
        if terminated_pids.is_empty() {
            let _ = context.stderr.write(
                format!(
                    "ERROR: The process \"{}\" not found.\n",
                    image.as_deref().unwrap_or_default()
                )
                .as_bytes(),
            );
            return Ok(ExitStatus::FAILURE);
        }
        for terminated_pid in terminated_pids {
            let _ = context.stdout.write(
                format!(
                    "SUCCESS: The process \"{}\" with PID {terminated_pid} has been terminated.\n",
                    image.as_deref().unwrap_or_default()
                )
                .as_bytes(),
            );
        }
        Ok(ExitStatus::SUCCESS)
    }
}

// Keeps trait imports used by the shared signatures.
#[allow(unused_imports)]
use Input as _Input;
