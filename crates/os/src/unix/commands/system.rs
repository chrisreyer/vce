//! The `uname`, `hostname`, `whoami`, and `env` commands.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Prints system information derived from the virtual OS.
pub struct Uname;

impl Command for Uname {
    fn name(&self) -> &'static str {
        "uname"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let kernel = if context.os.name() == "macOS" {
            "Darwin"
        } else {
            "Linux"
        };
        // The machine name is a property of the virtual OS, not of the host
        // build (deterministic scenarios can pin it per OS).
        let arch = context.os.machine();
        let release = if kernel == "Darwin" {
            "24.3.0"
        } else {
            "6.8.0"
        };
        let nodename = crate::unix::unix_os::hostname(context.os);
        // The version text follows the flavor, like the kernel name: Ubuntu
        // reports its Ubuntu kernel version line, macOS its Darwin one.
        let version_text = if kernel == "Darwin" {
            "Darwin Kernel Version 24.3.0"
        } else {
            "Linux version 6.8.0-31-generic (buildd@lcy02-amd64-018) \
             (gcc (Ubuntu 13.2.0-23ubuntu4) 13.2.0, GNU ld (GNU Binutils for Ubuntu 2.42) 13.2.0) \
             #31-Ubuntu SMP PREEMPT_DYNAMIC Sat Apr 20 00:40:06 UTC 2024"
        };

        let mut show = Show::default();
        let mut all = false;
        let mut index = 1usize;
        while index < context.argv.len() {
            let argument = &context.argv[index];
            if argument == "-a" || argument == "--all" {
                all = true;
            } else if let Some(flags) = argument.strip_prefix('-')
                && !argument.starts_with("--")
            {
                // Combined short options, like `uname -srm`.
                for flag in flags.chars() {
                    match flag {
                        'a' => all = true,
                        's' => show.kernel = true,
                        'n' => show.nodename = true,
                        'r' => show.release = true,
                        'v' => show.version = true,
                        'm' => show.machine = true,
                        'p' => show.machine = true,
                        'o' => show.os = true,
                        other => {
                            let _ = context
                                .stderr
                                .write(format!("uname: illegal option -- {other}\n").as_bytes());
                            let _ = context.stderr.write(b"usage: uname [-amnprsv]\n");
                            return Ok(ExitStatus::USAGE);
                        }
                    }
                }
            } else {
                let _ = context
                    .stderr
                    .write(format!("uname: illegal option -- {argument}\n").as_bytes());
                let _ = context.stderr.write(b"usage: uname [-amnprsv]\n");
                return Ok(ExitStatus::USAGE);
            }
            index += 1;
        }
        let mut parts: Vec<&str> = Vec::new();
        if all {
            parts.push(kernel);
            parts.push(&nodename);
            parts.push(release);
            parts.push(version_text);
            parts.push(arch);
        } else {
            if show.kernel {
                parts.push(kernel);
            }
            if show.nodename {
                parts.push(&nodename);
            }
            if show.release {
                parts.push(release);
            }
            if show.version {
                parts.push(version_text);
            }
            if show.machine {
                parts.push(arch);
            }
            if show.os {
                parts.push(kernel);
            }
            if parts.is_empty() {
                parts.push(kernel);
            }
        }
        let _ = context
            .stdout
            .write(format!("{}\n", parts.join(" ")).as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}

/// Which `uname` fields to print.
#[derive(Default)]
struct Show {
    kernel: bool,
    nodename: bool,
    release: bool,
    version: bool,
    machine: bool,
    os: bool,
}

/// Prints the virtual host name.
pub struct Hostname;

impl Command for Hostname {
    fn name(&self) -> &'static str {
        "hostname"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let _ = context
            .stdout
            .write(format!("{}\n", crate::unix::unix_os::hostname(context.os)).as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}

/// Prints the effective user's name (`root` under `sudo`).
pub struct Whoami;

impl Command for Whoami {
    fn name(&self) -> &'static str {
        "whoami"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let uid = context.credentials.effective_uid();
        let name = context
            .os
            .users()
            .get(uid)
            .map_or_else(|| uid.get().to_string(), |user| user.name().to_owned());
        let _ = context.stdout.write(format!("{name}\n").as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}

/// Prints the environment, and executes a utility under a modified
/// environment when one is named (like real `env`).
pub struct Env;

impl Command for Env {
    fn name(&self) -> &'static str {
        "env"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        // `env [NAME=value ...] utility [arguments ...]`: assignments set
        // the environment for the utility's invocation; otherwise the
        // remaining arguments are variable names to print.
        let mut assignments: Vec<(String, String)> = Vec::new();
        let mut index = 1usize;
        while let Some(argument) = context.argv.get(index) {
            if let Some((key, value)) = argument.split_once('=') {
                assignments.push((key.to_owned(), value.to_owned()));
                index += 1;
            } else {
                break;
            }
        }

        if let Some(utility) = context.argv.get(index) {
            // Execute the utility with the modified environment.
            let mut environment = context.environment.clone();
            for (key, value) in &assignments {
                environment.set(key.clone(), value.clone());
            }
            let Some(launcher) = context.launcher.as_mut() else {
                let _ = context.stderr.write(b"env: no launcher available\n");
                return Ok(ExitStatus::FAILURE);
            };
            return match launcher.launch(
                &context.argv[index..],
                context.credentials,
                context.cwd,
                &environment,
                context.stdin,
                context.stdout,
                context.stderr,
                context
                    .terminal
                    .as_mut()
                    .map(|terminal| &mut **terminal as &mut dyn engine::Terminal),
            ) {
                Ok(status) => Ok(status),
                Err(_) => {
                    let _ = context
                        .stderr
                        .write(format!("env: {utility}: No such file or directory\n").as_bytes());
                    Ok(ExitStatus::FAILURE)
                }
            };
        }

        // No utility: print the requested variables, or the whole
        // environment when none are named.
        if assignments.is_empty() && index == 1 {
            for (key, value) in context.environment.iter() {
                let _ = context.stdout.write(format!("{key}={value}\n").as_bytes());
            }
            return Ok(ExitStatus::SUCCESS);
        }
        let mut exit_status = ExitStatus::SUCCESS;
        for (key, value) in &assignments {
            let _ = context.stdout.write(format!("{key}={value}\n").as_bytes());
            let _ = value;
            exit_status = ExitStatus::FAILURE;
        }
        Ok(exit_status)
    }
}
