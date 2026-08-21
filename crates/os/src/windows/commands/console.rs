//! Windows console commands: `net`, `sc`, `whoami`, `hostname`, `ver`.
//!
//! These are genuine implementations over OS state (spec §20): `net` reads
//! the user and group databases, `sc` reads the service state namespace,
//! and the identity commands report the virtual computer.

use engine::{Input, Output, VirtualPath};

use crate::OperatingSystem;
use crate::error::OsError;
use crate::runtime::ExitStatus;
use crate::windows::command::{WindowsCommand, WindowsCommandContext};

/// The `net` command: user and group administration from the local
/// databases (`net user`, `net localgroup`).
pub struct Net;

impl WindowsCommand for Net {
    fn name(&self) -> &'static str {
        "net"
    }

    fn execute(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let subcommand = context.argv.get(1).map(String::as_str).unwrap_or("");
        match subcommand.to_lowercase().as_str() {
            "user" => self.user(context),
            "localgroup" => self.localgroup(context),
            _ => {
                let _ = context
                    .stderr
                    .write(b"The syntax of this command is:\n\nNET [ ACCOUNTS | COMPUTER | CONFIG | CONTINUE | FILE | GROUP | HELP |\n      HELPMSG | LOCALGROUP | PAUSE | SESSION | SHARE | START |\n      STATISTICS | STOP | TIME | USER | USE ]\n");
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}

impl Net {
    /// `net user` and `net user <name>`.
    fn user(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let users = context.os.users().users();
        let Some(target) = context.argv.get(2) else {
            let computer = context
                .environment
                .get("COMPUTERNAME")
                .unwrap_or("VCE")
                .to_owned();
            let _ = context.stdout.write(
                format!("User accounts for \\\\{computer}\n\n-------------------------------------------------------------------------------\n").as_bytes(),
            );
            let mut names: Vec<&str> = users.iter().map(|user| user.name()).collect();
            names.sort();
            let mut line = String::new();
            for name in names {
                if line.chars().count() + name.len() + 1 > 60 {
                    let _ = context.stdout.write(format!("{line}\n").as_bytes());
                    line.clear();
                }
                line.push_str(name);
                line.push(' ');
            }
            if !line.is_empty() {
                let _ = context.stdout.write(format!("{line}\n").as_bytes());
            }
            let _ = context
                .stdout
                .write(b"\nThe command completed successfully.\n");
            return Ok(ExitStatus::SUCCESS);
        };
        let Some(user) = users
            .iter()
            .find(|user| user.name().eq_ignore_ascii_case(target))
        else {
            let _ = context
                .stderr
                .write(format!("The user name could not be found.\n").as_bytes());
            return Ok(ExitStatus::FAILURE);
        };
        let _ = context.stdout.write(
            format!(
                "User name                    {}\nFull Name                    \nComment                      \nUser's comment                \nCountry/region code          000 (System Default)\nAccount active                {}\nAccount expires              Never\n\nPassword last set            1/1/2026 12:00:00 AM\nPassword expires             Never\nPassword changeable          1/1/2026 12:00:00 AM\nPassword required            No\n\nUser may change password      Yes\n\nWorkstations allowed         All\nLogon script                 \nUser profile                 \nHome directory               \nLast logon                   Never\nLogon hours allowed          All\n\nLocal Group Memberships      *Administrators       *Users\nGlobal Group memberships     *None\n\nThe command completed successfully.\n",
                user.name(),
                if user.enabled() { "Yes" } else { "No" }
            )
            .as_bytes(),
        );
        Ok(ExitStatus::SUCCESS)
    }

    /// `net localgroup` and `net localgroup <name>`.
    fn localgroup(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let Some(target) = context.argv.get(2) else {
            let computer = context
                .environment
                .get("COMPUTERNAME")
                .unwrap_or("VCE")
                .to_owned();
            let _ = context.stdout.write(
                format!("Aliases for \\\\{computer}\n\n-------------------------------------------------------------------------------\n").as_bytes(),
            );
            for group in context.os.groups() {
                let _ = context
                    .stdout
                    .write(format!("*{}\n", group.name).as_bytes());
            }
            let _ = context
                .stdout
                .write(b"\nThe command completed successfully.\n");
            return Ok(ExitStatus::SUCCESS);
        };
        let Some(group) = context
            .os
            .groups()
            .iter()
            .find(|group| group.name.eq_ignore_ascii_case(target))
        else {
            let _ = context
                .stderr
                .write(format!("The group name could not be found.\n").as_bytes());
            return Ok(ExitStatus::FAILURE);
        };
        let _ = context.stdout.write(
            format!(
                "Alias name     {}\nComment        \nMembers\n\n-------------------------------------------------------------------------------\n",
                group.name
            )
            .as_bytes(),
        );
        for member in &group.members {
            let _ = context.stdout.write(format!("{member}\n").as_bytes());
        }
        let _ = context
            .stdout
            .write(b"\nThe command completed successfully.\n");
        Ok(ExitStatus::SUCCESS)
    }
}

/// The `sc` command: service control over the service state namespace.
pub struct Sc;

impl WindowsCommand for Sc {
    fn name(&self) -> &'static str {
        "sc"
    }

    fn execute(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let subcommand = context.argv.get(1).map(String::as_str).unwrap_or("");
        if !subcommand.eq_ignore_ascii_case("query") {
            let _ = context
                .stderr
                .write(b"sc: only the query subcommand is supported in this virtual system\n");
            return Ok(ExitStatus::FAILURE);
        }
        let actor = Some(context.actor);
        let services = context.os.namespace("services")?;
        let engine = context.os.engine();
        if let Some(name) = context.argv.get(2) {
            let path = "/services"
                .parse::<VirtualPath>()
                .expect("valid path")
                .join(&engine::Name::new(name).expect("valid service name"));
            let _ = path;
            // Find the service by listing the namespace.
            let mut found = false;
            for (entry, object) in engine.list(actor, services)? {
                if entry.as_str().eq_ignore_ascii_case(name) {
                    let state = engine
                        .read(actor, object)
                        .ok()
                        .flatten()
                        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                        .unwrap_or_else(|| "unknown".to_owned());
                    let _ = context.stdout.write(
                        format!(
                            "SERVICE_NAME: {}\n        TYPE               : 20  WIN32_SHARE_PROCESS\n        STATE              : 4  {}\n        WIN32_EXIT_CODE    : 0  (0x0)\n        SERVICE_EXIT_CODE  : 0  (0x0)\n        CHECKPOINT         : 0x0\n        WAIT_HINT          : 0x0\n",
                            entry.as_str(),
                            state.to_uppercase()
                        )
                        .as_bytes(),
                    );
                    found = true;
                    break;
                }
            }
            if !found {
                let _ = context.stderr.write(
                    format!("[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\n\nThe specified service does not exist as an installed service.\n")
                        .as_bytes(),
                );
                return Ok(ExitStatus::FAILURE);
            }
            return Ok(ExitStatus::SUCCESS);
        }
        for (entry, object) in engine.list(actor, services)? {
            let state = engine
                .read(actor, object)
                .ok()
                .flatten()
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                .unwrap_or_else(|| "unknown".to_owned());
            let _ = context.stdout.write(
                format!(
                    "SERVICE_NAME: {}\n        TYPE               : 20  WIN32_SHARE_PROCESS\n        STATE              : 4  {}\n        WIN32_EXIT_CODE    : 0  (0x0)\n        SERVICE_EXIT_CODE  : 0  (0x0)\n        CHECKPOINT         : 0x0\n        WAIT_HINT          : 0x0\n\n",
                    entry.as_str(),
                    state.to_uppercase()
                )
                .as_bytes(),
            );
        }
        Ok(ExitStatus::SUCCESS)
    }
}

/// The `whoami` command: `computer\\user`.
pub struct Whoami;

impl WindowsCommand for Whoami {
    fn name(&self) -> &'static str {
        "whoami"
    }

    fn execute(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let computer = context
            .environment
            .get("COMPUTERNAME")
            .unwrap_or("VCE")
            .to_owned();
        let user = context
            .os
            .users()
            .get(context.actor.get() as u32)
            .map(|user| user.name().to_owned())
            .unwrap_or_else(|| "Administrator".to_owned());
        let _ = context
            .stdout
            .write(format!("{computer}\\{user}\n").as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}

/// The `hostname` command: the computer name.
pub struct Hostname;

impl WindowsCommand for Hostname {
    fn name(&self) -> &'static str {
        "hostname"
    }

    fn execute(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let computer = context
            .environment
            .get("COMPUTERNAME")
            .unwrap_or("VCE")
            .to_owned();
        let _ = context.stdout.write(format!("{computer}\n").as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}

/// The `ver` command: the Windows version banner.
pub struct Ver;

impl WindowsCommand for Ver {
    fn name(&self) -> &'static str {
        "ver"
    }

    fn execute(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let _ = context
            .stdout
            .write(b"Microsoft Windows [Version 10.0.19045.4291]\n");
        Ok(ExitStatus::SUCCESS)
    }
}

// Keeps trait imports used by the shared signatures.
#[allow(unused_imports)]
use Input as _Input;
#[allow(unused_imports)]
use Output as _Output;
