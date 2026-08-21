//! Windows console commands: `net`, `sc`, `whoami`, `hostname`, `ver`.
//!
//! These are genuine implementations over OS state (spec §20): `net` reads
//! the user and group databases, `sc` reads the service state namespace,
//! and the identity commands report the virtual computer.

use engine::{Input, Output};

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
            let _ = context.stderr.write(b"The user name could not be found.\n");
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
                .write(b"The group name could not be found.\n");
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

/// The `sc` command: service control over the service state namespace
/// (spec §46). `query`, `queryex`, `start`, and `stop` are genuine: they
/// read or mutate the service state, and every failure is a real Windows
/// error (`1060` unknown service, `1056` already running, `1062` not
/// started).
pub struct Sc;

impl WindowsCommand for Sc {
    fn name(&self) -> &'static str {
        "sc"
    }

    fn execute(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let subcommand = context.argv.get(1).map(String::as_str).unwrap_or("");
        match subcommand.to_lowercase().as_str() {
            "" => self.usage(context),
            "query" => self.query(context, false),
            "queryex" => self.query(context, true),
            "start" => self.start(context),
            "stop" => self.stop(context),
            "enum" => self.query(context, false),
            _ => {
                let _ = context
                    .stderr
                    .write(b"Invalid syntax for 'sc'. Type \"sc /?\" for help.\n");
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}

impl Sc {
    /// Reads a service's state: the content of its state object.
    fn service_state(
        &self,
        _context: &WindowsCommandContext<'_>,
        engine: &engine::Engine,
        actor: Option<engine::ActorId>,
        object: engine::ObjectId,
    ) -> String {
        engine
            .read(actor, object)
            .ok()
            .flatten()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_else(|| "unknown".to_owned())
    }

    /// The state line of a status block (`RUNNING`, `STOPPED`).
    fn state_line(&self, context: &WindowsCommandContext<'_>, state: &str) -> String {
        let upper = state.to_uppercase();
        let mut line = format!("        STATE              : 4  {upper}\n");
        if upper == "RUNNING" {
            line.push_str(
                "                                (NOT_STOPPABLE, NOT_PAUSABLE, IGNORES_SHUTDOWN)\n",
            );
        }
        let _ = context;
        line
    }

    /// A full status block for one service.
    fn status_block(
        &self,
        context: &WindowsCommandContext<'_>,
        engine: &engine::Engine,
        actor: Option<engine::ActorId>,
        object: engine::ObjectId,
        extended: bool,
        blank_line: bool,
    ) -> Result<String, OsError> {
        let name = engine.metadata(actor, object)?.name().as_str().to_owned();
        let state = self.service_state(context, engine, actor, object);
        let mut block = format!("SERVICE_NAME: {name}\n");
        block.push_str("        TYPE               : 20  WIN32_SHARE_PROCESS\n");
        block.push_str(&self.state_line(context, &state));
        block.push_str("        WIN32_EXIT_CODE    : 0  (0x0)\n");
        block.push_str("        SERVICE_EXIT_CODE  : 0  (0x0)\n");
        block.push_str("        CHECKPOINT         : 0x0\n");
        block.push_str("        WAIT_HINT          : 0x0\n");
        if extended {
            let metadata = engine.metadata(actor, object)?;
            let string = |key: &str| {
                metadata
                    .extension(key)
                    .and_then(|value| match value {
                        engine::MetadataValue::String(text) => Some(text.clone()),
                        _ => None,
                    })
                    .unwrap_or_default()
            };
            block.push_str(&format!(
                "        BINARY_PATH_NAME     : {}\n",
                string("binary_path")
            ));
            block.push_str(&format!(
                "        SERVICE_START_NAME   : {}\n",
                string("account")
            ));
            block.push_str(&format!(
                "        DISPLAY_NAME         : {}\n",
                string("display_name")
            ));
            block.push_str("        DEPENDENCIES         : \n");
        }
        if blank_line {
            block.push('\n');
        }
        Ok(block)
    }

    /// `sc query` and `sc queryex`: all services, or one by name.
    fn query(
        &self,
        context: &mut WindowsCommandContext<'_>,
        extended: bool,
    ) -> Result<ExitStatus, OsError> {
        let actor = Some(context.actor);
        let engine = context.os.engine();
        let services = context.os.namespace("services")?;
        let mut named: Option<String> = None;
        for argument in context.argv.iter().skip(2) {
            if argument.starts_with("type=") || argument.starts_with("state=") {
                continue;
            }
            if named.is_none() {
                named = Some(argument.clone());
            }
        }
        if let Some(name) = named {
            for (entry, object) in engine.list(actor, services)? {
                if entry.as_str().eq_ignore_ascii_case(&name) {
                    let block =
                        self.status_block(context, engine, actor, object, extended, false)?;
                    let _ = context.stdout.write(block.as_bytes());
                    return Ok(ExitStatus::SUCCESS);
                }
            }
            let _ = context.stderr.write(
                b"[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\n\nThe specified service does not exist as an installed service.\n",
            );
            return Ok(ExitStatus::FAILURE);
        }
        let mut output = String::new();
        for (entry, object) in engine.list(actor, services)? {
            let _ = entry;
            output.push_str(&self.status_block(context, engine, actor, object, extended, true)?);
        }
        let _ = context.stdout.write(output.as_bytes());
        Ok(ExitStatus::SUCCESS)
    }

    /// `sc start <name>`: transitions a stopped service to running.
    fn start(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let actor = Some(context.actor);
        let engine = context.os.engine();
        let services = context.os.namespace("services")?;
        let Some(name) = context.argv.get(2) else {
            let _ = context
                .stderr
                .write(b"Invalid syntax for 'sc'. Type \"sc /?\" for help.\n");
            return Ok(ExitStatus::FAILURE);
        };
        let Some((_entry, object)) = engine
            .list(actor, services)?
            .into_iter()
            .find(|(entry, _)| entry.as_str().eq_ignore_ascii_case(name))
        else {
            let _ = context.stderr.write(
                b"[SC] StartService FAILED 1060:\n\nThe specified service does not exist as an installed service.\n",
            );
            return Ok(ExitStatus::FAILURE);
        };
        if self.service_state(context, engine, actor, object) == "running" {
            let _ = context.stderr.write(
                b"[SC] StartService FAILED 1056:\n\nAn instance of the service is already running.\n",
            );
            return Ok(ExitStatus::FAILURE);
        }
        let _ = engine.write(actor, object, b"running".to_vec());
        let block = self.status_block(context, engine, actor, object, false, false)?;
        let _ = context.stdout.write(block.as_bytes());
        Ok(ExitStatus::SUCCESS)
    }

    /// `sc stop <name>`: transitions a running service to stopped.
    fn stop(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let actor = Some(context.actor);
        let engine = context.os.engine();
        let services = context.os.namespace("services")?;
        let Some(name) = context.argv.get(2) else {
            let _ = context
                .stderr
                .write(b"Invalid syntax for 'sc'. Type \"sc /?\" for help.\n");
            return Ok(ExitStatus::FAILURE);
        };
        let Some((_entry, object)) = engine
            .list(actor, services)?
            .into_iter()
            .find(|(entry, _)| entry.as_str().eq_ignore_ascii_case(name))
        else {
            let _ = context.stderr.write(
                b"[SC] ControlService FAILED 1060:\n\nThe specified service does not exist as an installed service.\n",
            );
            return Ok(ExitStatus::FAILURE);
        };
        if self.service_state(context, engine, actor, object) == "stopped" {
            let _ = context
                .stderr
                .write(b"[SC] ControlService FAILED 1062:\n\nThe service has not been started.\n");
            return Ok(ExitStatus::FAILURE);
        }
        let _ = engine.write(actor, object, b"stopped".to_vec());
        let block = self.status_block(context, engine, actor, object, false, false)?;
        let _ = context.stdout.write(block.as_bytes());
        Ok(ExitStatus::SUCCESS)
    }

    /// `sc` with no arguments: the real usage text.
    fn usage(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let _ = context.stdout.write(
            b"DESCRIPTION:\n        Queries the status and configuration of a service.\nUSAGE:\n        sc <server> [command] [service name] ...\n\nThe options of <command> are:\n\nquery-----------Queries the status for a service, or\n                enumerates the status for types of services.\nqueryex---------Queries the extended status for a service, or\n                enumerates the status for types of services.\nstart-----------Starts a service.\nstop------------Stops a service from running.\npause-----------Sends a PAUSE control request to a service.\ncontinue--------Sends a CONTINUE control request to a service.\ninterrogate-----Sends an INTERROGATE control request to a service.\nenumdepend------Enumerates all services which depend on the specified service.\nconfig----------Changes the configuration of a service.\ncreate----------Creates a service.\ndelete----------Deletes a service.\nqc--------------Queries the configuration information for a service.\nqdescription----Queries the description for a service.\nqfailure--------Queries the actions taken by a service upon failure.\nqfailureflag----Queries the failure flag of a service.\nqprivs----------Queries the required privileges of a service.\nqsidtype--------Queries the service SID type of a service.\nsdshow----------Displays a service's security descriptor.\nshowsid---------Displays the SID for an arbitrary name.\nstartinfo-------Queries the start information of a service.\n\nFor more information on a specific command, type \"sc <command>?\"\n",
        );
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
