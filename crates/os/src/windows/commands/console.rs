//! Windows console commands: `net`, `sc`, `whoami`, `hostname`, `ver`.
//!
//! These are genuine implementations over OS state: `net` reads
//! and mutates the user and group databases and the password policy, `sc`
//! controls the service state namespace, and the identity commands report
//! the virtual computer.

use engine::Input;

use crate::OperatingSystem;
use crate::error::OsError;
use crate::runtime::ExitStatus;
use crate::windows::command::{WindowsCommand, WindowsCommandContext};

/// The `sc` argument-validation message, printed by every subcommand that
/// is missing a required operand.
const SC_INVALID_SYNTAX: &[u8] = b"Invalid syntax for 'sc'. Type \"sc /?\" for help.\n";

/// The `net` command: user and group administration from the local
/// databases (`net user`, `net localgroup`, `net accounts`).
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
            "accounts" => self.accounts(context),
            "share" => self.share(context),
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
    /// `net user` with no arguments: the account list.
    fn user_list(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let users = context.os.users().users();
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
        Ok(ExitStatus::SUCCESS)
    }

    /// `net user <name>` with no options: the account detail block.
    fn user_detail(
        &self,
        context: &mut WindowsCommandContext<'_>,
        name: &str,
    ) -> Result<ExitStatus, OsError> {
        let Some(user) = context
            .os
            .users()
            .users()
            .into_iter()
            .find(|user| user.name().eq_ignore_ascii_case(name))
        else {
            let _ = context.stderr.write(b"The user name could not be found.\n");
            return Ok(ExitStatus::FAILURE);
        };
        let groups = context.os.groups();
        let memberships: Vec<String> = groups
            .iter()
            .filter(|group| {
                group
                    .members
                    .iter()
                    .any(|member| member.eq_ignore_ascii_case(user.name()))
            })
            .map(|group| group.name.clone())
            .collect();
        let _ = context.stdout.write(
            format!(
                "User name                    {}\nFull Name                    \nComment                      \nUser's comment                \nCountry/region code          000 (System Default)\nAccount active                {}\nAccount expires              Never\n\nPassword last set            1/1/2026 12:00:00 AM\nPassword expires             {}\nPassword changeable          1/1/2026 12:00:00 AM\nPassword required            No\n\nUser may change password      Yes\n\nWorkstations allowed         All\nLogon script                 \nUser profile                 \nHome directory               \nLast logon                   Never\nLogon hours allowed          All\n\nLocal Group Memberships      {}\nGlobal Group memberships     *None\n\nThe command completed successfully.\n",
                user.name(),
                if user.enabled() { "Yes" } else { "No" },
                if user.password_expires() { "1/1/2027 12:00:00 AM" } else { "Never" },
                memberships
                    .iter()
                    .map(|group| format!("*{group}"))
                    .collect::<Vec<_>>()
                    .join("       ")
            )
            .as_bytes(),
        );
        Ok(ExitStatus::SUCCESS)
    }

    /// `net user <name> <password>`: sets the password, validated against
    /// the password policy.
    fn user_set_password(
        &self,
        context: &mut WindowsCommandContext<'_>,
        name: &str,
        password: &str,
    ) -> Result<ExitStatus, OsError> {
        let policy = context.os.policy();
        if password.len() < policy.min_length as usize {
            let _ = context.stderr.write(
                b"The password does not meet the password policy requirements. Check the minimum password length, password complexity and password history requirements.\n\nMore help is available by typing NET HELPMSG 2245.\n",
            );
            return Ok(ExitStatus::FAILURE);
        }
        if !context.os.users().set_password(name, password) {
            let _ = context.stderr.write(b"The user name could not be found.\n");
            return Ok(ExitStatus::FAILURE);
        }
        let _ = context
            .stdout
            .write(b"The command completed successfully.\n");
        Ok(ExitStatus::SUCCESS)
    }

    /// `net user` and its mutations: add, delete, enable/disable, password.
    fn user(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let args: Vec<String> = context.argv.iter().skip(2).cloned().collect();
        if args.is_empty() {
            return self.user_list(context);
        }
        let name = args[0].clone();
        let mut password: Option<String> = None;
        let mut add = false;
        let mut delete = false;
        let mut active: Option<bool> = None;
        for argument in args.iter().skip(1) {
            let lower = argument.to_ascii_lowercase();
            if lower == "/add" {
                add = true;
            } else if lower == "/delete" {
                delete = true;
            } else if let Some(value) = lower.strip_prefix("/active:") {
                active = Some(matches!(value, "yes" | "YES"));
            } else if argument.starts_with('/') {
                let _ = context.stderr.write(
                    b"The syntax of this command is:\n\nNET USER [username [password | *] [options]] [/DOMAIN]\n        username         Name of the user account to add, delete, or modify.\n        password         Assign or change a password for the user account.\n        /ADD             Adds a user account to the user accounts database.\n        /DELETE          Removes a user account from the user accounts database.\n        /ACTIVE:{YES | NO}  Enables or disables the user account.\n\nNET HELP USER | more explains the command syntax in more detail.\n",
                );
                return Ok(ExitStatus::FAILURE);
            } else if password.is_none() {
                password = Some(argument.clone());
            }
        }
        // Mutating an account requires administrative rights, exactly as
        // the real `net user` requires an elevated token.
        if delete || add || active.is_some() || password.is_some() {
            context.require_administrator()?;
        }
        if delete {
            if !context.os.users().delete(&name) {
                let _ = context.stderr.write(b"The user name could not be found.\n");
                return Ok(ExitStatus::FAILURE);
            }
            let _ = context
                .stdout
                .write(b"The command completed successfully.\n");
            return Ok(ExitStatus::SUCCESS);
        }
        if add {
            if context.os.users().by_name(&name).is_some() {
                let _ = context
                    .stderr
                    .write(b"The user name already exists. Please choose another name.\n");
                return Ok(ExitStatus::FAILURE);
            }
            let password = password.unwrap_or_default();
            if password.len() < context.os.policy().min_length as usize {
                let _ = context.stderr.write(
                    b"The password does not meet the password policy requirements. Check the minimum password length, password complexity and password history requirements.\n\nMore help is available by typing NET HELPMSG 2245.\n",
                );
                return Ok(ExitStatus::FAILURE);
            }
            let user = crate::windows::WindowsUser::new(&name, context.os.users().next_rid())
                .with_password(&password)
                .with_enabled(active.unwrap_or(true));
            context.os.users().add(user)?;
            let _ = context
                .stdout
                .write(b"The command completed successfully.\n");
            return Ok(ExitStatus::SUCCESS);
        }
        if let Some(enabled) = active {
            if !context.os.users().set_enabled(&name, enabled) {
                let _ = context.stderr.write(b"The user name could not be found.\n");
                return Ok(ExitStatus::FAILURE);
            }
            let _ = context
                .stdout
                .write(b"The command completed successfully.\n");
            return Ok(ExitStatus::SUCCESS);
        }
        if let Some(password) = password {
            return self.user_set_password(context, &name, &password);
        }
        self.user_detail(context, &name)
    }

    /// `net localgroup` and `net localgroup <name>`.
    fn localgroup(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let args: Vec<String> = context.argv.iter().skip(2).cloned().collect();
        let Some(group_name) = args.first() else {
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
        let user_name = args.get(1);
        let add = args
            .iter()
            .any(|argument| argument.eq_ignore_ascii_case("/add"));
        let delete = args
            .iter()
            .any(|argument| argument.eq_ignore_ascii_case("/delete"));
        if let (Some(user_name), true) = (user_name, add || delete) {
            // Changing group membership requires administrative rights.
            context.require_administrator()?;
            if context.os.users().by_name(user_name).is_none() {
                let _ = context.stderr.write(b"The user name could not be found.\n");
                return Ok(ExitStatus::FAILURE);
            }
            match context.os.set_group_member(group_name, user_name, add) {
                Ok(true) => {}
                Ok(false) => {
                    let _ = context
                        .stderr
                        .write(b"The group name could not be found.\n");
                    return Ok(ExitStatus::FAILURE);
                }
                Err(error) => return Err(error),
            }
            let _ = context
                .stdout
                .write(b"The command completed successfully.\n");
            return Ok(ExitStatus::SUCCESS);
        }
        let Some(group) = context
            .os
            .groups()
            .into_iter()
            .find(|group| group.name.eq_ignore_ascii_case(group_name))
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

    /// `net accounts`: the password policy, and its setters.
    fn accounts(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let mut policy = context.os.policy();
        let mut mutated = false;
        for argument in context.argv.iter().skip(2) {
            let lower = argument.to_ascii_lowercase();
            let set = |key: &str| -> Option<u32> {
                let value = lower.strip_prefix(key)?.parse::<u32>().ok()?;
                Some(value)
            };
            if let Some(value) = set("/minpwlen:") {
                policy.min_length = value;
            } else if let Some(value) = set("/maxpwage:") {
                policy.max_age_days = value;
            } else if let Some(value) = set("/minpwage:") {
                policy.min_age_days = value;
            } else if let Some(value) = set("/uniquepw:") {
                policy.history = value;
            } else if let Some(value) = set("/lockoutthreshold:") {
                policy.lockout_threshold = value;
            } else if let Some(value) = set("/lockoutduration:") {
                policy.lockout_duration = value;
            } else if let Some(value) = set("/lockoutwindow:") {
                policy.lockout_window = value;
            } else if argument.starts_with('/') {
                let _ = context.stderr.write(
                    b"The syntax of this command is:\n\nNET ACCOUNTS [/FORCELOGOFF:{minutes | NO}] [/MINPWLEN:length] [/MAXPWAGE:{days | UNLIMITED}] [/MINPWAGE:days] [/LOCKOUTTHRESHOLD:count] [/LOCKOUTDURATION:{minutes | FOREVER}] [/LOCKOUTWINDOW:minutes]\n",
                );
                return Ok(ExitStatus::FAILURE);
            }
            mutated = true;
        }
        if mutated {
            context.os.set_policy(policy);
            let _ = context
                .stdout
                .write(b"The command completed successfully.\n");
            return Ok(ExitStatus::SUCCESS);
        }
        let _ = context.stdout.write(
            format!(
                "Force user logoff how long after time expires?:       Never\nMinimum password age (days):                          {}\nMaximum password age (days):                          {}\nMinimum password length:                              {}\nLength of password history maintained:                {}\nLockout threshold:                                    {}\nLockout duration (minutes):                           {}\nLockout observation window (minutes):                 {}\nComputer role:                                        SERVER\n\nThe command completed successfully.\n",
                policy.min_age_days,
                policy.max_age_days,
                policy.min_length,
                policy.history,
                if policy.lockout_threshold == 0 { "Never".to_owned() } else { policy.lockout_threshold.to_string() },
                if policy.lockout_duration == 0 { "Forever".to_owned() } else { policy.lockout_duration.to_string() },
                policy.lockout_window
            )
            .as_bytes(),
        );
        Ok(ExitStatus::SUCCESS)
    }

    /// `net share`: the share table and its mutations.
    fn share(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let actor = Some(context.actor);
        let engine = context.os.engine();
        let namespace = context.os.namespace("shares")?;
        let entries = engine.list(actor, namespace)?;
        let args: Vec<String> = context.argv.iter().skip(2).cloned().collect();
        let Some(argument) = args.first() else {
            let _ = context.stdout.write(
                b"Share name   Resource                        Remark\n-------------------------------------------------------------------------------\n",
            );
            for (name, object) in &entries {
                let metadata = engine.metadata(actor, *object)?;
                let text = |key: &str| {
                    metadata
                        .extension(key)
                        .and_then(|value| match value {
                            engine::MetadataValue::String(text) => Some(text.clone()),
                            _ => None,
                        })
                        .unwrap_or_default()
                };
                let _ = context.stdout.write(
                    format!(
                        "{:<12} {:<30} {}\n",
                        name.as_str(),
                        text("resource"),
                        text("remark")
                    )
                    .as_bytes(),
                );
            }
            let _ = context
                .stdout
                .write(b"\nThe command completed successfully.\n");
            return Ok(ExitStatus::SUCCESS);
        };
        if args.iter().any(|arg| arg.eq_ignore_ascii_case("/delete")) {
            let Some((name, object)) = entries
                .iter()
                .find(|(name, _)| name.as_str().eq_ignore_ascii_case(argument))
            else {
                let _ = context.stderr.write(b"The share name was not found.\n");
                return Ok(ExitStatus::FAILURE);
            };
            engine.delete(actor, *object)?;
            let _ = context
                .stdout
                .write(format!("{name} was deleted successfully.\n").as_bytes());
            return Ok(ExitStatus::SUCCESS);
        }
        let Some((name, resource)) = argument.split_once('=') else {
            let _ = context.stderr.write(
                b"The syntax of this command is:\n\nNET SHARE\n      sharename=drive:path [options]\n      sharename /DELETE\n",
            );
            return Ok(ExitStatus::FAILURE);
        };
        if entries
            .iter()
            .any(|(entry, _)| entry.as_str().eq_ignore_ascii_case(name))
        {
            let _ = context.stderr.write(b"The share name is already in use.\n");
            return Ok(ExitStatus::FAILURE);
        }
        let remark = args
            .iter()
            .find_map(|arg| arg.strip_prefix("/remark:"))
            .map(ToOwned::to_owned)
            .unwrap_or_default();
        let object = engine.create_directory(
            actor,
            namespace,
            engine::Name::new(name)
                .map_err(|_| crate::error::OsError::InvalidPathArgument(name.to_owned()))?,
        )?;
        let patch = engine::MetadataPatch {
            extensions: [
                (
                    "resource".to_owned(),
                    Some(engine::MetadataValue::String(resource.to_owned())),
                ),
                (
                    "remark".to_owned(),
                    Some(engine::MetadataValue::String(remark)),
                ),
            ]
            .into(),
            ..engine::MetadataPatch::default()
        };
        engine.update_metadata(actor, object, &patch)?;
        let _ = context
            .stdout
            .write(b"The command completed successfully.\n");
        Ok(ExitStatus::SUCCESS)
    }
}

/// The `sc` command: service control over the service state namespace.
/// `query`, `queryex`, `start`, `stop`, `config`, and `delete`
/// are genuine: they read or mutate the service state, and every failure is
/// a real Windows error.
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
            "config" => self.config(context),
            "delete" => self.delete(context),
            _ => {
                let _ = context.stderr.write(SC_INVALID_SYNTAX);
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}

impl Sc {
    /// The `services` namespace view of this OS.
    ///
    /// The view borrows only the OS, never the whole context, so commands
    /// can hold it while writing to the context's streams.
    fn services<'os>(
        &self,
        context: &WindowsCommandContext<'os>,
    ) -> Result<crate::windows::service_state::ServiceState<'os>, OsError> {
        context.os.service_state()
    }

    /// The `START_TYPE` line of a status block.
    fn start_type_line(&self, start_type: &str) -> &'static str {
        match start_type {
            "disabled" => "        START_TYPE         : 4  DISABLED\n",
            "demand" => "        START_TYPE         : 3  DEMAND_START\n",
            "system" => "        START_TYPE         : 1  SYSTEM_START\n",
            _ => "        START_TYPE         : 2  AUTO_START\n",
        }
    }

    /// The state line of a status block (`RUNNING`, `STOPPED`).
    fn state_line(&self, state: &str) -> String {
        let upper = state.to_uppercase();
        let mut line = format!("        STATE              : 4  {upper}\n");
        if upper == "RUNNING" {
            line.push_str(
                "                                (NOT_STOPPABLE, NOT_PAUSABLE, IGNORES_SHUTDOWN)\n",
            );
        }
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
        let services = self.services(context)?;
        let state = services.state(actor, object);
        let start_type = services.start_type(actor, object);
        let mut block = format!("SERVICE_NAME: {name}\n");
        block.push_str("        TYPE               : 20  WIN32_SHARE_PROCESS\n");
        block.push_str(self.start_type_line(&start_type));
        block.push_str(&self.state_line(&state));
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
        let _ = context;
        Ok(block)
    }

    /// Finds a service object by name.
    fn find_service(
        &self,
        context: &WindowsCommandContext<'_>,
        _engine: &engine::Engine,
        actor: Option<engine::ActorId>,
        name: &str,
    ) -> Result<Option<engine::ObjectId>, OsError> {
        self.services(context)?.find(actor, name)
    }

    /// `sc query` and `sc queryex`: all services, or one by name.
    fn query(
        &self,
        context: &mut WindowsCommandContext<'_>,
        extended: bool,
    ) -> Result<ExitStatus, OsError> {
        let actor = Some(context.actor);
        let engine = context.os.engine();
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
            let Some(object) = self.find_service(context, engine, actor, &name)? else {
                let _ = context.stderr.write(
                    b"[SC] EnumQueryServicesStatus:OpenService FAILED 1060:\n\nThe specified service does not exist as an installed service.\n",
                );
                return Ok(ExitStatus::FAILURE);
            };
            let block = self.status_block(context, engine, actor, object, extended, false)?;
            let _ = context.stdout.write(block.as_bytes());
            return Ok(ExitStatus::SUCCESS);
        }
        let mut output = String::new();
        for (_entry, object) in self.services(context)?.entries(actor)? {
            output.push_str(&self.status_block(context, engine, actor, object, extended, true)?);
        }
        let _ = context.stdout.write(output.as_bytes());
        Ok(ExitStatus::SUCCESS)
    }

    /// `sc start <name>`: transitions a stopped service to running.
    fn start(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let actor = Some(context.actor);
        let engine = context.os.engine();
        let Some(name) = context.argv.get(2) else {
            let _ = context.stderr.write(SC_INVALID_SYNTAX);
            return Ok(ExitStatus::FAILURE);
        };
        let Some(object) = self.find_service(context, engine, actor, name)? else {
            let _ = context.stderr.write(
                b"[SC] StartService FAILED 1060:\n\nThe specified service does not exist as an installed service.\n",
            );
            return Ok(ExitStatus::FAILURE);
        };
        if self.services(context)?.start_type(actor, object) == "disabled" {
            let _ = context.stderr.write(
                b"[SC] StartService FAILED 1058:\n\nThe service cannot be started, either because it is disabled or because it has no enabled devices associated with it.\n",
            );
            return Ok(ExitStatus::FAILURE);
        }
        if self.services(context)?.state(actor, object) == "running" {
            let _ = context.stderr.write(
                b"[SC] StartService FAILED 1056:\n\nAn instance of the service is already running.\n",
            );
            return Ok(ExitStatus::FAILURE);
        }
        self.services(context)?
            .set_state(actor, object, "running")?;
        let block = self.status_block(context, engine, actor, object, false, false)?;
        let _ = context.stdout.write(block.as_bytes());
        Ok(ExitStatus::SUCCESS)
    }

    /// `sc stop <name>`: transitions a running service to stopped.
    fn stop(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let actor = Some(context.actor);
        let engine = context.os.engine();
        let Some(name) = context.argv.get(2) else {
            let _ = context.stderr.write(SC_INVALID_SYNTAX);
            return Ok(ExitStatus::FAILURE);
        };
        let Some(object) = self.find_service(context, engine, actor, name)? else {
            let _ = context.stderr.write(
                b"[SC] ControlService FAILED 1060:\n\nThe specified service does not exist as an installed service.\n",
            );
            return Ok(ExitStatus::FAILURE);
        };
        if self.services(context)?.state(actor, object) == "stopped" {
            let _ = context
                .stderr
                .write(b"[SC] ControlService FAILED 1062:\n\nThe service has not been started.\n");
            return Ok(ExitStatus::FAILURE);
        }
        self.services(context)?
            .set_state(actor, object, "stopped")?;
        let block = self.status_block(context, engine, actor, object, false, false)?;
        let _ = context.stdout.write(block.as_bytes());
        Ok(ExitStatus::SUCCESS)
    }

    /// `sc config <name> start= <auto|demand|disabled>`: the start type.
    fn config(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let actor = Some(context.actor);
        let engine = context.os.engine();
        let Some(name) = context.argv.get(2) else {
            let _ = context.stderr.write(SC_INVALID_SYNTAX);
            return Ok(ExitStatus::FAILURE);
        };
        let Some(object) = self.find_service(context, engine, actor, name)? else {
            let _ = context.stderr.write(
                b"[SC] ChangeServiceConfig FAILED 1060:\n\nThe specified service does not exist as an installed service.\n",
            );
            return Ok(ExitStatus::FAILURE);
        };
        let mut start_type: Option<String> = None;
        let args: Vec<String> = context.argv.iter().skip(3).cloned().collect();
        for (index, argument) in args.iter().enumerate() {
            if argument == "start=" {
                start_type = args.get(index + 1).map(|value| value.to_ascii_lowercase());
            } else if let Some(value) = argument.strip_prefix("start=") {
                start_type = Some(value.to_ascii_lowercase());
            }
        }
        let Some(start_type) = start_type else {
            let _ = context.stderr.write(SC_INVALID_SYNTAX);
            return Ok(ExitStatus::FAILURE);
        };
        let canonical = match start_type.as_str() {
            "auto" => "auto",
            "demand" => "demand",
            "disabled" => "disabled",
            _ => {
                let _ = context
                    .stderr
                    .write(b"[SC] ChangeServiceConfig FAILED 87:\n\nThe parameter is incorrect.\n");
                return Ok(ExitStatus::FAILURE);
            }
        };
        self.services(context)?
            .set_start_type(actor, object, canonical)?;
        let _ = context
            .stdout
            .write(b"[SC] ChangeServiceConfig SUCCESS\n\nThe operation completed successfully.\n");
        Ok(ExitStatus::SUCCESS)
    }

    /// `sc delete <name>`: removes the service.
    fn delete(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let actor = Some(context.actor);
        let engine = context.os.engine();
        let Some(name) = context.argv.get(2) else {
            let _ = context.stderr.write(SC_INVALID_SYNTAX);
            return Ok(ExitStatus::FAILURE);
        };
        let Some(object) = self.find_service(context, engine, actor, name)? else {
            let _ = context.stderr.write(
                b"[SC] DeleteService FAILED 1072:\n\nThe specified service has already been deleted.\n",
            );
            return Ok(ExitStatus::FAILURE);
        };
        engine.delete(actor, object)?;
        let _ = context
            .stdout
            .write(b"[SC] DeleteService SUCCESS\n\nThe operation completed successfully.\n");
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
        if context
            .argv
            .get(1)
            .is_some_and(|argument| argument == "/all")
        {
            return self.all(context, &computer, &user);
        }
        let _ = context
            .stdout
            .write(format!("{computer}\\{user}\n").as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}

impl Whoami {
    /// `whoami /all`: the user and group information with SIDs.
    fn all(
        &self,
        context: &mut WindowsCommandContext<'_>,
        computer: &str,
        user: &str,
    ) -> Result<ExitStatus, OsError> {
        let domain = domain_sid(computer);
        let rid = context.actor.get();
        let groups = context.os.groups();
        let memberships: Vec<String> = groups
            .iter()
            .filter(|group| {
                group
                    .members
                    .iter()
                    .any(|member| member.eq_ignore_ascii_case(user))
            })
            .map(|group| group.name.clone())
            .collect();
        let mut rows = String::new();
        for name in ["Everyone", "Authenticated Users", "BUILTIN\\Users"] {
            let sid = match name {
                "Everyone" => "S-1-1-0",
                "Authenticated Users" => "S-1-5-11",
                _ => "S-1-5-32-545",
            };
            rows.push_str(&format!(
                "{:<38} {:<17} {:<12} Mandatory group, Enabled by default, Enabled group\n",
                name, "Well-known group", sid
            ));
        }
        if memberships
            .iter()
            .any(|member| member.eq_ignore_ascii_case("Administrators"))
        {
            rows.push_str(&format!(
                "{:<38} {:<17} {:<12} Mandatory group, Enabled by default, Enabled group, Group owner\n",
                "BUILTIN\\Administrators", "Alias", "S-1-5-32-544"
            ));
        }
        let _ = context.stdout.write(
            format!(
                "USER INFORMATION\n----------------\n\nUser Name           SID\n=================== =============================================\n{computer}\\{user} {domain}-{rid}\n\nGROUP INFORMATION\n-----------------\n\nGroup Name                           Type             SID          Attributes\n==================================== ================ ============ ==================================================\n{rows}\nPRIVILEGES INFORMATION\n----------------------\n\nPrivilege Name                Description                          State\n============================= ==================================== =======\nSeShutdownPrivilege           Shut down the system                 Disabled\nSeChangeNotifyPrivilege       Bypass traverse checking             Enabled\nSeUndockPrivilege             Remove computer from docking station Disabled\nSeIncreaseWorkingSetPrivilege Increase a process working set       Disabled\nSeTimeZonePrivilege           Change the time zone                 Disabled\n"
            )
            .as_bytes(),
        );
        Ok(ExitStatus::SUCCESS)
    }
}

/// The deterministic domain SID of the computer (`S-1-5-21-a-b-c`).
///
/// The three sub-authorities derive from the FNV-1a digest of the computer
/// name (the shared [`crate::windows::fnv1a64`] primitive), so the same
/// machine name always yields the same SID.
fn domain_sid(computer: &str) -> String {
    let hash = crate::windows::fnv1a64(computer.bytes());
    format!(
        "S-1-5-21-{}-{}-{}",
        (hash & 0xffff) as u32,
        ((hash >> 16) & 0xffff) as u32,
        ((hash >> 32) & 0xffff) as u32
    )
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
