//! The `reg` command: registry queries and mutations over the registry
//! hive files in the main tree, with real Windows output and errors.

use engine::ObjectId;

use crate::OsError;
use crate::runtime::ExitStatus;
use crate::windows::command::{WindowsCommand, WindowsCommandContext};
use crate::windows::registry::RegistryState;

/// The `reg` command.
pub struct Reg;

impl WindowsCommand for Reg {
    fn name(&self) -> &'static str {
        "reg"
    }

    fn execute(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let subcommand = context.argv.get(1).map(String::as_str).unwrap_or("");
        match subcommand.to_lowercase().as_str() {
            "query" => self.query(context),
            "add" => self.add(context),
            "delete" => self.delete(context),
            _ => {
                let _ = context.stderr.write(
                    b"ERROR: Invalid command line parameter.\n\nUsage:\n\nREG QUERY [ROOT\\]Key /v ValueName [/s]\nREG ADD [ROOT\\]Key /v ValueName [/t DataType] [/d Data] [/f]\nREG DELETE [ROOT\\]Key /v ValueName [/f]\n",
                );
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}

impl Reg {
    /// Parses a `[hive\]key` argument into `(hive, key_path)`.
    fn split_key(key: &str) -> Option<(String, String)> {
        let (hive, rest) = match key.split_once('\\') {
            Some((hive, rest)) => (hive.to_owned(), rest.to_owned()),
            None => (key.to_owned(), String::new()),
        };
        if !RegistryState::is_hive(&hive) {
            return None;
        }
        Some((hive, rest.replace('\\', "/")))
    }

    /// `reg query <key> [/v name] [/s]`.
    fn query(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let actor = Some(context.actor);
        let registry = context.os.registry()?;
        let Some(key_arg) = context.argv.get(2) else {
            let _ = context
                .stderr
                .write(b"ERROR: Invalid key name.\n\nType \"REG QUERY /?\" for usage.\n");
            return Ok(ExitStatus::FAILURE);
        };
        let Some((hive, path)) = Self::split_key(key_arg) else {
            let _ = context
                .stderr
                .write(b"ERROR: Invalid key name.\n\nType \"REG QUERY /?\" for usage.\n");
            return Ok(ExitStatus::FAILURE);
        };
        let mut value_name: Option<String> = None;
        let mut recursive = false;
        for argument in context.argv.iter().skip(3) {
            if argument == "/v" {
                value_name = context
                    .argv
                    .iter()
                    .skip(3)
                    .find(|value| *value != "/v")
                    .cloned();
            } else if argument == "/s" {
                recursive = true;
            }
        }
        let Some(key) = registry.key(actor, &hive, &path)? else {
            let _ = context.stderr.write(
                b"ERROR: The system was unable to find the specified registry key or value.\n",
            );
            return Ok(ExitStatus::FAILURE);
        };
        let display = format!(
            "{}\\{}",
            RegistryState::hive_display(&hive),
            path.replace('/', "\\")
        );
        if let Some(value_name) = value_name {
            let Some(value) = registry.value(actor, key, &value_name)? else {
                let _ = context.stderr.write(
                    b"ERROR: The system was unable to find the specified registry key or value.\n",
                );
                return Ok(ExitStatus::FAILURE);
            };
            let _ = context.stdout.write(
                format!(
                    "{}\n    {}    {}    {}\n",
                    display, value.name, value.value_type, value.data
                )
                .as_bytes(),
            );
            return Ok(ExitStatus::SUCCESS);
        }
        let mut output = format!("{display}\n");
        for value in registry.values(actor, key)? {
            output.push_str(&format!(
                "    {}    {}    {}\n\n",
                value.name, value.value_type, value.data
            ));
        }
        for subkey in registry.subkeys(actor, key)? {
            output.push_str(&format!("{display}\\{subkey}\n"));
        }
        if output == format!("{display}\n") {
            let _ = context.stderr.write(
                b"ERROR: The system was unable to find the specified registry key or value.\n",
            );
            return Ok(ExitStatus::FAILURE);
        }
        if recursive {
            output = format!("{display}\n");
            let mut stack: Vec<(ObjectId, String)> = vec![(key, display.clone())];
            while let Some((current, current_display)) = stack.pop() {
                for value in registry.values(actor, current)? {
                    output.push_str(&format!(
                        "    {}    {}    {}\n\n",
                        value.name, value.value_type, value.data
                    ));
                }
                for subkey in registry.subkeys(actor, current)? {
                    let child_display = format!("{current_display}\\{subkey}");
                    output.push_str(&format!("{child_display}\n"));
                    if let Ok(Some(child)) = registry.key(actor, &hive, &child_display) {
                        stack.push((child, child_display));
                    }
                }
            }
        }
        let _ = context.stdout.write(output.as_bytes());
        Ok(ExitStatus::SUCCESS)
    }

    /// `reg add <key> [/v name] [/t type] [/d data] [/f]`.
    fn add(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let actor = Some(context.actor);
        let registry = context.os.registry()?;
        let Some(key_arg) = context.argv.get(2) else {
            let _ = context
                .stderr
                .write(b"ERROR: Invalid key name.\n\nType \"REG ADD /?\" for usage.\n");
            return Ok(ExitStatus::FAILURE);
        };
        let Some((hive, path)) = Self::split_key(key_arg) else {
            let _ = context
                .stderr
                .write(b"ERROR: Invalid key name.\n\nType \"REG ADD /?\" for usage.\n");
            return Ok(ExitStatus::FAILURE);
        };
        let mut value_name: Option<String> = None;
        let mut value_type = "REG_SZ".to_owned();
        let mut data: Option<String> = None;
        let mut index = 0;
        let args: Vec<String> = context.argv.iter().skip(3).cloned().collect();
        while index < args.len() {
            match args[index].to_ascii_lowercase().as_str() {
                "/v" => {
                    index += 1;
                    value_name = args.get(index).cloned();
                }
                "/t" => {
                    index += 1;
                    if let Some(value) = args.get(index) {
                        value_type = value.to_ascii_uppercase();
                    }
                }
                "/d" => {
                    index += 1;
                    data = args.get(index).cloned();
                }
                "/f" | "/reg:32" | "/reg:64" => {}
                _ => {}
            }
            index += 1;
        }
        let Some(name) = value_name else {
            // No value name: create the key itself.
            match registry.create_key(actor, &hive, &path) {
                Ok(_) => {
                    let _ = context
                        .stdout
                        .write(b"The operation completed successfully.\n");
                    return Ok(ExitStatus::SUCCESS);
                }
                Err(_) => {
                    let _ = context
                        .stderr
                        .write(b"ERROR: Invalid key name.\n\nType \"REG ADD /?\" for usage.\n");
                    return Ok(ExitStatus::FAILURE);
                }
            }
        };
        let data = data.unwrap_or_default();
        match registry.set_value(actor, &hive, &path, &name, &value_type, &data) {
            Ok(()) => {
                let _ = context
                    .stdout
                    .write(b"The operation completed successfully.\n");
                Ok(ExitStatus::SUCCESS)
            }
            Err(_) => {
                let _ = context
                    .stderr
                    .write(b"ERROR: Invalid key name.\n\nType \"REG ADD /?\" for usage.\n");
                Ok(ExitStatus::FAILURE)
            }
        }
    }

    /// `reg delete <key> [/v name] [/f]`.
    fn delete(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let actor = Some(context.actor);
        let registry = context.os.registry()?;
        let Some(key_arg) = context.argv.get(2) else {
            let _ = context
                .stderr
                .write(b"ERROR: Invalid key name.\n\nType \"REG DELETE /?\" for usage.\n");
            return Ok(ExitStatus::FAILURE);
        };
        let Some((hive, path)) = Self::split_key(key_arg) else {
            let _ = context
                .stderr
                .write(b"ERROR: Invalid key name.\n\nType \"REG DELETE /?\" for usage.\n");
            return Ok(ExitStatus::FAILURE);
        };
        let mut value_name: Option<String> = None;
        let mut force = false;
        let args: Vec<String> = context.argv.iter().skip(3).cloned().collect();
        let mut index = 0;
        while index < args.len() {
            match args[index].to_ascii_lowercase().as_str() {
                "/v" => {
                    index += 1;
                    value_name = args.get(index).cloned();
                }
                "/f" => force = true,
                _ => {}
            }
            index += 1;
        }
        let Some(key) = registry.key(actor, &hive, &path)? else {
            let _ = context.stderr.write(
                b"ERROR: The system was unable to find the specified registry key or value.\n",
            );
            return Ok(ExitStatus::FAILURE);
        };
        let display = format!(
            "{}\\{}",
            RegistryState::hive_display(&hive),
            path.replace('/', "\\")
        );
        if let Some(name) = value_name {
            if !registry.delete_value(actor, key, &name)? {
                let _ = context.stderr.write(
                    b"ERROR: The system was unable to find the specified registry key or value.\n",
                );
                return Ok(ExitStatus::FAILURE);
            }
            let _ = context
                .stdout
                .write(b"The operation completed successfully.\n");
            return Ok(ExitStatus::SUCCESS);
        }
        if !force {
            let _ = context
                .stdout
                .write(format!("Delete the registry key {display} (Yes/No)? ").as_bytes());
            let mut answer = String::new();
            let confirmed = match context.stdin.read_line(&mut answer) {
                Ok(true) => {
                    let answer = answer.trim().to_ascii_lowercase();
                    answer == "y" || answer == "yes"
                }
                _ => true,
            };
            if !confirmed {
                return Ok(ExitStatus::SUCCESS);
            }
        }
        if registry.delete_key(actor, &hive, &path)? {
            let _ = context
                .stdout
                .write(b"The operation completed successfully.\n");
            Ok(ExitStatus::SUCCESS)
        } else {
            let _ = context.stderr.write(
                b"ERROR: The system was unable to find the specified registry key or value.\n",
            );
            Ok(ExitStatus::FAILURE)
        }
    }
}
