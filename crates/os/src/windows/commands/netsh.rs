//! The `netsh` command: Windows firewall configuration over the
//! shared firewall state.
//!
//! `netsh advfirewall` reads and mutates the same state model as `ufw` on
//! Linux: the enabled flag and named rules, with real Windows output.

use crate::OsError;
use crate::firewall::Rule;
use crate::runtime::ExitStatus;
use crate::windows::command::{WindowsCommand, WindowsCommandContext};

/// Usage line of the `set allprofiles state` form.
const USAGE_SET_STATE: &[u8] = b"Usage: netsh advfirewall set allprofiles state on|off\n";

/// Usage line of the `firewall add rule` form.
const USAGE_ADD_RULE: &[u8] =
    b"Usage: netsh advfirewall firewall add rule name=<name> dir=in|out action=allow|block [protocol=TCP|UDP] [localport=<port>]\n";

/// The `netsh` command.
pub struct Netsh;

impl WindowsCommand for Netsh {
    fn name(&self) -> &'static str {
        "netsh"
    }

    fn execute(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        if !context.argv.get(1).is_some_and(|arg| arg == "advfirewall") {
            let _ = context.stderr.write(
                b"Usage: netsh advfirewall set allprofiles state on|off\n       netsh advfirewall show allprofiles [state]\n       netsh advfirewall firewall add rule name=<name> dir=in|out action=allow|block [protocol=TCP|UDP] [localport=<port>]\n       netsh advfirewall firewall delete rule name=<name>\n       netsh advfirewall firewall show rule name=all\n",
            );
            return Ok(ExitStatus::FAILURE);
        }
        match context.argv.get(2).map(String::as_str) {
            Some("set") => self.set(context),
            Some("show") => self.show(context),
            Some("firewall") => self.firewall(context),
            _ => {
                let _ = context.stderr.write(
                    b"Usage: netsh advfirewall set allprofiles state on|off\n       netsh advfirewall show allprofiles [state]\n       netsh advfirewall firewall add rule name=<name> dir=in|out action=allow|block [protocol=TCP|UDP] [localport=<port>]\n       netsh advfirewall firewall delete rule name=<name>\n       netsh advfirewall firewall show rule name=all\n",
                );
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}

impl Netsh {
    /// `netsh advfirewall set allprofiles state on|off`.
    fn set(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let args: Vec<String> = context.argv.iter().skip(3).cloned().collect();
        if !args.first().is_some_and(|arg| arg == "allprofiles")
            || !args.get(1).is_some_and(|arg| arg == "state")
        {
            let _ = context.stderr.write(USAGE_SET_STATE);
            return Ok(ExitStatus::FAILURE);
        }
        let enabled = match args.get(2).map(String::as_str) {
            Some("on") => true,
            Some("off") => false,
            _ => {
                let _ = context.stderr.write(USAGE_SET_STATE);
                return Ok(ExitStatus::FAILURE);
            }
        };
        // Changing firewall state requires administrative rights.
        context.require_administrator()?;
        context
            .os
            .firewall()?
            .set_enabled(Some(context.actor), enabled)?;
        let _ = context.stdout.write(b"Ok.\n");
        Ok(ExitStatus::SUCCESS)
    }

    /// `netsh advfirewall show allprofiles [state]`.
    fn show(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let args: Vec<String> = context.argv.iter().skip(3).cloned().collect();
        if !args.first().is_some_and(|arg| arg == "allprofiles") {
            let _ = context
                .stderr
                .write(b"Usage: netsh advfirewall show allprofiles [state]\n");
            return Ok(ExitStatus::FAILURE);
        }
        let state_only = args.get(1).is_some_and(|arg| arg == "state");
        let firewall = context.os.firewall()?;
        let enabled = firewall.is_enabled(Some(context.actor))?;
        let state = if enabled { "ON" } else { "OFF" };
        let mut output = String::new();
        for profile in ["Domain", "Private", "Public"] {
            output.push_str(&format!("{profile} Profile Settings:\n"));
            output.push_str(
                "----------------------------------------------------------------------\n",
            );
            output.push_str(&format!("State                                 {state}\n"));
            if !state_only {
                output
                    .push_str("Firewall Policy                       BlockInbound,AllowOutbound\n");
                output.push_str("LocalFirewallRules                    N/A (GPO store only)\n");
                output.push_str("LocalConSecRules                      N/A (GPO store only)\n");
                output.push_str("InboundUserNotification               Enable\n");
                output.push_str("RemoteManagement                      Disable\n");
                output.push_str("UnicastResponsesToMulticastBroadcast  Disable\n");
            }
            output.push('\n');
        }
        let _ = context.stdout.write(output.as_bytes());
        Ok(ExitStatus::SUCCESS)
    }

    /// `netsh advfirewall firewall <add|delete|show>`.
    fn firewall(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        match context.argv.get(3).map(String::as_str) {
            Some("add") => self.rule_add(context),
            Some("delete") => self.rule_delete(context),
            Some("show") => self.rule_show(context),
            _ => {
                let _ = context.stderr.write(
                    b"Usage: netsh advfirewall firewall add rule name=<name> dir=in|out action=allow|block [protocol=TCP|UDP] [localport=<port>]\n       netsh advfirewall firewall delete rule name=<name>\n       netsh advfirewall firewall show rule name=all\n",
                );
                Ok(ExitStatus::FAILURE)
            }
        }
    }

    fn rule_add(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let args: Vec<String> = context.argv.iter().skip(5).cloned().collect();
        let mut name: Option<String> = None;
        let mut action = String::new();
        let mut protocol = String::new();
        let mut port: Option<u16> = None;
        for argument in &args {
            if let Some(value) = argument.strip_prefix("name=") {
                name = Some(value.to_owned());
            } else if let Some(value) = argument.strip_prefix("action=") {
                action = value.to_ascii_lowercase();
            } else if let Some(value) = argument.strip_prefix("protocol=") {
                protocol = value.to_ascii_lowercase();
            } else if let Some(value) = argument.strip_prefix("localport=") {
                port = value.parse::<u16>().ok();
            } else if argument.strip_prefix("dir=").is_none() {
                let _ = context.stderr.write(USAGE_ADD_RULE);
                return Ok(ExitStatus::FAILURE);
            }
        }
        let Some(name) = name else {
            let _ = context.stderr.write(USAGE_ADD_RULE);
            return Ok(ExitStatus::FAILURE);
        };
        let action = match action.as_str() {
            "allow" => "ALLOW",
            "block" => "BLOCK",
            _ => {
                let _ = context.stderr.write(USAGE_ADD_RULE);
                return Ok(ExitStatus::FAILURE);
            }
        };
        let rule = Rule {
            port: port.unwrap_or(0),
            protocol: if protocol.is_empty() {
                "any".to_owned()
            } else {
                protocol
            },
            action: action.to_owned(),
            name,
            direction: String::new(),
        };
        // Changing firewall rules requires administrative rights.
        context.require_administrator()?;
        context
            .os
            .firewall()?
            .add_rule(Some(context.actor), &rule)?;
        let _ = context.stdout.write(b"Ok.\n");
        Ok(ExitStatus::SUCCESS)
    }

    fn rule_delete(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let args: Vec<String> = context.argv.iter().skip(5).cloned().collect();
        let Some(name) = args
            .iter()
            .find_map(|argument| argument.strip_prefix("name="))
        else {
            let _ = context
                .stderr
                .write(b"Usage: netsh advfirewall firewall delete rule name=<name>\n");
            return Ok(ExitStatus::FAILURE);
        };
        // Changing firewall rules requires administrative rights.
        context.require_administrator()?;
        if !context
            .os
            .firewall()?
            .remove_named_rule(Some(context.actor), name)?
        {
            let _ = context
                .stderr
                .write(b"No rules match the specified criteria.\n");
            return Ok(ExitStatus::FAILURE);
        }
        let _ = context.stdout.write(b"Ok.\n");
        Ok(ExitStatus::SUCCESS)
    }

    fn rule_show(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let args: Vec<String> = context.argv.iter().skip(5).cloned().collect();
        if !args.iter().any(|argument| argument == "name=all") {
            let _ = context
                .stderr
                .write(b"Usage: netsh advfirewall firewall show rule name=all\n");
            return Ok(ExitStatus::FAILURE);
        }
        let firewall = context.os.firewall()?;
        let rules = firewall.rules(Some(context.actor))?;
        if rules.is_empty() {
            let _ = context
                .stdout
                .write(b"No rules match the specified criteria.\n");
            return Ok(ExitStatus::SUCCESS);
        }
        let mut output = String::new();
        for rule in rules {
            output.push_str(&format!(
                "Rule Name:                            {}\n",
                rule.name
            ));
            output.push_str(
                "----------------------------------------------------------------------\n",
            );
            output.push_str("Enabled:                              Yes\n");
            output.push_str(&format!(
                "Direction:                            {}\n",
                if rule.direction.is_empty() {
                    "In"
                } else {
                    &rule.direction
                }
            ));
            output.push_str("Profiles:                             Domain,Private,Public\n");
            output.push_str("Grouping:                             \n");
            output.push_str("Local IP:                             Any\n");
            output.push_str("Remote IP:                            Any\n");
            output.push_str(&format!(
                "Protocol:                             {}\n",
                rule.protocol.to_uppercase()
            ));
            output.push_str(&format!(
                "Local Port:                           {}\n",
                if rule.port == 0 {
                    "Any".to_owned()
                } else {
                    rule.port.to_string()
                }
            ));
            output.push_str("Remote Port:                          Any\n");
            output.push_str("Edge traversal:                       No\n");
            output.push_str(&format!(
                "Action:                               {}\n",
                rule.action
            ));
            output.push('\n');
        }
        let _ = context.stdout.write(output.as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}
