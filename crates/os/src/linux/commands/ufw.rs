//! The `ufw` firewall command (Linux).

use crate::OsError;
use crate::firewall::Rule;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The `ufw` firewall front-end over the OS's virtual firewall state.
pub struct Ufw;

impl Command for Ufw {
    fn name(&self) -> &'static str {
        "ufw"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let actor = Some(context.credentials.actor());
        let firewall = context.os.firewall()?;
        let args: Vec<String> = context.argv.iter().skip(1).cloned().collect();
        let subcommand = args.first().map(String::as_str).unwrap_or("");

        match subcommand {
            "" => {
                let _ = context.stderr.write(
                    b"ufw: missing subcommand (status, enable, disable, allow, deny, delete)\n",
                );
                Ok(ExitStatus::FAILURE)
            }
            "status" => {
                let verbose = args.get(1).is_some_and(|arg| arg == "verbose");
                let state_actor = Some(crate::unix::user::UserId::ROOT.actor_id());
                let enabled = firewall.is_enabled(state_actor)?;
                let status = if enabled { "active" } else { "inactive" };
                let _ = context
                    .stdout
                    .write(format!("Status: {status}\n").as_bytes());
                if enabled {
                    if verbose {
                        let _ = context.stdout.write(
                            b"Logging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\nNew profiles: skip\n\n",
                        );
                    }
                    let _ = context
                        .stdout
                        .write(b"To                         Action      From\n");
                    let _ = context
                        .stdout
                        .write(b"--                         ------      ----\n");
                    for rule in firewall.rules(state_actor)? {
                        let action = format!("{} IN", rule.action.to_ascii_uppercase());
                        let _ = context.stdout.write(
                            format!(
                                "{:<27}{:<12}Anywhere\n",
                                format!("{}/{}", rule.port, rule.protocol),
                                action,
                            )
                            .as_bytes(),
                        );
                        let _ = context.stdout.write(
                            format!(
                                "{:<27}{:<12}Anywhere (v6)\n",
                                format!("{}/{} (v6)", rule.port, rule.protocol),
                                action,
                            )
                            .as_bytes(),
                        );
                    }
                }
                Ok(ExitStatus::SUCCESS)
            }
            "enable" | "disable" => {
                if !context.credentials.is_root() {
                    let _ = context.stderr.write(b"ufw: permission denied\n");
                    return Ok(ExitStatus::FAILURE);
                }
                firewall.set_enabled(actor, subcommand == "enable")?;
                let message = if subcommand == "enable" {
                    "Firewall is active and enabled on system startup\n"
                } else {
                    "Firewall stopped and disabled on system startup\n"
                };
                let _ = context.stdout.write(message.as_bytes());
                Ok(ExitStatus::SUCCESS)
            }
            "allow" | "deny" => {
                if !context.credentials.is_root() {
                    let _ = context.stderr.write(b"ufw: permission denied\n");
                    return Ok(ExitStatus::FAILURE);
                }
                let Some(spec) = args.get(1) else {
                    let _ = context
                        .stderr
                        .write(format!("ufw: missing port after '{subcommand}'\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                };
                let rule = parse_rule_spec(spec, subcommand)?;
                firewall.add_rule(actor, &rule)?;
                let _ = context.stdout.write(b"Rule added\nRule added (v6)\n");
                Ok(ExitStatus::SUCCESS)
            }
            "delete" => {
                if !context.credentials.is_root() {
                    let _ = context.stderr.write(b"ufw: permission denied\n");
                    return Ok(ExitStatus::FAILURE);
                }
                let Some(spec) = args.get(1) else {
                    let _ = context.stderr.write(b"ufw: missing rule to delete\n");
                    return Ok(ExitStatus::FAILURE);
                };
                let rule = parse_rule_spec(spec, "allow")?;
                if firewall.remove_rule(actor, rule.port, &rule.protocol)? {
                    let _ = context.stdout.write(b"Rule deleted\n");
                    Ok(ExitStatus::SUCCESS)
                } else {
                    let _ = context.stderr.write(b"ufw: rule not found\n");
                    Ok(ExitStatus::FAILURE)
                }
            }
            _ => {
                let _ = context.stderr.write(
                    b"ufw: unsupported subcommand (status, enable, disable, allow, deny, delete)\n",
                );
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}

/// Parses a rule specification such as `80/tcp` or `53/udp`.
fn parse_rule_spec(spec: &str, action: &str) -> Result<Rule, OsError> {
    let (port_str, protocol) = match spec.split_once('/') {
        Some((port, protocol)) => (port, protocol.to_owned()),
        None => (spec, "any".to_owned()),
    };
    let port = port_str
        .parse::<u16>()
        .map_err(|_| OsError::InvalidPathArgument(spec.to_owned()))?;
    Ok(Rule {
        port,
        protocol,
        action: action.to_owned(),
        name: String::new(),
        direction: String::new(),
    })
}
