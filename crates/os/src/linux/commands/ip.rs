//! The `ip` command (Linux, spec §40).

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Shows routing, devices, and addresses from the virtual network state.
pub struct Ip;

impl Command for Ip {
    fn name(&self) -> &'static str {
        "ip"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let subcommand = context.argv.get(1).map(String::as_str).unwrap_or("");
        let actor = Some(context.credentials.actor());
        let network = context.os.network()?;

        match subcommand {
            "addr" | "address" => {
                for interface in network.interfaces(actor)? {
                    if context
                        .argv
                        .get(2)
                        .is_some_and(|arg| arg != &interface.name)
                    {
                        continue;
                    }
                    let prefix = prefix_from(&interface.netmask);
                    let _ = context.stdout.write(
                        format!(
                            "{}: {}: <LOOPBACK,UP> mtu 65536\n",
                            interface_index(&interface.name),
                            interface.name
                        )
                        .as_bytes(),
                    );
                    let _ = context.stdout.write(
                        format!(
                            "    inet {}/{} scope host {}\n",
                            interface.address, prefix, interface.name
                        )
                        .as_bytes(),
                    );
                }
            }
            "link" => {
                for interface in network.interfaces(actor)? {
                    let _ = context.stdout.write(
                        format!(
                            "{}: {}: <LOOPBACK,UP> mtu 65536\n",
                            interface_index(&interface.name),
                            interface.name
                        )
                        .as_bytes(),
                    );
                }
            }
            _ => {
                let _ = context
                    .stderr
                    .write(b"ip: unsupported subcommand (addr, link)\n");
                return Ok(ExitStatus::FAILURE);
            }
        }
        Ok(ExitStatus::SUCCESS)
    }
}

/// The interface index (loopback is 1).
fn interface_index(name: &str) -> u32 {
    if name == "lo" { 1 } else { 2 }
}

/// The CIDR prefix for a netmask.
fn prefix_from(netmask: &str) -> u32 {
    netmask
        .split('.')
        .filter_map(|octet| octet.parse::<u8>().ok())
        .map(|octet| octet.count_ones())
        .sum()
}
