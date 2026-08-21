//! The `route` command (Linux, spec §40): the kernel routing table.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Displays the routing table derived from the virtual network state:
/// each interface contributes its network route (`lo` gives 127.0.0.0/8).
pub struct Route;

impl Command for Route {
    fn name(&self) -> &'static str {
        "route"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut numeric = false;
        for argument in context.argv.iter().skip(1) {
            match argument.as_str() {
                "-n" => numeric = true,
                "-e" | "-v" => {}
                other if other.starts_with('-') => {
                    let _ = context
                        .stderr
                        .write(format!("route: invalid option -- '{other}'\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                }
                _ => {
                    let _ = context.stderr.write(b"route: usage: route [-n]\n");
                    return Ok(ExitStatus::FAILURE);
                }
            }
        }
        let actor = Some(context.credentials.actor());
        let network = context.os.network()?;
        let _ = context
            .stdout
            .write(b"Kernel IP routing table\nDestination     Gateway         Genmask         Flags Metric Ref    Use Iface\n");
        for interface in network.interfaces(actor)? {
            let destination = if interface.name == "lo" {
                "127.0.0.0".to_owned()
            } else {
                network_address(&interface.address, &interface.netmask)
            };
            let (destination, gateway) = if numeric {
                (destination, "0.0.0.0".to_owned())
            } else {
                (
                    if destination == "127.0.0.0" {
                        "localhost".to_owned()
                    } else {
                        destination
                    },
                    "*".to_owned(),
                )
            };
            let _ = context.stdout.write(
                format!(
                    "{:<15} {:<15} {:<15} U      0      0        0 {}\n",
                    destination, gateway, interface.netmask, interface.name
                )
                .as_bytes(),
            );
        }
        Ok(ExitStatus::SUCCESS)
    }
}

/// The network address of an interface: the address with host bits zeroed.
fn network_address(address: &str, netmask: &str) -> String {
    let to_u32 = |text: &str| -> u32 {
        text.split('.').take(4).fold(0u32, |acc, part| {
            (acc << 8) | part.parse::<u32>().unwrap_or(0)
        })
    };
    let network = to_u32(address) & to_u32(netmask);
    format!(
        "{}.{}.{}.{}",
        (network >> 24) & 0xff,
        (network >> 16) & 0xff,
        (network >> 8) & 0xff,
        network & 0xff
    )
}
