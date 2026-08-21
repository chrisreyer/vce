//! The `networksetup` command (macOS): network configuration, read from
//! the virtual network state.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The `networksetup` command.
pub struct Networksetup;

impl Command for Networksetup {
    fn name(&self) -> &'static str {
        "networksetup"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if context.argv.get(1).is_some_and(|flag| flag == "-getinfo") {
            let Some(name) = context.argv.get(2) else {
                let _ = context
                    .stderr
                    .write(b"** Error: The parameters were not valid.\n");
                return Ok(ExitStatus::FAILURE);
            };
            let actor = Some(context.credentials.actor());
            let network = context.os.network()?;
            let Some(interface) = network.interface(actor, name)? else {
                let _ = context.stderr.write(
                    format!("** Error: The parameters were not valid. The computer is not connected to {name}.\n").as_bytes(),
                );
                return Ok(ExitStatus::FAILURE);
            };
            let _ = context.stdout.write(
                format!(
                    "DHCP Configuration\nIP address: {}\nSubnet mask: {}\nRouter: {}\nIPv6: Automatic\nIPv6 IP address: none\nIPv6 Router: none\n",
                    interface.address, interface.netmask, interface.gateway
                )
                .as_bytes(),
            );
            return Ok(ExitStatus::SUCCESS);
        }
        let _ = context
            .stderr
            .write(b"** Error: The parameters were not valid.\n");
        Ok(ExitStatus::FAILURE)
    }
}
