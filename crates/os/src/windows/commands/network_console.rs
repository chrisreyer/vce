//! Windows network console commands: `ipconfig` and `netstat` (spec §40).
//!
//! Both read the Windows network state: `ipconfig` reports the Ethernet
//! adapter configuration, `netstat` the service listeners.

use crate::OsError;
use crate::runtime::ExitStatus;
use crate::windows::command::{WindowsCommand, WindowsCommandContext};

/// The `ipconfig` command: the adapter configuration.
pub struct Ipconfig;

impl WindowsCommand for Ipconfig {
    fn name(&self) -> &'static str {
        "ipconfig"
    }

    fn execute(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        if context.argv.len() > 1 {
            let _ = context
                .stderr
                .write(b"ERROR: Invalid parameter. Type \"ipconfig /?\" for help.\n");
            return Ok(ExitStatus::FAILURE);
        }
        let actor = Some(context.actor);
        let _ = context.stdout.write(b"Windows IP Configuration\n\n\n");
        let network = context.os.network()?;
        let mut printed = false;
        for interface in network.interfaces(actor)? {
            if interface.name == "lo" {
                continue;
            }
            printed = true;
            let _ = context.stdout.write(
                format!(
                    "Ethernet adapter {name}:\n\n   Connection-specific DNS Suffix  . : \n   Link-local IPv6 Address . . . . . : fe80::7c8a:1b2f:9d3e:4f5a%11\n   IPv4 Address. . . . . . . . . . . : {address}\n   Subnet Mask . . . . . . . . . . . : {netmask}\n   Default Gateway . . . . . . . . . : {gateway}\n",
                    name = interface.name,
                    address = interface.address,
                    netmask = interface.netmask,
                    gateway = interface.gateway
                )
                .as_bytes(),
            );
        }
        if !printed {
            let _ = context.stdout.write(b"Media disconnected\n");
        }
        Ok(ExitStatus::SUCCESS)
    }
}

/// The `netstat` command: active connections and listeners.
pub struct Netstat;

impl WindowsCommand for Netstat {
    fn name(&self) -> &'static str {
        "netstat"
    }

    fn execute(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let _ = context.stdout.write(b"Active Connections\n\n");
        let actor = Some(context.actor);
        let network = context.os.network()?;
        let _ = context
            .stdout
            .write(b"  Proto  Local Address          Foreign Address        State\n");
        for listener in network.listeners(actor)? {
            let local = format!("{}:{}", listener.address, listener.port);
            let _ = context.stdout.write(
                format!(
                    "  {:<5} {:<21} {:<21} {}\n",
                    listener.protocol.to_uppercase(),
                    local,
                    "0.0.0.0:0",
                    listener.state
                )
                .as_bytes(),
            );
        }
        Ok(ExitStatus::SUCCESS)
    }
}
