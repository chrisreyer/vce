//! The `ifconfig` command (Linux, spec §40).

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Displays or configures network interfaces from the virtual network state.
pub struct Ifconfig;

impl Command for Ifconfig {
    fn name(&self) -> &'static str {
        "ifconfig"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let actor = Some(context.credentials.actor());
        let network = context.os.network()?;
        let args: Vec<String> = context.argv.iter().skip(1).cloned().collect();

        match args.as_slice() {
            [] => {
                for interface in network.interfaces(actor)? {
                    render_interface(context, &interface);
                }
            }
            [name] => {
                let Some(interface) = network.interface(actor, name)? else {
                    let _ = context
                        .stderr
                        .write(format!("ifconfig: {name}: unknown interface\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                };
                render_interface(context, &interface);
            }
            [name, address, rest @ ..] => {
                // Configuration is privileged, as on real systems.
                if !context.credentials.is_root() {
                    let _ = context
                        .stderr
                        .write(b"ifconfig: permission denied (configuration requires root)\n");
                    return Ok(ExitStatus::FAILURE);
                }
                let netmask = if rest.first().is_some_and(|arg| arg == "netmask") {
                    rest.get(1)
                        .cloned()
                        .unwrap_or_else(|| "255.255.255.0".to_owned())
                } else {
                    "255.255.255.0".to_owned()
                };
                network.set_interface(actor, name, address, &netmask)?;
                let _ = context
                    .stdout
                    .write(format!("ifconfig: configured {name}\n").as_bytes());
            }
        }
        Ok(ExitStatus::SUCCESS)
    }
}

/// Renders one interface in `ifconfig` style.
fn render_interface(
    context: &mut CommandContext<'_, '_, '_, '_>,
    interface: &crate::network::Interface,
) {
    let flags = if interface.name == "lo" {
        "73<UP,LOOPBACK,RUNNING>"
    } else {
        "4163<UP,BROADCAST,RUNNING,MULTICAST>"
    };
    let _ = context
        .stdout
        .write(format!("{}: flags={} mtu 65536\n", interface.name, flags).as_bytes());
    let _ = context.stdout.write(
        format!(
            "        inet {} netmask {}\n",
            interface.address, interface.netmask
        )
        .as_bytes(),
    );
}
