//! The `netstat` command (Linux, spec §40): network connections.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Reports network state in `netstat` style.
///
/// The virtual network state currently models interfaces and service
/// listeners; the socket tables report what exists and nothing more.
pub struct Netstat;

impl Command for Netstat {
    fn name(&self) -> &'static str {
        "netstat"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        for argument in context.argv.iter().skip(1) {
            if argument == "-t" || argument == "-u" || argument == "-l" || argument == "-a" {
                continue;
            }
            let _ = context
                .stderr
                .write(format!("netstat: invalid option -- '{argument}'\n").as_bytes());
            return Ok(ExitStatus::FAILURE);
        }
        let actor = Some(context.credentials.actor());
        let network = context.os.network()?;
        let _ = context
            .stdout
            .write(b"Active Internet connections (servers and established)\nProto Recv-Q Send-Q Local Address           Foreign Address         State      \n");
        for listener in network.listeners(actor)? {
            let _ = context.stdout.write(
                format!(
                    "{:<5} {:>6} {:>6} {:<21} {:<21} {:<10}\n",
                    listener.protocol,
                    0,
                    0,
                    format!("{}:{}", listener.address, listener.port),
                    "0.0.0.0:*",
                    listener.state
                )
                .as_bytes(),
            );
        }
        let _ = context.stdout.write(
            b"Active UNIX domain sockets (servers and established)\nProto RefCnt Flags       Type       State         I-Node   Path\n",
        );
        Ok(ExitStatus::SUCCESS)
    }
}
