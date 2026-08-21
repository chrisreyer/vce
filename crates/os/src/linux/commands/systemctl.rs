//! The `systemctl` command (Linux).
//!
//! The virtual system is not booted with systemd, so `systemctl` behaves
//! exactly like the real tool on a host without systemd (for example a
//! container): it reports the failure to reach the bus and exits nonzero.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The `systemctl` command.
pub struct Systemctl;

impl Command for Systemctl {
    fn name(&self) -> &'static str {
        "systemctl"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let _ = context
            .stderr
            .write(b"System has not been booted with systemd as init system (PID 1). Can't operate.\nFailed to connect to bus: Host is down\n");
        Ok(ExitStatus::FAILURE)
    }
}
