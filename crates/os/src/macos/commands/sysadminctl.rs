//! The `sysadminctl` command (macOS).

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// System administration control.
///
/// Not yet modeled: reports so honestly rather than faking output.
pub struct Sysadminctl;

impl Command for Sysadminctl {
    fn name(&self) -> &'static str {
        "sysadminctl"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let _ = context
            .stderr
            .write(b"sysadminctl: not yet implemented in this virtual system\n");
        Ok(ExitStatus::FAILURE)
    }
}
