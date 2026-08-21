//! The `dscl` command (macOS).

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Directory Service command line utility.
///
/// Not yet modeled: reports so honestly rather than faking output.
pub struct Dscl;

impl Command for Dscl {
    fn name(&self) -> &'static str {
        "dscl"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let _ = context
            .stderr
            .write(b"dscl: not yet implemented in this virtual system\n");
        Ok(ExitStatus::FAILURE)
    }
}
