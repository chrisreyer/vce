//! The shared honest stub command (spec §48).
//!
//! OS-specific tools that are not modeled yet are still present in the
//! virtual filesystem — they exist, are executable, and are found by `which`
//! — but honestly report that they are unimplemented and exit with a
//! failure status instead of pretending to produce real behavior. A single
//! implementation serves every OS family.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// A stub command for tools not yet modeled.
pub struct Stub {
    /// The tool's name, used in the message and as the command name.
    name: &'static str,
}

impl Stub {
    /// Creates a stub for a tool.
    pub const fn new(name: &'static str) -> Self {
        Self { name }
    }
}

impl Command for Stub {
    fn name(&self) -> &'static str {
        self.name
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let _ = context.stderr.write(
            format!(
                "{}: not yet implemented in this virtual system\n",
                self.name
            )
            .as_bytes(),
        );
        Ok(ExitStatus::FAILURE)
    }
}
