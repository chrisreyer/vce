//! Windows commands and their execution context.
//!
//! Windows commands are the Windows-layer counterpart of the Unix
//! [`crate::runtime::Command`]: genuine implementations that observe or
//! mutate virtual state, invoked by the PowerShell shell. The context is
//! Windows-flavored (an actor, not Unix credentials) and executes against
//! the Windows OS's own engine.

use engine::{ActorId, Input, Output, VirtualPath};

use crate::environment::Environment;
use crate::error::OsError;
use crate::runtime::ExitStatus;
use crate::windows::Windows;

/// Everything a Windows command invocation can access.
pub struct WindowsCommandContext<'a> {
    /// The Windows OS the command runs on.
    pub os: &'a Windows,
    /// The invoking account.
    pub actor: ActorId,
    /// The working directory.
    pub cwd: &'a VirtualPath,
    /// The argument vector: `argv[0]` is the command as invoked.
    pub argv: &'a [String],
    /// The environment.
    pub environment: &'a Environment,
    /// Standard input.
    pub stdin: &'a mut dyn Input,
    /// Standard output.
    pub stdout: &'a mut dyn Output,
    /// Standard error.
    pub stderr: &'a mut dyn Output,
}

impl WindowsCommandContext<'_> {
    /// Returns `true` when the invoking account holds administrative
    /// rights (the built-in Administrator or an Administrators member).
    pub fn is_administrator(&self) -> bool {
        self.os.is_administrator(self.actor)
    }

    /// Gates an administrative command: prints the real Windows denial and
    /// reports failure when the account is not an administrator.
    pub fn require_administrator(&mut self) -> Result<(), OsError> {
        if self.is_administrator() {
            return Ok(());
        }
        let _ = self.stderr.write(b"Access is denied.\n");
        Err(OsError::AccessDenied)
    }
}

/// A Windows command implementation.
pub trait WindowsCommand: Send + Sync {
    /// The command's canonical name (for example `"winget"`).
    fn name(&self) -> &'static str;

    /// Executes the command with the given arguments and I/O.
    fn execute(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError>;
}
