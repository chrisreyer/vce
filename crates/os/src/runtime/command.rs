//! The [`Command`] trait and its execution context.

use std::fmt;

use engine::{Input, Output, VirtualPath};

use crate::environment::Environment;
use crate::error::OsError;
use crate::security::credentials::Credentials;
use crate::unix::unix_os::UnixOs;

use super::exit_status::ExitStatus;

/// A command's execution result: the exit status, or a runtime error.
pub type CommandResult = Result<ExitStatus, OsError>;

/// A command implementation (spec §20).
///
/// Commands are genuine implementations: they perform actual operations
/// against virtual state and must not return scripted results unrelated to
/// state. A command may belong to the shell, an OS family, an OS, or an
/// application. The Shell invokes commands through this trait without
/// knowing the implementation type.
pub trait Command: Send + Sync {
    /// The command's canonical name (for example `"ls"`), used in messages
    /// and `ps` output.
    fn name(&self) -> &'static str;

    /// Executes the command with the given arguments and I/O.
    fn execute(&self, context: &mut CommandContext<'_, '_>) -> CommandResult;
}

/// Everything a command invocation can access (spec §16, §20).
///
/// The runtime constructs one context per invocation: the OS, the session
/// credentials, the working directory, the argument vector (program name in
/// `argv[0]`), the environment, the three standard streams, and — when the
/// invocation owns a terminal — the terminal itself.
///
/// The OS reference carries its own lifetime (`'os`); the remaining
/// references share `'a`, so callers can pass short-lived streams and
/// terminals without tying them to the runtime's lifetime.
pub struct CommandContext<'os, 'a> {
    /// The Unix OS the command runs on.
    pub os: &'os UnixOs,
    /// The session's credentials (subject to authorization).
    pub credentials: &'a Credentials,
    /// The working directory the command resolves relative paths against.
    pub cwd: &'a VirtualPath,
    /// The argument vector: `argv[0]` is the program name as invoked.
    pub argv: &'a [String],
    /// The environment, including per-user variables.
    pub environment: &'a Environment,
    /// Standard input.
    pub stdin: &'a mut dyn Input,
    /// Standard output.
    pub stdout: &'a mut dyn Output,
    /// Standard error.
    pub stderr: &'a mut dyn Output,
    /// The terminal, when the invocation owns one.
    pub terminal: Option<&'a mut dyn terminal::Terminal>,
}

impl CommandContext<'_, '_> {
    /// Resolves a path argument: absolute paths are used directly, relative
    /// paths are joined onto the working directory.
    pub fn resolve_path(&self, argument: &str) -> Result<VirtualPath, OsError> {
        if let Ok(absolute) = argument.parse::<VirtualPath>() {
            return Ok(absolute);
        }
        let name = engine::Name::new(argument)
            .map_err(|_| OsError::InvalidPathArgument(argument.to_owned()))?;
        Ok(self.cwd.join(&name))
    }

    /// Returns the argument at `index`, or a usage error.
    pub fn argument(&self, index: usize) -> Result<&str, OsError> {
        self.argv
            .get(index)
            .map(String::as_str)
            .ok_or_else(|| OsError::MissingArgument {
                command: self
                    .argv
                    .first()
                    .map(String::as_str)
                    .unwrap_or("?")
                    .to_owned(),
                index,
            })
    }
}

impl fmt::Debug for CommandContext<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandContext")
            .field("os", &self.os.name())
            .field("credentials", &self.credentials.username())
            .field("cwd", &self.cwd)
            .field("argv", &self.argv)
            .finish_non_exhaustive()
    }
}
