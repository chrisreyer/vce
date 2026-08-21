//! The OS runtime: command execution machinery (spec §16).
//!
//! This module is **not part of the generic Engine**. It is OS-layer
//! machinery for active command invocations: exit status, the [`Command`]
//! trait, the executable binding and resolution model (spec §20–§23), and
//! the [`CommandRuntime`] that coordinates launches and keeps OS-visible
//! process state (spec §17, §38, §39).
//!
//! The Shell layer decides *how* commands are launched and coordinated
//! (spec §27); the runtime provides the mechanisms. Execution is sequential
//! and deterministic: each invocation runs to completion synchronously, and
//! the runtime records its outcome in the process namespace and the job
//! table. Background jobs complete immediately (in virtual time) and remain
//! queryable via `jobs`/`wait`; real concurrency can be layered on later
//! without changing this interface (spec §27).

mod command;
mod executable;
mod executor;
mod exit_status;
mod resolution;

pub use command::{Command, CommandContext};
pub use executable::{Executable, ResolvedExecutable, Shebang};
pub use executor::{CommandRuntime, Job, Launcher, ProcessState};
pub use exit_status::ExitStatus;
pub use resolution::{CommandResolution, resolve_path_name};
