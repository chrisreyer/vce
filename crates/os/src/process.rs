//! The OS-visible process representation.
//!
//! Processes are kernel state on a real machine: no file on disk holds the
//! process table (`ps` asks the kernel, not `/proc` entries), so the state
//! has no home in the main filesystem tree and lives in the OS's detached
//! `processes` namespace. An invocation is recorded as an object in that
//! namespace: its name is the pid, and every observable fact about it is
//! metadata extensions. This module is the single authoritative description
//! of that schema — the Unix and Windows runtimes create and finalize
//! process objects through it, and every command that observes or kills
//! processes (`ps`, `kill`, `tasklist`, `taskkill`, `Get-Process`,
//! `Stop-Process`) reads the same shape instead of restating the keys.

use engine::{ActorId, Engine, MetadataPatch, MetadataValue, Name, ObjectId};

use crate::OsError;

/// The metadata extension key holding the numeric process id.
pub const PID_KEY: &str = "pid";

/// The metadata extension key holding the user name of the session that
/// launched the process.
pub const USER_KEY: &str = "user";

/// The metadata extension key holding the executable name.
pub const EXECUTABLE_KEY: &str = "executable";

/// The metadata extension key holding the arguments after the program name.
pub const ARGUMENTS_KEY: &str = "arguments";

/// The metadata extension key holding the lifecycle state.
pub const STATE_KEY: &str = "state";

/// The metadata extension key holding the working directory.
pub const CWD_KEY: &str = "cwd";

/// The metadata extension key holding the virtual time the process started.
pub const START_KEY: &str = "start";

/// The metadata extension key holding the parent pid.
pub const PARENT_KEY: &str = "parent";

/// The metadata extension key holding the exit status, once completed.
pub const EXIT_STATUS_KEY: &str = "exit_status";

/// The metadata extension key holding the virtual time at which a
/// background process's work completes. Present only while it is pending.
pub const COMPLETION_KEY: &str = "completion_at";

/// The metadata extension key holding the exit status scheduled for a
/// background process, recorded when its outcome is computed (before its
/// completion time arrives).
pub const SCHEDULED_EXIT_KEY: &str = "scheduled_exit_status";

/// The state recorded while an invocation runs.
pub const STATE_RUNNING: &str = "running";

/// The state recorded once an invocation has finished.
pub const STATE_COMPLETED: &str = "completed";

/// The OS-visible view of one process object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Process {
    /// The process id (the object's name).
    pub pid: u32,
    /// The launching user's name.
    pub user: String,
    /// The executable name.
    pub executable: String,
    /// The arguments after the program name.
    pub arguments: String,
    /// The lifecycle state (`running` or `completed`).
    pub state: String,
    /// The working directory at launch.
    pub cwd: String,
}

impl Process {
    /// Reads the process an object represents.
    pub fn read(
        engine: &Engine,
        actor: Option<ActorId>,
        object: ObjectId,
    ) -> Result<Self, OsError> {
        let metadata = engine.metadata(actor, object)?;
        let unsigned = |key: &str| {
            metadata
                .extension(key)
                .and_then(|value| match value {
                    MetadataValue::Unsigned(number) => Some(*number as u32),
                    _ => None,
                })
                .unwrap_or(0)
        };
        let text = |key: &str| {
            metadata
                .extension(key)
                .and_then(|value| match value {
                    MetadataValue::String(text) => Some(text.clone()),
                    _ => None,
                })
                .unwrap_or_default()
        };
        Ok(Self {
            pid: unsigned(PID_KEY),
            user: text(USER_KEY),
            executable: text(EXECUTABLE_KEY),
            arguments: text(ARGUMENTS_KEY),
            state: text(STATE_KEY),
            cwd: text(CWD_KEY),
        })
    }

    /// The command line as a shell would display it (`ps` / `tasklist`
    /// join executable and arguments).
    pub fn command_line(&self) -> String {
        if self.arguments.is_empty() {
            self.executable.clone()
        } else {
            format!("{} {}", self.executable, self.arguments)
        }
    }
}

/// Creates a process object in the `processes` namespace.
///
/// The object is named by its pid and carries every observable attribute;
/// `finalize` records the outcome.
#[allow(clippy::too_many_arguments)]
pub fn create(
    engine: &Engine,
    namespace: ObjectId,
    actor: Option<ActorId>,
    pid: u32,
    parent_pid: u32,
    user: &str,
    executable: &str,
    arguments: &str,
    cwd: &engine::VirtualPath,
    start: u64,
    options: engine::CreateOptions,
) -> Result<ObjectId, OsError> {
    let object = engine.create_directory_with_options(
        actor,
        namespace,
        Name::new(&pid.to_string())?,
        options,
    )?;
    let patch = MetadataPatch {
        extensions: [
            (
                PID_KEY.to_owned(),
                Some(MetadataValue::Unsigned(u64::from(pid))),
            ),
            (
                USER_KEY.to_owned(),
                Some(MetadataValue::String(user.to_owned())),
            ),
            (
                EXECUTABLE_KEY.to_owned(),
                Some(MetadataValue::String(executable.to_owned())),
            ),
            (
                ARGUMENTS_KEY.to_owned(),
                Some(MetadataValue::String(arguments.to_owned())),
            ),
            (
                STATE_KEY.to_owned(),
                Some(MetadataValue::String(STATE_RUNNING.to_owned())),
            ),
            (
                CWD_KEY.to_owned(),
                Some(MetadataValue::String(cwd.to_string())),
            ),
            (
                PARENT_KEY.to_owned(),
                Some(MetadataValue::Unsigned(u64::from(parent_pid))),
            ),
            (START_KEY.to_owned(), Some(MetadataValue::Unsigned(start))),
        ]
        .into(),
        ..MetadataPatch::default()
    };
    engine.update_metadata(actor, object, &patch)?;
    Ok(object)
}

/// Records the final state of a process object.
pub fn finalize(
    engine: &Engine,
    actor: Option<ActorId>,
    object: ObjectId,
    exit_status: u8,
) -> Result<(), OsError> {
    let patch = MetadataPatch {
        extensions: [
            (
                STATE_KEY.to_owned(),
                Some(MetadataValue::String(STATE_COMPLETED.to_owned())),
            ),
            (
                EXIT_STATUS_KEY.to_owned(),
                Some(MetadataValue::Unsigned(u64::from(exit_status))),
            ),
        ]
        .into(),
        ..MetadataPatch::default()
    };
    engine.update_metadata(actor, object, &patch)?;
    Ok(())
}

/// Schedules a background process's completion: the outcome is known now,
/// but the process stays `running` until the virtual clock reaches
/// `completion_ns`, when [`reconcile`] finalizes it.
pub fn schedule_completion(
    engine: &Engine,
    actor: Option<ActorId>,
    object: ObjectId,
    completion_ns: u64,
    exit_status: u8,
) -> Result<(), OsError> {
    let patch = MetadataPatch {
        extensions: [
            (
                COMPLETION_KEY.to_owned(),
                Some(MetadataValue::Unsigned(completion_ns)),
            ),
            (
                SCHEDULED_EXIT_KEY.to_owned(),
                Some(MetadataValue::Unsigned(u64::from(exit_status))),
            ),
        ]
        .into(),
        ..MetadataPatch::default()
    };
    engine
        .update_metadata(actor, object, &patch)
        .map_err(OsError::from)
}

/// Finalizes every scheduled background process whose completion time has
/// arrived. Observers call this before reporting, so `ps` and
/// the job table agree with the virtual clock.
pub fn reconcile(
    engine: &Engine,
    actor: Option<ActorId>,
    namespace: ObjectId,
) -> Result<(), OsError> {
    let now = engine.time().as_nanos();
    for (object, _) in list(engine, actor, namespace)? {
        let Ok(metadata) = engine.metadata(actor, object) else {
            continue;
        };
        let running = metadata.extension(STATE_KEY).is_some_and(
            |value| matches!(value, MetadataValue::String(state) if state == STATE_RUNNING),
        );
        if !running {
            continue;
        }
        let Some(due) = metadata
            .extension(COMPLETION_KEY)
            .and_then(|value| match value {
                MetadataValue::Unsigned(number) => Some(*number),
                _ => None,
            })
        else {
            continue;
        };
        if due > now {
            continue;
        }
        let code = metadata
            .extension(SCHEDULED_EXIT_KEY)
            .and_then(|value| match value {
                MetadataValue::Unsigned(number) => u8::try_from(*number).ok(),
                _ => None,
            })
            .unwrap_or(u8::MAX);
        finalize(engine, actor, object, code)?;
    }
    Ok(())
}

/// Every process in the namespace (object id and view), sorted by pid.
///
/// The object id is included so killers can delete exactly the object a
/// process represents; observers can ignore it.
pub fn list(
    engine: &Engine,
    actor: Option<ActorId>,
    namespace: ObjectId,
) -> Result<Vec<(ObjectId, Process)>, OsError> {
    let mut processes = Vec::new();
    for (_, object) in engine.list(actor, namespace)? {
        if let Ok(process) = Process::read(engine, actor, object) {
            processes.push((object, process));
        }
    }
    processes.sort_by_key(|(_, process)| process.pid);
    Ok(processes)
}

/// Finds a process object by pid, returning its object id.
pub fn find_by_pid(
    engine: &Engine,
    actor: Option<ActorId>,
    namespace: ObjectId,
    pid: u32,
) -> Result<Option<ObjectId>, OsError> {
    for (name, object) in engine.list(actor, namespace)? {
        if name.as_str() == pid.to_string() {
            return Ok(Some(object));
        }
    }
    Ok(None)
}
