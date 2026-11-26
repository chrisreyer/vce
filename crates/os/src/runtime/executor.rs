//! The command runtime: launches, job table, and process state.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use engine::{
    DetachedNamespace, Input, ObjectId, Operation, Output, Terminal, Timestamp, VirtualPath,
};

use crate::environment::Environment;
use crate::error::OsError;
use crate::security::credentials::Credentials;
use crate::unix::attrs::UnixAttrs;
use crate::unix::unix_os::UnixOs;

use super::command::{Command, CommandContext};
use super::executable::{Executable, ResolvedExecutable, Shebang};
use super::exit_status::ExitStatus;
use super::resolution::CommandResolution;

/// The deepest shebang chain permitted, mirroring the kernel's
/// `binfmt_script` recursion limit: `#!/a` where `/a` is itself `#!/b`
/// resolves only this many interpreter hops before failing cleanly.
const MAX_SHEBANG_DEPTH: u8 = 5;

/// The lifecycle state of a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessState {
    /// The invocation is active.
    Running,
    /// The invocation is suspended (for example a background job awaiting
    /// the foreground).
    Suspended,
    /// The invocation has finished.
    Completed,
}

impl ProcessState {
    /// The string form used in process metadata and `ps` output.
    pub fn as_str(self) -> &'static str {
        match self {
            ProcessState::Running => "running",
            ProcessState::Suspended => "suspended",
            ProcessState::Completed => "completed",
        }
    }
}

/// Lets a command launch further invocations.
///
/// The runtime implements this trait and passes itself to commands that may
/// re-enter execution (for example `sudo`, or the Shell when a script's
/// shebang names an interpreter). The command is responsible for any policy
/// checks (for example password authentication or sudo membership) before
/// delegating to the launcher.
///
/// The launcher re-resolves `argv[0]` and runs the resulting executable with
/// the given session identity and standard streams. The terminal is not
/// routed through the launcher: terminal ownership is the runtime's concern,
/// and the Shell routes streams and terminals.
pub trait Launcher {
    /// Launches an invocation and returns its exit status.
    ///
    /// `argv[0]` is re-resolved through the given credentials, environment,
    /// and working directory.
    #[allow(clippy::too_many_arguments)]
    fn launch<'a>(
        &mut self,
        argv: &'a [String],
        credentials: &'a Credentials,
        cwd: &'a VirtualPath,
        environment: &'a Environment,
        stdin: &'a mut dyn Input,
        stdout: &'a mut dyn Output,
        stderr: &'a mut dyn Output,
        terminal: Option<&'a mut dyn Terminal>,
    ) -> Result<ExitStatus, OsError>;

    /// Returns `true` when the launcher is available to this command.
    fn available(&self) -> bool;

    /// The OS-visible process namespace.
    ///
    /// Commands such as `ps` read it, and `kill` modifies it. The namespace
    /// handle is the runtime's: it is created at runtime construction and is
    /// stable for the runtime's lifetime.
    fn processes(&self) -> DetachedNamespace;

    /// Registers an executable object with its behavior.
    ///
    /// Package managers and `cp` use this to ensure newly created files are
    /// executable.
    fn register(&mut self, object: ObjectId, command: std::sync::Arc<dyn crate::runtime::Command>);

    /// Returns the behavior bound to an object, if any.
    fn binding(&self, object: ObjectId) -> Option<std::sync::Arc<dyn crate::runtime::Command>>;

    /// Leaves the currently executing process alive after its command
    /// returns.
    ///
    /// GUI launchers use this for applications whose user-visible launch
    /// command returns while the application remains in the process table.
    /// The process has no synthetic completion deadline; it stays running
    /// until an OS operation such as `kill` terminates it.
    fn retain_current_process(&mut self);
}

/// A recorded job: the runtime's table of launched invocations.
#[derive(Clone, Debug)]
pub struct Job {
    /// The process id.
    pub pid: u32,
    /// The lifecycle state. A background job stays `Running` until its
    /// scheduled completion time arrives (see `completion_at`), even
    /// though its outcome is already computed — the virtual clock decides
    /// when it is observable.
    pub state: ProcessState,
    /// The exit status, once computed.
    pub exit_status: Option<ExitStatus>,
    /// Whether the job was launched in the background.
    pub background: bool,
    /// The virtual time at which the job's work is done. A foreground
    /// invocation completes as it runs; a background invocation finishes
    /// at launch time plus the virtual duration its command consumed, and
    /// the session's clock does not move while launching it (real shells
    /// do not wait for `&`).
    pub completion_at: Timestamp,
    /// The command line as launched.
    pub command_line: String,
    /// The executable name.
    pub executable: String,
}

/// Coordinates command execution for a session.
///
/// The runtime owns the behavior bindings of executable objects, and the
/// job table. The process namespace is owned by the OS
/// and shared by every runtime, so `ps` and `kill` observe one consistent
/// process table; pids are allocated per-OS for the same reason. Execution
/// is sequential and deterministic: each invocation runs to completion
/// synchronously; background jobs likewise complete in virtual time and
/// remain queryable via the job table. The runtime also records every
/// invocation as a process object, so commands such as `ps` can observe it.
pub struct CommandRuntime<'os> {
    os: &'os UnixOs,
    processes: DetachedNamespace,
    bindings: std::sync::Arc<std::sync::Mutex<BTreeMap<ObjectId, Arc<dyn Command>>>>,
    jobs: BTreeMap<u32, Job>,
    /// The pid of the invocation currently executing on this runtime, so
    /// nested launches (for example `sudo`, `env`) record the real parent.
    current_pid: Option<u32>,
    /// Pids whose command behavior requested an open-ended lifetime.
    retained_processes: BTreeSet<u32>,
}

impl<'os> CommandRuntime<'os> {
    /// Creates a runtime over an OS.
    ///
    /// The process namespace is the OS's own, created once and shared by all
    /// runtimes.
    pub fn new(os: &'os UnixOs) -> Result<Self, OsError> {
        let processes = DetachedNamespace::new(os.namespace("processes")?);
        let bindings = os.commands_handle();
        Ok(Self {
            os,
            processes,
            bindings,
            jobs: BTreeMap::new(),
            current_pid: None,
            retained_processes: BTreeSet::new(),
        })
    }

    /// The root actor, used for OS-internal bookkeeping (process state is
    /// created on behalf of no single session).
    fn root_actor() -> engine::ActorId {
        crate::unix::user::UserId::ROOT.actor_id()
    }

    /// The OS the runtime executes against.
    pub fn os(&self) -> &'os UnixOs {
        self.os
    }

    /// Binds an executable object to its command behavior.
    pub fn register(&mut self, object: ObjectId, command: Arc<dyn Command>) {
        self.bindings
            .lock()
            .expect("bindings lock poisoned")
            .insert(object, command);
    }

    /// Registers many bindings at once.
    pub fn register_all(
        &mut self,
        bindings: impl IntoIterator<Item = (ObjectId, Arc<dyn Command>)>,
    ) {
        let mut map = self.bindings.lock().expect("bindings lock poisoned");
        for (object, command) in bindings {
            map.insert(object, command);
        }
    }

    /// The process namespace, for observation by commands such as `ps`.
    pub fn processes(&self) -> DetachedNamespace {
        self.processes
    }

    /// The recorded jobs, by pid.
    pub fn jobs(&self) -> &BTreeMap<u32, Job> {
        &self.jobs
    }

    /// Records a completed background job for an invocation that does not go
    /// through the launcher (for example a backgrounded shell builtin).
    ///
    /// Builtins consume no virtual time, so the job is recorded as done at
    /// the current instant with a success status — the same outcome
    /// [`CommandRuntime::execute_background`] produces for executables.
    pub fn record_background_job(&mut self, command_line: String, executable: String) -> u32 {
        let pid = self.os.allocate_pid();
        let now = self.os.engine().time();
        self.jobs.insert(
            pid,
            Job {
                pid,
                state: ProcessState::Completed,
                exit_status: Some(ExitStatus::SUCCESS),
                background: true,
                completion_at: now,
                command_line,
                executable,
            },
        );
        pid
    }

    /// Promotes background invocations whose scheduled completion time has
    /// arrived, and follows external finalizations (a `kill`): their process
    /// objects finish, and their job-table states follow the authoritative
    /// process namespace. Observers (`jobs`, `fg`, `bg`, `wait`) call this
    /// first so what they report is consistent with `ps`.
    pub fn reconcile(&mut self) {
        let engine = self.os.engine();
        let now = engine.time();
        if let Err(error) =
            crate::process::reconcile(engine, Some(Self::root_actor()), self.processes.id())
        {
            debug_assert!(
                false,
                "process reconciliation failed and is unobservable here: {error}"
            );
        }
        let root = Self::root_actor();
        for job in self.jobs.values_mut() {
            if !job.background || job.state != ProcessState::Running {
                continue;
            }
            if now >= job.completion_at {
                job.state = ProcessState::Completed;
                continue;
            }
            // The process namespace is the single authority on liveness:
            // an object finalized out-of-band (killed) completes its job
            // immediately with the recorded exit status.
            match crate::process::find_by_pid(engine, Some(root), self.processes.id(), job.pid) {
                Ok(Some(object)) => {
                    let finished =
                        engine
                            .metadata(Some(root), object)
                            .ok()
                            .is_some_and(|metadata| {
                                metadata
                                    .extension(crate::process::STATE_KEY)
                                    .is_some_and(|value| {
                                        matches!(value,
                                        engine::MetadataValue::String(state)
                                            if state == crate::process::STATE_COMPLETED)
                                    })
                            });
                    if finished {
                        let exit_code = engine
                            .metadata(Some(root), object)
                            .ok()
                            .and_then(|metadata| {
                                metadata.extension(crate::process::EXIT_STATUS_KEY).cloned()
                            })
                            .and_then(|value| match value {
                                engine::MetadataValue::Unsigned(code) => u8::try_from(code).ok(),
                                _ => None,
                            });
                        job.exit_status = exit_code.map_or(Some(ExitStatus::FAILURE), |code| {
                            Some(ExitStatus::new(code))
                        });
                        job.completion_at = now;
                        job.state = ProcessState::Completed;
                    }
                }
                Ok(None) => {}
                Err(_) => {}
            }
        }
    }

    /// The next pid that will be assigned.
    pub fn next_pid(&self) -> u32 {
        self.os.next_pid_value()
    }

    /// Resolves a command name for a session.
    pub fn resolve(
        &self,
        name: &str,
        credentials: &Credentials,
        cwd: &VirtualPath,
        environment: &Environment,
    ) -> Result<CommandResolution, OsError> {
        let bindings = |object: ObjectId| {
            self.bindings
                .lock()
                .expect("bindings lock poisoned")
                .get(&object)
                .cloned()
        };
        super::resolution::CommandResolver::new(self.os.engine(), &bindings).resolve(
            name,
            credentials,
            cwd,
            environment,
        )
    }

    /// Resolves a shebang script to its interpreter invocation:
    /// the interpreter path plus its optional argument, then the script
    /// itself as `argv[0]` followed by the original arguments. Returns the
    /// resolved interpreter and the argv to launch it with.
    fn resolve_shebang(
        &self,
        shebang: &Shebang,
        argv: &[String],
        credentials: &Credentials,
        cwd: &VirtualPath,
        environment: &Environment,
    ) -> Result<(ResolvedExecutable, Vec<String>), OsError> {
        let mut interpreter_argv = vec![shebang.interpreter.clone()];
        if let Some(argument) = &shebang.argument {
            interpreter_argv.push(argument.clone());
        }
        // The script itself is argv[0]; preserve original args.
        interpreter_argv.push(argv[0].clone());
        interpreter_argv.extend_from_slice(&argv[1..]);
        let interp_name = shebang.interpreter.clone();
        let interp_resolution = self.resolve(&interp_name, credentials, cwd, environment)?;
        match interp_resolution {
            CommandResolution::Found(interp_resolved) => Ok((interp_resolved, interpreter_argv)),
            _ => Err(OsError::CannotExecute(interp_name)),
        }
    }

    /// Executes a resolved executable as a foreground job.
    ///
    /// The invocation runs synchronously. Its process object and job record
    /// are created and finalized, and the exit status is returned. The
    /// terminal reference is returned alongside the status so the caller
    /// (the Shell) can hand it to the next command in a compound line.
    #[allow(clippy::too_many_arguments)]
    pub fn execute<'a, 't>(
        &mut self,
        resolution: &ResolvedExecutable,
        argv: &'a [String],
        credentials: &'a Credentials,
        cwd: &'a VirtualPath,
        environment: &'a Environment,
        stdin: &'a mut dyn Input,
        stdout: &'a mut dyn Output,
        stderr: &'a mut dyn Output,
        terminal: Option<&'t mut dyn Terminal>,
    ) -> (Result<ExitStatus, OsError>, Option<&'t mut dyn Terminal>) {
        self.execute_rec(
            resolution,
            argv,
            credentials,
            cwd,
            environment,
            stdin,
            stdout,
            stderr,
            terminal,
            false,
            0,
        )
    }

    /// Executes an executable as a background job.
    ///
    /// Background invocations run to completion immediately in virtual
    /// time (execution is sequential); they are recorded with
    /// `background = true` so `jobs`/`wait`/`fg` behave consistently. The
    /// terminal reference is returned alongside the status.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_background<'a, 't>(
        &mut self,
        resolution: &ResolvedExecutable,
        argv: &'a [String],
        credentials: &'a Credentials,
        cwd: &'a VirtualPath,
        environment: &'a Environment,
        stdin: &'a mut dyn Input,
        stdout: &'a mut dyn Output,
        stderr: &'a mut dyn Output,
        terminal: Option<&'t mut dyn Terminal>,
    ) -> (Result<ExitStatus, OsError>, Option<&'t mut dyn Terminal>) {
        self.execute_rec(
            resolution,
            argv,
            credentials,
            cwd,
            environment,
            stdin,
            stdout,
            stderr,
            terminal,
            true,
            0,
        )
    }

    /// The shared execution path, with shebang-chain depth tracking.
    ///
    /// A script whose interpreter is itself a script recurses here; the
    /// depth cap mirrors the kernel's `binfmt_script` limit, so a
    /// self-referential shebang fails cleanly instead of overflowing the
    /// stack (which would abort the whole machine).
    #[allow(clippy::too_many_arguments)]
    fn execute_rec<'a, 't>(
        &mut self,
        resolution: &ResolvedExecutable,
        argv: &'a [String],
        credentials: &'a Credentials,
        cwd: &'a VirtualPath,
        environment: &'a Environment,
        stdin: &'a mut dyn Input,
        stdout: &'a mut dyn Output,
        stderr: &'a mut dyn Output,
        terminal: Option<&'t mut dyn Terminal>,
        background: bool,
        shebang_depth: u8,
    ) -> (Result<ExitStatus, OsError>, Option<&'t mut dyn Terminal>) {
        let executable = match resolution {
            ResolvedExecutable::Bound(executable) => executable,
            ResolvedExecutable::Script { object: _, shebang } => {
                if shebang_depth >= MAX_SHEBANG_DEPTH {
                    return (
                        Err(OsError::CannotExecute(shebang.interpreter.clone())),
                        terminal,
                    );
                }
                // Shebang resolution: execute via interpreter.
                let (interp_resolved, interpreter_argv) =
                    match self.resolve_shebang(shebang, argv, credentials, cwd, environment) {
                        Ok(resolved) => resolved,
                        Err(error) => return (Err(error), terminal),
                    };
                return self.execute_rec(
                    &interp_resolved,
                    &interpreter_argv,
                    credentials,
                    cwd,
                    environment,
                    stdin,
                    stdout,
                    stderr,
                    terminal,
                    background,
                    shebang_depth + 1,
                );
            }
        };
        self.run(
            executable,
            argv,
            credentials,
            cwd,
            environment,
            stdin,
            stdout,
            stderr,
            terminal,
            background,
        )
    }

    /// The shared launch path.
    #[allow(clippy::too_many_arguments)]
    fn run<'a, 't>(
        &mut self,
        executable: &Executable,
        argv: &'a [String],
        credentials: &'a Credentials,
        cwd: &'a VirtualPath,
        environment: &'a Environment,
        stdin: &'a mut dyn Input,
        stdout: &'a mut dyn Output,
        stderr: &'a mut dyn Output,
        terminal: Option<&'t mut dyn Terminal>,
        background: bool,
    ) -> (Result<ExitStatus, OsError>, Option<&'t mut dyn Terminal>) {
        if self
            .os
            .engine()
            .check(
                Some(credentials.actor()),
                Operation::Execute,
                executable.object,
            )
            .is_err()
        {
            return (Err(OsError::ExecuteDenied(executable.object)), terminal);
        }
        let pid = self.os.allocate_pid();
        let command_line = argv.join(" ");
        let parent_pid = self.current_pid.unwrap_or(0);
        let process =
            match self.create_process_object(pid, parent_pid, credentials, executable, argv, cwd) {
                Ok(process) => process,
                Err(error) => return (Err(error), terminal),
            };
        // Save the caller's pid and restore it after the invocation, so a
        // nested launch (for example `sudo`) does not corrupt the parent
        // recorded by the next top-level command.
        let launched_at = self.os.engine().time();
        let previous_pid = self.current_pid.replace(pid);
        self.jobs.insert(
            pid,
            Job {
                pid,
                state: ProcessState::Running,
                exit_status: None,
                background,
                completion_at: launched_at,
                command_line: command_line.clone(),
                executable: executable.name.clone(),
            },
        );
        // The context borrows the runtime as its launcher, so everything
        // that touches the context happens in this scope; when it ends, the
        // borrow ends and the caller's pid can be restored.
        //
        // A background launch runs with the machine's timeline suspended:
        // the invocation executes synchronously (and time still advances
        // locally, so its sleeps observe their own duration), but the
        // virtual time it consumes is booked as the job's own instead of
        // passing on to the shared clock. The timeline itself never moves
        // backwards.
        let ((result, terminal), consumed) = {
            let mut context = CommandContext {
                os: self.os,
                credentials,
                cwd,
                argv,
                environment,
                stdin,
                stdout,
                stderr,
                terminal,
                launcher: Some(self),
            };
            let invocation = move || {
                let result = executable.behavior.execute(&mut context);
                if let Err(error) = &result {
                    let message = format!("{}\n", error);
                    let _ = context.stderr.write(message.as_bytes());
                }
                (result, context.terminal)
            };
            if background {
                engine::Engine::suspend_time(invocation)
            } else {
                (invocation(), Duration::ZERO)
            }
        };
        self.current_pid = previous_pid;
        let finished_at = if background {
            Timestamp::from_nanos(
                launched_at
                    .as_nanos()
                    .saturating_add(u64::try_from(consumed.as_nanos()).unwrap_or(u64::MAX)),
            )
        } else {
            self.os.engine().time()
        };
        let (state, exit_status) = match result {
            Ok(status) => (ProcessState::Completed, Some(status)),
            Err(_) => (ProcessState::Completed, Some(ExitStatus::FAILURE)),
        };
        let retained = self.retained_processes.remove(&pid);
        if !retained && let Some(job) = self.jobs.get_mut(&pid) {
            job.exit_status = exit_status;
            job.completion_at = finished_at;
        }
        if retained {
            // The launch action completed successfully, but the launched
            // application itself remains live until explicitly terminated.
        } else if background {
            if let Some(job) = self.jobs.get_mut(&pid) {
                job.state = ProcessState::Running;
            }
            if let Err(error) = crate::process::schedule_completion(
                self.os.engine(),
                Some(Self::root_actor()),
                process,
                finished_at.as_nanos(),
                exit_status.unwrap_or(ExitStatus::FAILURE).code(),
            ) {
                return (Err(error), terminal);
            }
        } else if let Err(error) = self.finalize_process_object(process, state, exit_status) {
            return (Err(error), terminal);
        }
        if !retained
            && !background
            && let Some(job) = self.jobs.get_mut(&pid)
        {
            job.state = state;
        }
        (Ok(exit_status.unwrap_or(ExitStatus::FAILURE)), terminal)
    }

    /// Creates the OS-visible process object for a launch.
    fn create_process_object(
        &self,
        pid: u32,
        parent_pid: u32,
        credentials: &Credentials,
        executable: &Executable,
        argv: &[String],
        cwd: &VirtualPath,
    ) -> Result<ObjectId, OsError> {
        crate::process::create(
            self.os.engine(),
            self.processes.id(),
            Some(Self::root_actor()),
            pid,
            parent_pid,
            credentials.username(),
            &executable.name,
            &argv[1..].join(" "),
            cwd,
            self.os.engine().time().as_nanos(),
            engine::CreateOptions {
                owner: Some(credentials.actor()),
                authorization: UnixAttrs {
                    mode: crate::unix::mode::FileMode::DIR_755,
                    gid: credentials.effective_gid(),
                }
                .to_authorization(),
            },
        )
    }

    /// Records the final state of a process object.
    fn finalize_process_object(
        &self,
        object: ObjectId,
        state: ProcessState,
        exit_status: Option<ExitStatus>,
    ) -> Result<(), OsError> {
        debug_assert_eq!(state, ProcessState::Completed);
        crate::process::finalize(
            self.os.engine(),
            Some(Self::root_actor()),
            object,
            exit_status.unwrap_or(ExitStatus::FAILURE).code(),
        )
    }
}

impl<'os> Launcher for CommandRuntime<'os> {
    #[allow(clippy::too_many_arguments)]
    fn launch<'a>(
        &mut self,
        argv: &'a [String],
        credentials: &'a Credentials,
        cwd: &'a VirtualPath,
        environment: &'a Environment,
        stdin: &'a mut dyn Input,
        stdout: &'a mut dyn Output,
        stderr: &'a mut dyn Output,
        terminal: Option<&'a mut dyn Terminal>,
    ) -> Result<ExitStatus, OsError> {
        let name = argv.first().map(String::as_str).unwrap_or("");
        let resolution = self.resolve(name, credentials, cwd, environment)?;
        let CommandResolution::Found(resolved) = resolution else {
            return Err(OsError::CannotExecute(name.to_owned()));
        };
        self.execute(
            &resolved,
            argv,
            credentials,
            cwd,
            environment,
            stdin,
            stdout,
            stderr,
            terminal,
        )
        .0
    }

    fn available(&self) -> bool {
        true
    }

    fn processes(&self) -> DetachedNamespace {
        self.processes
    }

    fn register(&mut self, object: ObjectId, command: std::sync::Arc<dyn crate::runtime::Command>) {
        self.bindings
            .lock()
            .expect("bindings lock poisoned")
            .insert(object, command);
    }

    fn binding(&self, object: ObjectId) -> Option<std::sync::Arc<dyn crate::runtime::Command>> {
        self.bindings
            .lock()
            .expect("bindings lock poisoned")
            .get(&object)
            .cloned()
    }

    fn retain_current_process(&mut self) {
        if let Some(pid) = self.current_pid {
            self.retained_processes.insert(pid);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::HostIdentity;
    use crate::linux::Linux;
    use crate::unix::mode::FileMode;
    use engine::Name;
    use engine::{BytesInput, BytesOutput, Timestamp};

    /// A test command that echoes its arguments.
    struct Echo;

    impl Command for Echo {
        fn name(&self) -> &'static str {
            "echo"
        }

        fn execute(
            &self,
            context: &mut CommandContext<'_, '_, '_, '_>,
        ) -> Result<ExitStatus, OsError> {
            let mut text = String::new();
            for argument in &context.argv[1..] {
                if !text.is_empty() {
                    text.push(' ');
                }
                text.push_str(argument);
            }
            text.push('\n');
            let _ = context.stdout.write(text.as_bytes());
            Ok(ExitStatus::SUCCESS)
        }
    }

    /// A test command that fails.
    struct Fail;

    impl Command for Fail {
        fn name(&self) -> &'static str {
            "fail"
        }

        fn execute(
            &self,
            _context: &mut CommandContext<'_, '_, '_, '_>,
        ) -> Result<ExitStatus, OsError> {
            Ok(ExitStatus::new(3))
        }
    }

    /// A test command that re-launches another invocation through the
    /// context's launcher, as `sudo` or a script interpreter would.
    struct Reentry;

    impl Command for Reentry {
        fn name(&self) -> &'static str {
            "reentry"
        }

        fn execute(
            &self,
            context: &mut CommandContext<'_, '_, '_, '_>,
        ) -> Result<ExitStatus, OsError> {
            let argv = ["echo".to_owned(), "from-child".to_owned()];
            let launcher = context
                .launcher
                .as_mut()
                .expect("reentry runs with a launcher");
            launcher.launch(
                &argv,
                context.credentials,
                context.cwd,
                context.environment,
                context.stdin,
                context.stdout,
                context.stderr,
                None,
            )
        }
    }

    /// A booted Linux system with a logged-in demo session.
    struct Session {
        linux: Linux,
        credentials: Credentials,
        cwd: VirtualPath,
        environment: Environment,
    }

    impl Session {
        fn new() -> Self {
            let identity = HostIdentity::new("demo", "demo-host");
            let linux = Linux::with_identity(&identity, Timestamp::from_nanos(1_000_000)).unwrap();
            let os = linux.unix();
            let credentials = os
                .users()
                .authenticate("demo", "demo", os.groups())
                .expect("demo user authenticates");
            let environment = os.environment_for(&credentials);
            Self {
                linux,
                credentials,
                cwd: "/home/demo".parse().unwrap(),
                environment,
            }
        }

        fn os(&self) -> &UnixOs {
            self.linux.unix()
        }
    }

    /// Registers a command under `/bin/<name>` and returns its name. Creating
    /// an executable in `/bin` requires root, as on a real system.
    fn register_command(
        session: &Session,
        runtime: &mut CommandRuntime<'_>,
        name: &str,
        command: Arc<dyn Command>,
    ) -> String {
        let root = session
            .credentials
            .elevate(
                crate::unix::user::UserId::ROOT,
                crate::unix::group::GroupId::ROOT,
            )
            .unwrap();
        let bin = session
            .os()
            .engine()
            .lookup(Some(root.actor()), &"/bin".parse().unwrap())
            .unwrap();
        // Reuse existing executable if the default install already created it (e.g., `echo`).
        let existing = session
            .os()
            .engine()
            .children(Some(root.actor()), bin)
            .unwrap_or_default()
            .into_iter()
            .find(|child| {
                session
                    .os()
                    .engine()
                    .metadata(Some(root.actor()), *child)
                    .is_ok_and(|metadata| metadata.name().as_str() == name)
            });
        let object = if let Some(object) = existing {
            object
        } else {
            session
                .os()
                .create_file(
                    &root,
                    bin,
                    Name::new(name).unwrap(),
                    None,
                    FileMode::DIR_755,
                )
                .unwrap()
        };
        runtime.register(object, command);
        name.to_owned()
    }

    #[test]
    fn execute_runs_a_bound_command() {
        let session = Session::new();
        let mut runtime = CommandRuntime::new(session.os()).unwrap();
        register_command(&session, &mut runtime, "echo", Arc::new(Echo));
        let resolution = runtime
            .resolve(
                "echo",
                &session.credentials,
                &session.cwd,
                &session.environment,
            )
            .unwrap();
        let CommandResolution::Found(ResolvedExecutable::Bound(executable)) = resolution else {
            panic!("echo should resolve");
        };
        let mut stdin = BytesInput::new(b"");
        let mut stdout = BytesOutput::new();
        let mut stderr = BytesOutput::new();
        let status = runtime
            .execute(
                &ResolvedExecutable::Bound(executable),
                &["echo".to_owned(), "hello".to_owned()],
                &session.credentials,
                &session.cwd,
                &session.environment,
                &mut stdin,
                &mut stdout,
                &mut stderr,
                None,
            )
            .0
            .unwrap();
        assert_eq!(status, ExitStatus::SUCCESS);
        assert_eq!(stdout.into_bytes(), b"hello\n");
    }

    #[test]
    fn nonexistent_commands_do_not_resolve() {
        let session = Session::new();
        let runtime = CommandRuntime::new(session.os()).unwrap();
        let resolution = runtime
            .resolve(
                "definitely-not-a-command",
                &session.credentials,
                &session.cwd,
                &session.environment,
            )
            .unwrap();
        assert!(matches!(resolution, CommandResolution::NotFound));
    }

    #[test]
    fn executions_are_recorded_as_jobs_and_processes() {
        let session = Session::new();
        let mut runtime = CommandRuntime::new(session.os()).unwrap();
        register_command(&session, &mut runtime, "fail", Arc::new(Fail));
        let resolution = runtime
            .resolve(
                "fail",
                &session.credentials,
                &session.cwd,
                &session.environment,
            )
            .unwrap();
        let CommandResolution::Found(ResolvedExecutable::Bound(executable)) = resolution else {
            panic!("fail should resolve");
        };
        let mut stdin = BytesInput::new(b"");
        let mut stdout = BytesOutput::new();
        let mut stderr = BytesOutput::new();
        let status = runtime
            .execute(
                &ResolvedExecutable::Bound(executable),
                &["fail".to_owned()],
                &session.credentials,
                &session.cwd,
                &session.environment,
                &mut stdin,
                &mut stdout,
                &mut stderr,
                None,
            )
            .0
            .unwrap();
        assert_eq!(status, ExitStatus::new(3));
        let job = runtime.jobs().get(&1).expect("pid 1 recorded");
        assert_eq!(job.state, ProcessState::Completed);
        assert_eq!(job.exit_status, Some(ExitStatus::new(3)));
        let process_count = runtime
            .os
            .engine()
            .children(
                Some(crate::unix::user::UserId::ROOT.actor_id()),
                runtime.processes().id(),
            )
            .unwrap()
            .len();
        assert_eq!(process_count, 1);
    }

    #[test]
    fn commands_can_reenter_via_launcher() {
        let session = Session::new();
        let mut runtime = CommandRuntime::new(session.os()).unwrap();
        register_command(&session, &mut runtime, "echo", Arc::new(Echo));
        register_command(&session, &mut runtime, "reentry", Arc::new(Reentry));
        let resolution = runtime
            .resolve(
                "reentry",
                &session.credentials,
                &session.cwd,
                &session.environment,
            )
            .unwrap();
        let CommandResolution::Found(ResolvedExecutable::Bound(executable)) = resolution else {
            panic!("reentry should resolve");
        };
        let mut stdin = BytesInput::new(b"");
        let mut stdout = BytesOutput::new();
        let mut stderr = BytesOutput::new();
        let status = runtime
            .execute(
                &ResolvedExecutable::Bound(executable),
                &["reentry".to_owned()],
                &session.credentials,
                &session.cwd,
                &session.environment,
                &mut stdin,
                &mut stdout,
                &mut stderr,
                None,
            )
            .0
            .unwrap();
        assert_eq!(status, ExitStatus::SUCCESS);
        assert_eq!(stdout.into_bytes(), b"from-child\n");
        assert_eq!(runtime.jobs().len(), 2);
    }
}
