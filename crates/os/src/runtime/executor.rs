//! The command runtime: launches, job table, and process state (spec §16).

use std::collections::BTreeMap;
use std::sync::Arc;

use engine::{
    DetachedNamespace, Input, MetadataPatch, MetadataValue, Name, ObjectId, Operation, Output,
    VirtualPath,
};

use crate::environment::Environment;
use crate::error::OsError;
use crate::security::credentials::Credentials;
use crate::unix::unix_os::UnixOs;

use super::command::{Command, CommandContext};
use super::executable::{Executable, ResolvedExecutable};
use super::exit_status::ExitStatus;
use super::resolution::CommandResolution;

/// The name of the detached namespace holding process state.
const PROCESS_NAMESPACE: &str = "processes";

/// The metadata extension keys of a process object (spec §17).
mod process_metadata {
    /// The numeric process id.
    pub const PID: &str = "pid";
    /// The user name of the session that launched the process.
    pub const USER: &str = "user";
    /// The executable name (the file name, for example `ls`).
    pub const EXECUTABLE: &str = "executable";
    /// The arguments after the program name.
    pub const ARGUMENTS: &str = "arguments";
    /// The state: `running`, `suspended`, or `completed`.
    pub const STATE: &str = "state";
    /// The working directory.
    pub const CWD: &str = "cwd";
    /// The parent process id, if any.
    pub const PARENT: &str = "parent";
    /// The exit status, when completed.
    pub const EXIT_STATUS: &str = "exit_status";
}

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

/// A recorded job: the runtime's table of launched invocations.
#[derive(Clone, Debug)]
pub struct Job {
    /// The process id.
    pub pid: u32,
    /// The lifecycle state.
    pub state: ProcessState,
    /// The exit status, once completed.
    pub exit_status: Option<ExitStatus>,
    /// Whether the job was launched in the background.
    pub background: bool,
    /// The command line as launched.
    pub command_line: String,
    /// The executable name.
    pub executable: String,
}

/// Coordinates command execution for a session (spec §16).
///
/// The runtime owns the process namespace (spec §17), the behavior bindings
/// of executable objects (spec §21), the pid counter, and the job table.
/// Execution is sequential and deterministic: each invocation runs to
/// completion synchronously; background jobs likewise complete in virtual
/// time and remain queryable via the job table. The runtime also records
/// every invocation as a process object, so commands such as `ps` can
/// observe it (spec §39).
pub struct CommandRuntime<'os> {
    os: &'os UnixOs,
    processes: DetachedNamespace,
    bindings: BTreeMap<ObjectId, Arc<dyn Command>>,
    next_pid: u32,
    jobs: BTreeMap<u32, Job>,
}

impl<'os> CommandRuntime<'os> {
    /// Creates a runtime over an OS, creating the process namespace as
    /// root.
    pub fn new(os: &'os UnixOs) -> Result<Self, OsError> {
        let processes = os
            .engine()
            .create_detached_namespace(Some(Self::root_actor()), Name::new(PROCESS_NAMESPACE)?)?;
        Ok(Self {
            os,
            processes,
            bindings: BTreeMap::new(),
            next_pid: 1,
            jobs: BTreeMap::new(),
        })
    }

    /// The root actor, used for OS-internal bookkeeping (process state is
    /// world-readable and created on behalf of no single session).
    fn root_actor() -> engine::ActorId {
        crate::unix::user::UserId::ROOT.actor_id()
    }

    /// The OS the runtime executes against.
    pub fn os(&self) -> &'os UnixOs {
        self.os
    }

    /// Binds an executable object to its command behavior.
    pub fn register(&mut self, object: ObjectId, command: Arc<dyn Command>) {
        self.bindings.insert(object, command);
    }

    /// Registers many bindings at once.
    pub fn register_all(
        &mut self,
        bindings: impl IntoIterator<Item = (ObjectId, Arc<dyn Command>)>,
    ) {
        for (object, command) in bindings {
            self.register(object, command);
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

    /// The next pid that will be assigned.
    pub fn next_pid(&self) -> u32 {
        self.next_pid
    }

    /// Resolves a command name for a session.
    pub fn resolve(
        &self,
        name: &str,
        credentials: &Credentials,
        cwd: &VirtualPath,
        environment: &Environment,
    ) -> Result<CommandResolution, OsError> {
        let bindings = |object: ObjectId| self.bindings.get(&object).cloned();
        super::resolution::CommandResolver::new(self.os.engine(), &bindings).resolve(
            name,
            credentials,
            cwd,
            environment,
        )
    }

    /// Executes a resolved executable as a foreground job.
    ///
    /// The invocation runs synchronously. Its process object and job record
    /// are created and finalized, and the exit status is returned.
    #[allow(clippy::too_many_arguments)]
    pub fn execute<'a>(
        &mut self,
        resolution: &ResolvedExecutable,
        argv: &'a [String],
        credentials: &'a Credentials,
        cwd: &'a VirtualPath,
        environment: &'a Environment,
        stdin: &'a mut dyn Input,
        stdout: &'a mut dyn Output,
        stderr: &'a mut dyn Output,
        terminal: Option<&'a mut dyn terminal::Terminal>,
    ) -> Result<ExitStatus, OsError> {
        let executable = match resolution {
            ResolvedExecutable::Bound(executable) => executable,
            ResolvedExecutable::Script { .. } => {
                return Err(OsError::CannotExecute(argv[0].clone()));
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
            false,
        )
    }

    /// Executes an executable as a background job.
    ///
    /// Background invocations run to completion immediately in virtual
    /// time (execution is sequential); they are recorded with
    /// `background = true` so `jobs`/`wait`/`fg` behave consistently.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_background<'a>(
        &mut self,
        resolution: &ResolvedExecutable,
        argv: &'a [String],
        credentials: &'a Credentials,
        cwd: &'a VirtualPath,
        environment: &'a Environment,
        stdin: &'a mut dyn Input,
        stdout: &'a mut dyn Output,
        stderr: &'a mut dyn Output,
        terminal: Option<&'a mut dyn terminal::Terminal>,
    ) -> Result<ExitStatus, OsError> {
        let executable = match resolution {
            ResolvedExecutable::Bound(executable) => executable,
            ResolvedExecutable::Script { .. } => {
                return Err(OsError::CannotExecute(argv[0].clone()));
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
            true,
        )
    }

    /// The shared launch path.
    #[allow(clippy::too_many_arguments)]
    fn run<'a>(
        &mut self,
        executable: &Executable,
        argv: &'a [String],
        credentials: &'a Credentials,
        cwd: &'a VirtualPath,
        environment: &'a Environment,
        stdin: &'a mut dyn Input,
        stdout: &'a mut dyn Output,
        stderr: &'a mut dyn Output,
        terminal: Option<&'a mut dyn terminal::Terminal>,
        background: bool,
    ) -> Result<ExitStatus, OsError> {
        self.os.engine().check(
            Some(credentials.actor()),
            Operation::Execute,
            executable.object,
        )?;
        let pid = self.next_pid;
        self.next_pid += 1;
        let command_line = argv.join(" ");
        let process = self.create_process_object(pid, credentials, executable, argv, cwd)?;
        self.jobs.insert(
            pid,
            Job {
                pid,
                state: ProcessState::Running,
                exit_status: None,
                background,
                command_line: command_line.clone(),
                executable: executable.name.clone(),
            },
        );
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
        };
        let result = executable.behavior.execute(&mut context);
        let (state, exit_status) = match result {
            Ok(status) => (ProcessState::Completed, Some(status)),
            Err(error) => {
                let message = format!("{}\n", error);
                let _ = context.stderr.write(message.as_bytes());
                (ProcessState::Completed, Some(ExitStatus::FAILURE))
            }
        };
        self.finalize_process_object(process, state, exit_status)?;
        if let Some(job) = self.jobs.get_mut(&pid) {
            job.state = state;
            job.exit_status = exit_status;
        }
        Ok(exit_status.unwrap_or(ExitStatus::FAILURE))
    }

    /// Creates the OS-visible process object for a launch.
    fn create_process_object(
        &self,
        pid: u32,
        credentials: &Credentials,
        executable: &Executable,
        argv: &[String],
        cwd: &VirtualPath,
    ) -> Result<ObjectId, OsError> {
        let parent = self.processes.id();
        let name = Name::new(&pid.to_string())?;
        let mut extensions = BTreeMap::new();
        extensions.insert(
            process_metadata::PID.to_owned(),
            Some(MetadataValue::Unsigned(u64::from(pid))),
        );
        extensions.insert(
            process_metadata::USER.to_owned(),
            Some(MetadataValue::String(credentials.username().to_owned())),
        );
        extensions.insert(
            process_metadata::EXECUTABLE.to_owned(),
            Some(MetadataValue::String(executable.name.clone())),
        );
        extensions.insert(
            process_metadata::ARGUMENTS.to_owned(),
            Some(MetadataValue::String(argv[1..].join(" "))),
        );
        extensions.insert(
            process_metadata::STATE.to_owned(),
            Some(MetadataValue::String(
                ProcessState::Running.as_str().to_owned(),
            )),
        );
        extensions.insert(
            process_metadata::CWD.to_owned(),
            Some(MetadataValue::String(cwd.to_string())),
        );
        extensions.insert(
            process_metadata::PARENT.to_owned(),
            Some(MetadataValue::Unsigned(0)),
        );
        let patch = MetadataPatch {
            extensions,
            ..MetadataPatch::default()
        };
        let object = self.os.engine().create_directory_with_options(
            Some(Self::root_actor()),
            parent,
            name,
            engine::CreateOptions::default(),
        )?;
        self.os
            .engine()
            .update_metadata(Some(Self::root_actor()), object, &patch)?;
        Ok(object)
    }

    /// Records the final state of a process object.
    fn finalize_process_object(
        &self,
        object: ObjectId,
        state: ProcessState,
        exit_status: Option<ExitStatus>,
    ) -> Result<(), OsError> {
        let mut extensions = BTreeMap::new();
        extensions.insert(
            process_metadata::STATE.to_owned(),
            Some(MetadataValue::String(state.as_str().to_owned())),
        );
        if let Some(status) = exit_status {
            extensions.insert(
                process_metadata::EXIT_STATUS.to_owned(),
                Some(MetadataValue::Unsigned(u64::from(status.code()))),
            );
        }
        let patch = MetadataPatch {
            extensions,
            ..MetadataPatch::default()
        };
        self.os
            .engine()
            .update_metadata(Some(Self::root_actor()), object, &patch)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::HostIdentity;
    use crate::linux::Linux;
    use crate::unix::mode::FileMode;
    use engine::{BytesInput, BytesOutput, Timestamp};

    /// A test command that echoes its arguments.
    struct Echo;

    impl Command for Echo {
        fn name(&self) -> &'static str {
            "echo"
        }

        fn execute(&self, context: &mut CommandContext<'_, '_>) -> Result<ExitStatus, OsError> {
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

        fn execute(&self, _context: &mut CommandContext<'_, '_>) -> Result<ExitStatus, OsError> {
            Ok(ExitStatus::new(3))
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
        let object = session
            .os()
            .create_file(
                &root,
                bin,
                Name::new(name).unwrap(),
                None,
                FileMode::new(0o755),
            )
            .unwrap();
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
}
