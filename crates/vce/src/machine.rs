//! The supported embedding API: machine construction, configuration, state
//! observation, and sessions.

use engine::{ActorId, Engine, EventType, ObjectEvent, SubscriptionId, Timestamp, VirtualPath};
use os::linux::Linux;
use os::macos::MacOS;
use os::unix::user::UserId;
use os::windows::Windows;
use os::{FileMode, HostIdentity, OperatingSystem, OsError, UnixFlavor};

use crate::{CommandOutput, Session, SessionError, ShellChoice};

/// A supported virtual operating-system profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OsKind {
    /// Ubuntu-flavored Linux.
    Linux,
    /// Modern macOS.
    MacOS,
    /// Windows 10 Pro.
    Windows,
}

/// Builds a deterministic VCE machine.
///
/// The builder defaults to user `demo`, host `vce`, and the virtual epoch.
/// Applications should normally set all three explicitly from their own
/// scenario or product configuration.
#[derive(Clone, Debug)]
pub struct MachineBuilder {
    kind: OsKind,
    username: String,
    hostname: String,
    boot_time: Timestamp,
}

impl MachineBuilder {
    /// Creates a builder for one OS profile.
    pub fn new(kind: OsKind) -> Self {
        Self {
            kind,
            username: "demo".to_owned(),
            hostname: "vce".to_owned(),
            boot_time: Timestamp::ZERO,
        }
    }

    /// Sets the initial standard account name.
    pub fn username(mut self, username: impl Into<String>) -> Self {
        self.username = username.into();
        self
    }

    /// Sets the virtual machine's host/computer name.
    pub fn hostname(mut self, hostname: impl Into<String>) -> Self {
        self.hostname = hostname.into();
        self
    }

    /// Sets the deterministic virtual boot time.
    pub const fn boot_time(mut self, boot_time: Timestamp) -> Self {
        self.boot_time = boot_time;
        self
    }

    /// Boots the configured machine.
    pub fn build(self) -> Result<Machine, MachineError> {
        let identity = HostIdentity::new(self.username.clone(), self.hostname);
        let inner = match self.kind {
            OsKind::Linux => MachineInner::Linux(Linux::with_identity(&identity, self.boot_time)?),
            OsKind::MacOS => MachineInner::MacOS(MacOS::with_identity(&identity, self.boot_time)?),
            OsKind::Windows => {
                MachineInner::Windows(Windows::with_identity(&identity, self.boot_time)?)
            }
        };
        Ok(Machine {
            inner,
            default_user: self.username,
            hostname: identity.hostname().to_owned(),
        })
    }
}

enum MachineInner {
    Linux(Linux),
    MacOS(MacOS),
    Windows(Windows),
}

/// A booted, stateful VCE machine.
///
/// `Machine` is the ownership boundary for embedding VCE. It retains the OS
/// across sessions and exposes configuration, generic Engine observation,
/// subscriptions, and authenticated shell sessions without requiring an
/// application to depend on VCE's layer crates separately.
pub struct Machine {
    inner: MachineInner,
    default_user: String,
    hostname: String,
}

impl Machine {
    /// Starts a machine builder.
    pub fn builder(kind: OsKind) -> MachineBuilder {
        MachineBuilder::new(kind)
    }

    /// The selected OS profile.
    pub const fn os_kind(&self) -> OsKind {
        match self.inner {
            MachineInner::Linux(_) => OsKind::Linux,
            MachineInner::MacOS(_) => OsKind::MacOS,
            MachineInner::Windows(_) => OsKind::Windows,
        }
    }

    /// The account created when this machine booted.
    pub fn default_user(&self) -> &str {
        &self.default_user
    }

    /// The OS profile's user-facing name.
    pub fn display_name(&self) -> String {
        match &self.inner {
            MachineInner::Linux(os) => os.display_name(),
            MachineInner::MacOS(os) => os.display_name(),
            MachineInner::Windows(os) => os.display_name(),
        }
    }

    /// The virtual host or computer name supplied at boot.
    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    /// The generic Engine holding this machine's authoritative state.
    ///
    /// This is the stable low-level observation surface for applications
    /// that need object metadata or event correlation. Prefer shell commands
    /// and [`Machine::configuration`] for OS-semantic changes.
    pub fn engine(&self) -> &Engine {
        match &self.inner {
            MachineInner::Linux(os) => os.engine(),
            MachineInner::MacOS(os) => os.engine(),
            MachineInner::Windows(os) => os.engine(),
        }
    }

    /// Returns a privileged configuration view over this machine.
    ///
    /// Configuration is not scenario generation: the embedding application
    /// decides *what* machine it wants, while this API performs the actual OS
    /// changes against VCE state.
    pub fn configuration(&self) -> Configuration<'_> {
        Configuration { machine: self }
    }

    /// Reads a file as the machine administrator.
    pub fn read_file(&self, path: &str) -> Result<Option<Vec<u8>>, MachineError> {
        let path: VirtualPath = path.parse()?;
        let object = self.engine().lookup(Some(self.admin_actor()?), &path)?;
        Ok(self.engine().read(Some(self.admin_actor()?), object)?)
    }

    /// Returns whether a path exists for the machine administrator.
    pub fn path_exists(&self, path: &str) -> bool {
        let Ok(path) = path.parse::<VirtualPath>() else {
            return false;
        };
        let Ok(actor) = self.admin_actor() else {
            return false;
        };
        self.engine().lookup(Some(actor), &path).is_ok()
    }

    /// Subscribes synchronously to committed Engine events.
    pub fn subscribe(
        &self,
        filter: impl Into<Option<EventType>>,
        callback: impl FnMut(&ObjectEvent) + Send + Sync + 'static,
    ) -> SubscriptionId {
        self.engine().subscribe(filter, callback)
    }

    /// Removes an event subscription.
    pub fn unsubscribe(&self, subscription: SubscriptionId) {
        self.engine().unsubscribe(subscription);
    }

    /// The current virtual machine time.
    pub fn time(&self) -> Timestamp {
        self.engine().time()
    }

    /// Advances virtual machine time deterministically.
    pub fn advance_time(&self, duration: std::time::Duration) {
        self.engine().advance_time(duration);
    }

    /// Authenticates an account and opens a persistent shell session.
    ///
    /// `None` chooses that account's Unix login shell or PowerShell on
    /// Windows.
    pub fn login(
        &self,
        username: &str,
        password: &str,
        shell: Option<ShellChoice>,
    ) -> Result<Session<'_>, MachineError> {
        match &self.inner {
            MachineInner::Linux(os) => self.login_unix(os, username, password, shell),
            MachineInner::MacOS(os) => self.login_unix(os, username, password, shell),
            MachineInner::Windows(os) => {
                let actor = crate::login_windows(os, username, Some(password), false)
                    .map_err(MachineError::Login)?;
                Ok(Session::windows(
                    os,
                    actor,
                    shell.unwrap_or_else(Session::default_windows_choice),
                )?)
            }
        }
    }

    /// Opens a session for the boot-time standard account.
    ///
    /// Fresh VCE accounts use their username as their initial password.
    pub fn session(&self, shell: Option<ShellChoice>) -> Result<Session<'_>, MachineError> {
        self.login(&self.default_user, &self.default_user, shell)
    }

    /// Runs the built-in interactive logon screen and opens a shell session.
    pub fn interactive_session(
        &self,
        shell: Option<ShellChoice>,
    ) -> Result<Session<'_>, MachineError> {
        match &self.inner {
            MachineInner::Linux(os) => {
                let credentials = crate::login_screen::run(
                    os.unix(),
                    &os.display_name(),
                    &self.hostname,
                    &self.default_user,
                )
                .map_err(MachineError::Login)?;
                let choice = shell.unwrap_or_else(|| Session::default_choice(&credentials));
                Ok(Session::unix(os.unix(), credentials, choice)?)
            }
            MachineInner::MacOS(os) => {
                let credentials = crate::login_screen::run(
                    os.unix(),
                    &os.display_name(),
                    &self.hostname,
                    &self.default_user,
                )
                .map_err(MachineError::Login)?;
                let choice = shell.unwrap_or_else(|| Session::default_choice(&credentials));
                Ok(Session::unix(os.unix(), credentials, choice)?)
            }
            MachineInner::Windows(os) => {
                let actor = crate::login_screen::run_windows(
                    os,
                    &os.display_name(),
                    &self.hostname,
                    &self.default_user,
                )
                .map_err(MachineError::Login)?;
                Ok(Session::windows(
                    os,
                    actor,
                    shell.unwrap_or_else(Session::default_windows_choice),
                )?)
            }
        }
    }

    fn login_unix<'a>(
        &'a self,
        os: &'a impl UnixFlavor,
        username: &str,
        password: &str,
        shell: Option<ShellChoice>,
    ) -> Result<Session<'a>, MachineError> {
        let credentials = crate::login_with_password(os.unix(), username, password)?;
        let choice = shell.unwrap_or_else(|| Session::default_choice(&credentials));
        Ok(Session::unix(os.unix(), credentials, choice)?)
    }

    fn admin_actor(&self) -> Result<ActorId, MachineError> {
        match &self.inner {
            MachineInner::Linux(_) | MachineInner::MacOS(_) => Ok(UserId::ROOT.actor_id()),
            MachineInner::Windows(os) => os
                .users()
                .by_name("Administrator")
                .map(|user| ActorId::new(u64::from(user.rid())))
                .ok_or_else(|| MachineError::Login("Administrator account is missing".to_owned())),
        }
    }

    fn configuration_session(&self) -> Result<Session<'_>, MachineError> {
        match &self.inner {
            MachineInner::Linux(os) => configuration_unix_session(os.unix(), ShellChoice::Bash),
            MachineInner::MacOS(os) => configuration_unix_session(os.unix(), ShellChoice::Zsh),
            MachineInner::Windows(os) => Ok(Session::windows(
                os,
                self.admin_actor()?,
                ShellChoice::PowerShell,
            )?),
        }
    }
}

fn configuration_unix_session(
    unix: &os::UnixOs,
    shell: ShellChoice,
) -> Result<Session<'_>, MachineError> {
    let root = unix
        .users()
        .by_name("root")
        .ok_or_else(|| MachineError::Login("root account is missing".to_owned()))?;
    let credentials =
        os::Credentials::login(root.clone(), unix.groups().memberships_of(root.uid()));
    Ok(Session::unix(unix, credentials, shell)?)
}

/// Privileged machine configuration for an embedding application.
pub struct Configuration<'machine> {
    machine: &'machine Machine,
}

impl Configuration<'_> {
    /// Opens a persistent administrative shell session.
    ///
    /// Linux uses Bash as root, macOS uses Zsh as root, and Windows uses
    /// PowerShell as the built-in Administrator. This bypasses interactive
    /// login intentionally: it is machine construction authority, not a
    /// player login.
    pub fn session(&self) -> Result<Session<'_>, MachineError> {
        self.machine.configuration_session()
    }

    /// Writes or replaces a root-owned Unix system file, creating parents.
    pub fn write_file(
        &self,
        path: &str,
        content: impl AsRef<[u8]>,
        mode: FileMode,
    ) -> Result<(), MachineError> {
        if self.machine.os_kind() == OsKind::Windows {
            return Err(MachineError::Unsupported(
                "Unix file modes are unavailable on Windows",
            ));
        }
        os::setup::write_system_file(
            self.machine.engine(),
            Some(UserId::ROOT.actor_id()),
            path,
            content.as_ref(),
            mode,
        )?;
        Ok(())
    }

    /// Appends bytes to a root-owned Unix system file, creating parents.
    pub fn append_file(&self, path: &str, content: impl AsRef<[u8]>) -> Result<(), MachineError> {
        if self.machine.os_kind() == OsKind::Windows {
            return Err(MachineError::Unsupported(
                "Unix system-file configuration is unavailable on Windows",
            ));
        }
        os::setup::append_system_file(
            self.machine.engine(),
            Some(UserId::ROOT.actor_id()),
            path,
            content.as_ref(),
        )?;
        Ok(())
    }

    /// Changes a Unix file's permission mode.
    pub fn set_mode(&self, path: &str, mode: FileMode) -> Result<(), MachineError> {
        let unix = match &self.machine.inner {
            MachineInner::Linux(os) => os.unix(),
            MachineInner::MacOS(os) => os.unix(),
            MachineInner::Windows(_) => {
                return Err(MachineError::Unsupported(
                    "Unix file modes are unavailable on Windows",
                ));
            }
        };
        os::setup::set_file_mode(unix, Some(UserId::ROOT.actor_id()), path, mode)?;
        Ok(())
    }

    /// Runs one privileged command through the OS's default administrative
    /// shell and captures its result.
    ///
    /// This is the general OS-configuration escape hatch: account, package,
    /// firewall, and service changes use the same commands and state paths a
    /// user session uses.
    pub fn run(&self, command: &str) -> Result<CommandOutput, MachineError> {
        Ok(self.session()?.execute(command)?)
    }
}

/// An error from the supported VCE embedding API.
#[derive(Debug)]
pub enum MachineError {
    /// OS construction or mutation failed.
    Os(OsError),
    /// A generic Engine operation failed.
    Engine(engine::Error),
    /// Shell-session construction or use failed.
    Session(SessionError),
    /// Authentication failed before the OS returned a structured error.
    Login(String),
    /// The requested operation has no semantics on this OS profile.
    Unsupported(&'static str),
}

impl std::fmt::Display for MachineError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Os(error) => error.fmt(formatter),
            Self::Engine(error) => error.fmt(formatter),
            Self::Session(error) => error.fmt(formatter),
            Self::Login(message) => formatter.write_str(message),
            Self::Unsupported(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for MachineError {}

impl From<OsError> for MachineError {
    fn from(error: OsError) -> Self {
        Self::Os(error)
    }
}

impl From<engine::Error> for MachineError {
    fn from(error: engine::Error) -> Self {
        Self::Engine(error)
    }
}

impl From<SessionError> for MachineError {
    fn from(error: SessionError) -> Self {
        Self::Session(error)
    }
}
