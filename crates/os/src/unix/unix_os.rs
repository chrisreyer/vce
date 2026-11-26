//! The shared Unix operating system.
//!
//! [`UnixOs`] composes the state every Unix family shares: the Engine with
//! the Unix authorization policy installed, the user and group databases,
//! and the base environment. Concrete OSes ([`crate::linux::Linux`],
//! [`crate::macos::MacOS`]) configure it with their own layouts, default
//! accounts, and environments.
//!
//! The OS-facing helpers (`create_file`, `chmod`, ...) are the primitives
//! that OS commands are built on. They always run their engine
//! mutations through the actor derived from the caller's credentials, so the
//! policy is enforced on every operation.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use engine::{
    CreateOptions, Engine, EventType, Name, ObjectId, Timestamp, VirtualClock, VirtualPath,
};

use super::attrs::UnixAttrs;
use super::bootstrap::{Entry, materialize};
use super::group_database::UnixGroupDatabase;
use super::login_records;
use super::mode::FileMode;
use super::policy::UnixAuthorizationPolicy;
use super::user::UserId;
use super::user_database::UnixUserDatabase;
use crate::OsError;
use crate::environment::Environment;

use crate::network::NetworkState;
use crate::security::credentials::Credentials;

/// The environment variable holding the home directory.
const HOME_KEY: &str = "HOME";

/// The environment variable holding the login name.
const USER_KEY: &str = "USER";

/// The environment variable holding the login name (login compatibility).
const LOGNAME_KEY: &str = "LOGNAME";

/// The environment variable holding the login shell.
const SHELL_KEY: &str = "SHELL";

/// A Unix operating system built on the Engine.
pub struct UnixOs {
    name: &'static str,
    engine: Engine,
    users: Arc<UnixUserDatabase>,
    groups: Arc<UnixGroupDatabase>,
    environment: Environment,
    boot_time: Timestamp,
    commands: Arc<Mutex<BTreeMap<ObjectId, Arc<dyn crate::runtime::Command>>>>,
    namespaces: Mutex<BTreeMap<String, ObjectId>>,
    next_pid: AtomicU32,
    privileged_group: &'static str,
    /// The machine architecture (`arm64`, `x86_64`, ...) this OS presents.
    machine: &'static str,
    /// The OS version presented by this OS (for example `26.5`).
    version: &'static str,
    /// Set while the account files are rendered from the databases, so
    /// those writes are not read back.
    rendering_accounts: Arc<AtomicBool>,
}

/// Marks account-file rendering in progress until dropped.
pub struct RenderingAccounts<'a>(&'a AtomicBool);

impl Drop for RenderingAccounts<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// The virtual host name, read from `/etc/hostname` as root.
pub fn hostname(os: &UnixOs) -> String {
    // The host-name state lives where the OS keeps it: on macOS in the
    // SystemConfiguration preferences (there is no `/etc/hostname`),
    // elsewhere in `/etc/hostname`.
    if os.name() == "macOS" {
        let path = "/Library/Preferences/SystemConfiguration/preferences.plist"
            .parse::<VirtualPath>()
            .unwrap();
        if let Ok(object) = os
            .engine
            .lookup(Some(super::user::UserId::ROOT.actor_id()), &path)
            && let Ok(Some(bytes)) = os
                .engine
                .read(Some(super::user::UserId::ROOT.actor_id()), object)
        {
            let text = String::from_utf8_lossy(&bytes);
            if let Some(dict) = crate::macos::plist::parse(&text)
                && let Some(crate::macos::plist::PlistValue::String(name)) = dict.get("HostName")
            {
                return name.clone();
            }
        }
        return "vce".to_owned();
    }
    let path = "/etc/hostname".parse::<VirtualPath>().unwrap();
    if let Ok(object) = os
        .engine
        .lookup(Some(super::user::UserId::ROOT.actor_id()), &path)
        && let Ok(Some(bytes)) = os
            .engine
            .read(Some(super::user::UserId::ROOT.actor_id()), object)
    {
        return String::from_utf8_lossy(&bytes).trim().to_owned();
    }
    "vce".to_owned()
}

impl UnixOs {
    /// Constructs a Unix OS.
    ///
    /// The Engine is created with the Unix authorization policy sharing the
    /// given databases, and the virtual clock is seeded at `boot_time`, so
    /// every object created by the subsequent bootstrap carries realistic
    /// timestamps. `privileged_group` is the group whose members may elevate
    /// to root (`sudo` on Linux, `admin` on macOS).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: &'static str,
        users: UnixUserDatabase,
        groups: UnixGroupDatabase,
        environment: Environment,
        boot_time: Timestamp,
        privileged_group: &'static str,
        machine: &'static str,
        version: &'static str,
    ) -> Result<Self, OsError> {
        let users = Arc::new(users);
        let groups = Arc::new(groups);
        let policy = UnixAuthorizationPolicy::new(Arc::clone(&users), Arc::clone(&groups));
        let engine = Engine::new(Box::new(policy), Box::new(VirtualClock::new()));
        engine.set_time(boot_time);
        let commands = Arc::new(Mutex::new(BTreeMap::new()));
        // Executable behavior dies with its object: when a bound executable is
        // deleted (for example `rm /bin/ls` or `apt remove`), its binding is
        // dropped from the table so no stale behavior survives.
        {
            let commands_for_cleanup = Arc::clone(&commands);
            engine.subscribe(EventType::ObjectDeleted, move |event| {
                commands_for_cleanup
                    .lock()
                    .expect("command map lock poisoned")
                    .remove(&event.object);
            });
        }
        let rendering_accounts = Arc::new(AtomicBool::new(false));
        // On Linux the account files are the account database: any write
        // that did not come from the databases is read back into them.
        // macOS keeps accounts in the directory service instead.
        if name != "macOS" {
            let (engine_view, users, groups, rendering) = (
                engine.clone(),
                Arc::clone(&users),
                Arc::clone(&groups),
                Arc::clone(&rendering_accounts),
            );
            engine.subscribe(None, move |event| {
                if !matches!(
                    event.event_type,
                    EventType::ObjectWritten | EventType::ObjectCreated | EventType::ObjectMoved
                ) || rendering.load(Ordering::SeqCst)
                {
                    return;
                }
                let root = Some(super::user::UserId::ROOT.actor_id());
                for path in [
                    super::bootstrap::PASSWD_FILE,
                    super::bootstrap::SHADOW_FILE,
                    super::bootstrap::GROUP_FILE,
                ] {
                    let Ok(parsed) = path.parse::<VirtualPath>() else {
                        continue;
                    };
                    if engine_view.lookup(root, &parsed).ok() == Some(event.object)
                        && let Ok(Some(bytes)) = engine_view.read(root, event.object)
                    {
                        super::bootstrap::sync_from_file(
                            path,
                            &String::from_utf8_lossy(&bytes),
                            &users,
                            &groups,
                        );
                    }
                }
            });
        }
        Ok(Self {
            name,
            engine,
            users,
            groups,
            environment,
            boot_time,
            commands,
            namespaces: Mutex::new(BTreeMap::new()),
            next_pid: AtomicU32::new(1),
            privileged_group,
            machine,
            version,
            rendering_accounts,
        })
    }

    /// Marks the account files as being rendered from the databases.
    pub fn rendering_accounts(&self) -> RenderingAccounts<'_> {
        self.rendering_accounts.store(true, Ordering::SeqCst);
        RenderingAccounts(&self.rendering_accounts)
    }

    /// The OS's display name.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// The Engine this OS is built on.
    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// The user database.
    pub fn users(&self) -> &UnixUserDatabase {
        &self.users
    }

    /// The group database.
    pub fn groups(&self) -> &UnixGroupDatabase {
        &self.groups
    }

    /// The base environment (without per-user variables).
    pub fn environment(&self) -> &Environment {
        &self.environment
    }

    /// The boot time of this OS (virtual time at initialization).
    pub fn boot_time(&self) -> Timestamp {
        self.boot_time
    }

    /// Records a login attempt against the account's history
    /// (`/var/log/wtmp` or `/var/log/btmp`, read by `who` and `last`).
    pub fn record_login_attempt(&self, user: &str, success: bool) {
        let _ = login_records::record(
            &self.engine,
            Some(crate::unix::user::UserId::ROOT.actor_id()),
            user,
            success,
        );
    }

    /// The recorded successful logins, oldest first.
    pub fn login_entries(&self) -> Vec<login_records::LoginEntry> {
        login_records::entries(
            &self.engine,
            Some(crate::unix::user::UserId::ROOT.actor_id()),
        )
    }

    /// The group whose members may elevate to root.
    pub fn privileged_group(&self) -> &'static str {
        self.privileged_group
    }

    /// The machine architecture this OS presents (`arm64`, `x86_64`).
    pub fn machine(&self) -> &'static str {
        self.machine
    }

    /// The OS version this OS presents (for example `26.5` on macOS).
    pub fn version(&self) -> &'static str {
        self.version
    }

    /// The OS-visible detached namespace with the given name, creating it on
    /// first access.
    ///
    /// Detached namespaces hold the OS state that has no file home on a real
    /// machine — kernel state like processes and network interfaces, or a
    /// remote server's registry like a package index — so it cannot live in
    /// the main filesystem tree. Namespaces are created as root and are
    /// world-readable (0755), so every user can observe the OS state they
    /// hold (`ps`, `ufw status`, ...); individual objects inside a namespace
    /// carry their own ownership and permissions. The handle is stable for
    /// the OS's lifetime, so multiple sessions and runtimes share one
    /// namespace per OS.
    pub fn namespace(&self, name: &str) -> Result<ObjectId, OsError> {
        let mut namespaces = self.namespaces.lock().expect("namespaces lock poisoned");
        if let Some(id) = namespaces.get(name) {
            return Ok(*id);
        }
        let root_actor = UserId::ROOT.actor_id();
        let id = self
            .engine
            .create_detached_namespace(Some(root_actor), Name::new(name)?)?
            .id();
        self.engine
            .set_owner(Some(root_actor), id, Some(root_actor))?;
        self.engine.set_authorization(
            Some(root_actor),
            id,
            UnixAttrs {
                mode: FileMode::DIR_755,
                gid: super::group::GroupId::ROOT,
            }
            .to_authorization(),
        )?;
        namespaces.insert(name.to_owned(), id);
        Ok(id)
    }

    /// The virtual network state of this OS.
    pub fn network(&self) -> Result<NetworkState<'_>, OsError> {
        let namespace = self.namespace("network")?;
        Ok(NetworkState::new(&self.engine, namespace))
    }

    /// The firewall state of this OS: the ufw configuration
    /// files under `/etc/ufw`, the same truth `cat` sees.
    pub fn firewall(&self) -> Result<crate::firewall::UfwState<'_>, OsError> {
        Ok(crate::firewall::UfwState::new(&self.engine))
    }

    /// The service state of this OS: systemd's unit files,
    /// wants entries, and /run runtime state — the files themselves.
    pub fn service_state(&self) -> Result<crate::unix::service_state::ServiceState<'_>, OsError> {
        Ok(crate::unix::service_state::ServiceState::new(&self.engine))
    }

    /// Allocates a process id for this OS.
    ///
    /// Pid space is per-OS so that `ps` output is consistent across sessions
    /// and runtimes. Pid 0 is reserved and never minted; the
    /// space wraps past `u32::MAX` only if a session outlives four billion
    /// allocations.
    pub fn allocate_pid(&self) -> u32 {
        self.next_pid
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |pid| {
                Some(pid.wrapping_add(1).max(1))
            })
            .unwrap_or(1)
    }

    /// The next process id that will be allocated.
    pub fn next_pid_value(&self) -> u32 {
        self.next_pid.load(Ordering::Relaxed)
    }

    /// Materializes the boot filesystem layout (filesystem
    /// initialization). Runs as root.
    pub fn bootstrap_filesystem(&self, entries: &[Entry]) -> Result<(), OsError> {
        materialize(&self.engine, &self.users, &self.groups, entries)
    }

    /// The environment for a session: the base environment plus the user's
    /// home, login name, and shell.
    pub fn environment_for(&self, credentials: &Credentials) -> Environment {
        let mut environment = self.environment.clone();
        environment.set(HOME_KEY, credentials.user().home());
        environment.set(USER_KEY, credentials.user().name());
        environment.set(LOGNAME_KEY, credentials.user().name());
        environment.set(SHELL_KEY, credentials.user().shell());
        environment
    }

    /// Resolves a path for a session.
    pub fn resolve(
        &self,
        credentials: &Credentials,
        path: &VirtualPath,
    ) -> Result<ObjectId, OsError> {
        Ok(self.engine.lookup(Some(credentials.actor()), path)?)
    }

    /// Creates a file with a mode, owned by the session's user.
    ///
    /// The object appears with its owner and Unix attributes already set, in
    /// one atomic Engine mutation.
    pub fn create_file(
        &self,
        credentials: &Credentials,
        parent: ObjectId,
        name: Name,
        content: Option<Vec<u8>>,
        mode: FileMode,
    ) -> Result<ObjectId, OsError> {
        Ok(self.engine.create_file_with_options(
            Some(credentials.actor()),
            parent,
            name,
            content,
            self.create_options(credentials, mode),
        )?)
    }

    /// Creates a directory with a mode, owned by the session's user.
    pub fn create_directory(
        &self,
        credentials: &Credentials,
        parent: ObjectId,
        name: Name,
        mode: FileMode,
    ) -> Result<ObjectId, OsError> {
        Ok(self.engine.create_directory_with_options(
            Some(credentials.actor()),
            parent,
            name,
            self.create_options(credentials, mode),
        )?)
    }

    /// Reads a file's content for a session.
    pub fn read_file(
        &self,
        credentials: &Credentials,
        file: ObjectId,
    ) -> Result<Option<Vec<u8>>, OsError> {
        Ok(self.engine.read(Some(credentials.actor()), file)?)
    }

    /// Writes a file's content for a session.
    pub fn write_file(
        &self,
        credentials: &Credentials,
        file: ObjectId,
        content: Vec<u8>,
    ) -> Result<(), OsError> {
        Ok(self
            .engine
            .write(Some(credentials.actor()), file, content)?)
    }

    /// Changes a file's permission mode (`chmod` semantics).
    ///
    /// The current attributes are read as root so that the mode can be
    /// changed even on objects the session cannot read; the mutation itself
    /// runs as the session's actor and is subject to the policy.
    pub fn chmod(
        &self,
        credentials: &Credentials,
        object: ObjectId,
        mode: FileMode,
    ) -> Result<(), OsError> {
        let mut attrs = UnixAttrs::read_from(&self.engine, object)?;
        attrs.mode = mode;
        self.engine
            .set_permissions(Some(credentials.actor()), object, attrs.to_authorization())?;
        Ok(())
    }

    /// Changes an object's owner and/or group (`chown` semantics).
    ///
    /// `None` leaves the corresponding attribute unchanged. Changing the
    /// owner requires root by policy. The mutation is atomic:
    /// owner and group are updated under one lock and their events are
    /// dispatched as a single chain.
    pub fn chown(
        &self,
        credentials: &Credentials,
        object: ObjectId,
        owner: Option<UserId>,
        group: Option<super::group::GroupId>,
    ) -> Result<(), OsError> {
        if owner.is_none() && group.is_none() {
            return Ok(());
        }
        // Fast path: only owner
        if let Some(uid) = owner
            && group.is_none()
        {
            self.engine
                .set_owner(Some(credentials.actor()), object, Some(uid.actor_id()))?;
            return Ok(());
        }
        // Fast path: only group
        if let Some(gid) = group
            && owner.is_none()
        {
            let mut attrs = UnixAttrs::read_from(&self.engine, object)?;
            attrs.gid = gid;
            self.engine
                .set_group(Some(credentials.actor()), object, attrs.to_authorization())?;
            return Ok(());
        }
        // Both owner and group: atomic
        let owner_actor = owner.map(|uid| uid.actor_id());
        let authorization = if let Some(gid) = group {
            let mut attrs = UnixAttrs::read_from(&self.engine, object)?;
            attrs.gid = gid;
            Some(attrs.to_authorization())
        } else {
            None
        };
        self.engine.set_owner_and_authorization(
            Some(credentials.actor()),
            object,
            Some(owner_actor),
            authorization,
            EventType::GroupChanged,
        )?;
        Ok(())
    }

    /// Reads an object's Unix attributes (as root).
    pub fn attrs(&self, object: ObjectId) -> Result<UnixAttrs, OsError> {
        UnixAttrs::read_from(&self.engine, object)
    }

    /// Installs the shared Unix commands as executable files.
    ///
    /// Each command is materialized as a file in `/bin` with mode `0755`.
    /// The bindings are cached inside the OS so a [`crate::runtime::CommandRuntime`]
    /// can register them without re-creating files. Subsequent calls are
    /// idempotent: existing files are returned.
    pub fn install_default_commands(&self) -> Result<(), OsError> {
        let bindings = crate::unix::commands::install(self, crate::unix::user::UserId::ROOT)?;
        self.commands
            .lock()
            .expect("command map lock poisoned")
            .extend(bindings);
        Ok(())
    }

    /// The installed command bindings (object id to behavior).
    pub fn command_bindings(
        &self,
    ) -> std::collections::BTreeMap<ObjectId, std::sync::Arc<dyn crate::runtime::Command>> {
        self.commands
            .lock()
            .expect("command map lock poisoned")
            .clone()
    }

    /// The shared handle to the command bindings (for runtimes to share).
    pub(crate) fn commands_handle(
        &self,
    ) -> Arc<
        std::sync::Mutex<
            std::collections::BTreeMap<ObjectId, std::sync::Arc<dyn crate::runtime::Command>>,
        >,
    > {
        Arc::clone(&self.commands)
    }

    /// Extends the installed command bindings with additional commands.
    pub fn extend_commands(
        &self,
        bindings: std::collections::BTreeMap<ObjectId, std::sync::Arc<dyn crate::runtime::Command>>,
    ) {
        self.commands
            .lock()
            .expect("command map lock poisoned")
            .extend(bindings);
    }

    /// Registers a single binding directly (used by package managers at runtime).
    pub fn register_command(
        &self,
        object: ObjectId,
        command: std::sync::Arc<dyn crate::runtime::Command>,
    ) {
        self.commands
            .lock()
            .expect("command map lock poisoned")
            .insert(object, command);
    }

    /// Builds the create options for a session: the effective user as the
    /// owner (so an elevated root session creates root-owned objects, as on
    /// real Unix) and the given mode with the session's effective group.
    fn create_options(&self, credentials: &Credentials, mode: FileMode) -> CreateOptions {
        CreateOptions {
            owner: Some(credentials.actor()),
            authorization: UnixAttrs {
                mode,
                gid: credentials.effective_gid(),
            }
            .to_authorization(),
        }
    }
}
