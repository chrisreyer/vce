//! The supported embedding API: machine construction, configuration, state
//! observation, and sessions.

use engine::{ActorId, Engine, EventType, ObjectEvent, SubscriptionId, Timestamp, VirtualPath};
use os::linux::Linux;
use os::macos::MacOS;
use os::unix::user::UserId;
use os::windows::Windows;
use os::{FileMode, HostIdentity, OperatingSystem, OsError, UnixFlavor};

use crate::{CommandOutput, Session, SessionError, ShellChoice};

/// A semantic feature exposed by a machine profile's structured API.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Capability {
    /// Account and group inspection and configuration.
    Identity,
    /// Service inspection and configuration.
    Services,
    /// Firewall profile and rule inspection and configuration.
    FirewallRules,
    /// File ownership and mode inspection and atomic creation.
    FileMetadata,
    /// Commands can be promoted to structured failures on nonzero status.
    CheckedCommandExecution,
    /// Sessions expose cooperative cancellation and wall-clock deadlines.
    SessionCancellation,
    /// Process enumeration and control.
    Processes,
    /// Installed package inspection.
    Packages,
    /// Available package-update inspection.
    PackageUpdates,
    /// Startup-item inspection and configuration.
    StartupEntries,
    /// Scheduled-task inspection and configuration.
    ScheduledTasks,
    /// Authentication, password, and lockout policy.
    AuthenticationPolicy,
    /// Audit policy and records.
    Audit,
    /// Platform file ACLs.
    FileAcls,
    /// Windows registry objects.
    Registry,
    /// macOS preference domains.
    Preferences,
}

/// The macOS application firewall's preference domain.
const MACOS_FIREWALL: &str = "/Library/Preferences/com.apple.alf.plist";

/// Public account state, independent of VCE's internal OS representation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    /// Login name.
    pub name: String,
    /// Numeric user or account id.
    pub id: u32,
    /// Numeric primary group id.
    pub primary_group_id: u32,
    /// Display or GECOS name.
    pub full_name: String,
    /// Home-directory path.
    pub home: String,
    /// Login-shell path.
    pub shell: String,
    /// Whether authentication is locked.
    pub password_locked: bool,
}

/// Public group state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// Group name.
    pub name: String,
    /// Numeric group id.
    pub id: u32,
    /// Supplementary member names.
    pub members: Vec<String>,
}

/// Public service state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    /// Unit or service name.
    pub name: String,
    /// Human-readable description.
    pub description: String,
    /// Current runtime state.
    pub state: String,
    /// Startup state such as `enabled` or `disabled`.
    pub start_type: String,
}

/// Public firewall-rule state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallRule {
    /// Destination port.
    pub port: u16,
    /// Transport protocol.
    pub protocol: String,
    /// Policy action.
    pub action: String,
    /// Traffic direction.
    pub direction: String,
}

/// Public Unix file metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileMetadata {
    /// Owning account name.
    pub owner: String,
    /// Owning group name.
    pub group: String,
    /// Unix permission and special bits.
    pub mode: FileMode,
    /// Logical byte size.
    pub size: u64,
}

/// Public process state read from the selected OS's process namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Process {
    /// OS-assigned process id.
    pub pid: u32,
    /// Account that launched the process.
    pub user: String,
    /// Executable name.
    pub executable: String,
    /// Arguments after the executable name.
    pub arguments: String,
    /// OS lifecycle state.
    pub state: String,
    /// Working directory at launch.
    pub cwd: String,
}

/// Windows password and account-lockout policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordPolicy {
    /// Minimum password length.
    pub min_length: u32,
    /// Maximum password age in days.
    pub max_age_days: u32,
    /// Minimum password age in days.
    pub min_age_days: u32,
    /// Remembered password count.
    pub history: u32,
    /// Whether complexity rules are enabled.
    pub complexity: bool,
    /// Whether reversible password storage is enabled.
    pub reversible_encryption: bool,
    /// Failed logons before lockout; zero disables lockout.
    pub lockout_threshold: u32,
    /// Lockout duration in minutes.
    pub lockout_duration: u32,
    /// Lockout observation window in minutes.
    pub lockout_window: u32,
}

/// One Windows audit-policy category.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditCategory {
    /// Native category name.
    pub name: String,
    /// Whether successful events are audited.
    pub success: bool,
    /// Whether failed events are audited.
    pub failure: bool,
}

/// One Windows registry value from the real hive-file tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryValue {
    /// Registry value name.
    pub name: String,
    /// Native type such as `REG_SZ` or `REG_DWORD`.
    pub value_type: String,
    /// Text representation stored by VCE's registry model.
    pub data: String,
}

/// A scalar value in a macOS preference plist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreferenceValue {
    /// String preference.
    String(String),
    /// Integer preference.
    Integer(i64),
    /// Boolean preference.
    Boolean(bool),
}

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
    ///
    /// VCE normalizes this to the target OS's portable account-name form.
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
        if identity.is_reserved_username() {
            return Err(MachineError::InvalidConfiguration(format!(
                "'{}' is a reserved system account name",
                identity.username()
            )));
        }
        let default_user = identity.username().to_owned();
        let inner = match self.kind {
            OsKind::Linux => MachineInner::Linux(
                Linux::with_identity(&identity, self.boot_time)
                    .map_err(|error| identity_boot_error(&identity, error))?,
            ),
            OsKind::MacOS => MachineInner::MacOS(
                MacOS::with_identity(&identity, self.boot_time)
                    .map_err(|error| identity_boot_error(&identity, error))?,
            ),
            OsKind::Windows => MachineInner::Windows(
                Windows::with_identity(&identity, self.boot_time)
                    .map_err(|error| identity_boot_error(&identity, error))?,
            ),
        };
        Ok(Machine {
            inner,
            default_user,
            hostname: identity.hostname().to_owned(),
        })
    }
}

fn identity_boot_error(identity: &HostIdentity, error: OsError) -> MachineError {
    match &error {
        OsError::UserAlreadyExists(value) | OsError::GroupAlreadyExists(value)
            if value == identity.username() =>
        {
            MachineError::InvalidConfiguration(format!(
                "'{}' conflicts with a built-in account or group",
                identity.username()
            ))
        }
        _ => error.into(),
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

    /// The semantic structured capabilities implemented by this profile.
    pub fn capabilities(&self) -> Vec<Capability> {
        let mut capabilities = vec![
            Capability::CheckedCommandExecution,
            Capability::FileMetadata,
            Capability::SessionCancellation,
        ];
        match self.os_kind() {
            OsKind::Linux => capabilities.extend([
                Capability::Identity,
                Capability::Services,
                Capability::FirewallRules,
                Capability::Processes,
            ]),
            OsKind::MacOS => capabilities.extend([
                Capability::Identity,
                Capability::Processes,
                Capability::Preferences,
            ]),
            OsKind::Windows => {
                capabilities.retain(|capability| {
                    matches!(
                        capability,
                        Capability::CheckedCommandExecution | Capability::SessionCancellation
                    )
                });
                capabilities.extend([
                    Capability::Identity,
                    Capability::Services,
                    Capability::Processes,
                    Capability::AuthenticationPolicy,
                    Capability::Audit,
                    Capability::Registry,
                ]);
            }
        }
        capabilities.sort_unstable();
        capabilities
    }

    /// Whether this profile implements a semantic structured capability.
    pub fn supports(&self, capability: Capability) -> bool {
        self.capabilities().contains(&capability)
    }

    /// Returns a structured error unless this OS implements `capability`.
    pub fn require(&self, capability: Capability) -> Result<(), MachineError> {
        if self.supports(capability) {
            Ok(())
        } else {
            Err(MachineError::UnsupportedCapability {
                capability,
                os: self.os_kind(),
            })
        }
    }

    /// All accounts: Unix accounts in `/etc/passwd` order, or the Windows
    /// SAM's local accounts (id is the RID, `password_locked` is
    /// "disabled").
    pub fn accounts(&self) -> Result<Vec<Account>, MachineError> {
        let unix = match &self.inner {
            MachineInner::Linux(os) => os.unix(),
            MachineInner::MacOS(os) => os.unix(),
            MachineInner::Windows(os) => {
                return Ok(os
                    .users()
                    .users()
                    .into_iter()
                    .map(|user| Account {
                        name: user.name().to_owned(),
                        id: user.rid(),
                        // Local accounts' primary group is "None" (513).
                        primary_group_id: 513,
                        full_name: String::new(),
                        home: format!("C:\\Users\\{}", user.name()),
                        shell: String::new(),
                        password_locked: !user.enabled(),
                    })
                    .collect());
            }
        };
        Ok(unix
            .users()
            .users()
            .into_iter()
            .map(|user| Account {
                name: user.name().to_owned(),
                id: user.uid().get(),
                primary_group_id: user.primary_group().get(),
                full_name: user.gecos().to_owned(),
                home: user.home().to_owned(),
                shell: user.shell().to_owned(),
                password_locked: user.password().is_locked(),
            })
            .collect())
    }

    /// All groups: Unix groups in `/etc/group` order, or the Windows local
    /// groups (id is the well-known alias RID where there is one).
    pub fn groups(&self) -> Result<Vec<Group>, MachineError> {
        let unix = match &self.inner {
            MachineInner::Linux(os) => os.unix(),
            MachineInner::MacOS(os) => os.unix(),
            MachineInner::Windows(os) => {
                return Ok(os
                    .groups()
                    .into_iter()
                    .enumerate()
                    .map(|(index, group)| Group {
                        id: match group.name.to_ascii_lowercase().as_str() {
                            "administrators" => 544,
                            "users" => 545,
                            "guests" => 546,
                            "power users" => 547,
                            "backup operators" => 551,
                            "remote desktop users" => 555,
                            _ => 1000 + u32::try_from(index).unwrap_or(0),
                        },
                        name: group.name,
                        members: group.members,
                    })
                    .collect());
            }
        };
        Ok(unix
            .groups()
            .groups()
            .into_iter()
            .map(|group| Group {
                name: group.name().to_owned(),
                id: group.gid().get(),
                members: group.members().to_vec(),
            })
            .collect())
    }

    /// All services: Linux units (from unit, wants, and runtime files) or
    /// the Windows service database (`running`/`stopped`;
    /// `auto`/`demand`/`disabled`).
    pub fn services(&self) -> Result<Vec<Service>, MachineError> {
        let os = match &self.inner {
            MachineInner::Linux(os) => os,
            MachineInner::Windows(os) => {
                let services = os.service_state()?;
                return Ok(services
                    .entries()?
                    .into_iter()
                    .map(|(name, object)| Service {
                        description: services.display_name(object),
                        state: services.state(object),
                        start_type: services.start_type(object),
                        name,
                    })
                    .collect());
            }
            MachineInner::MacOS(_) => {
                return Err(MachineError::UnsupportedCapability {
                    capability: Capability::Services,
                    os: self.os_kind(),
                });
            }
        };
        let actor = Some(self.admin_actor()?);
        let state = os.unix().service_state()?;
        state
            .unit_names(actor)?
            .into_iter()
            .map(|name| {
                Ok(Service {
                    description: state.description(actor, &name),
                    state: state.state(actor, &name),
                    start_type: state.start_type(actor, &name),
                    name,
                })
            })
            .collect()
    }

    /// The Windows SMB shares, `(name, path, remark)`.
    pub fn shares(&self) -> Result<Vec<(String, String, String)>, MachineError> {
        let MachineInner::Windows(os) = &self.inner else {
            return Err(MachineError::Unsupported("shares are Windows state"));
        };
        Ok(os.shares()?.entries()?)
    }

    /// The Linux UFW rules, read from `/etc/ufw/user.rules`.
    pub fn firewall_rules(&self) -> Result<Vec<FirewallRule>, MachineError> {
        let MachineInner::Linux(os) = &self.inner else {
            return Err(MachineError::UnsupportedCapability {
                capability: Capability::FirewallRules,
                os: self.os_kind(),
            });
        };
        Ok(os
            .unix()
            .firewall()?
            .rules(Some(self.admin_actor()?))?
            .into_iter()
            .map(|rule| FirewallRule {
                port: rule.port,
                protocol: rule.protocol,
                action: rule.action,
                direction: if rule.direction.is_empty() {
                    "in".to_owned()
                } else {
                    rule.direction
                },
            })
            .collect())
    }

    /// Reads authoritative Unix ownership, mode, and size for a path.
    pub fn file_metadata(&self, path: &str) -> Result<FileMetadata, MachineError> {
        let unix = match &self.inner {
            MachineInner::Linux(os) => os.unix(),
            MachineInner::MacOS(os) => os.unix(),
            MachineInner::Windows(_) => {
                return Err(MachineError::UnsupportedCapability {
                    capability: Capability::FileMetadata,
                    os: self.os_kind(),
                });
            }
        };
        let path: VirtualPath = path.parse()?;
        let actor = Some(self.admin_actor()?);
        let object = self.engine().lookup(actor, &path)?;
        let metadata = self.engine().metadata(actor, object)?;
        let attrs = unix.attrs(object)?;
        let owner = metadata
            .owner()
            .and_then(os::unix::user::UserId::from_actor)
            .and_then(|uid| unix.users().get(uid))
            .map_or_else(|| "UNKNOWN".to_owned(), |user| user.name().to_owned());
        let group = unix
            .groups()
            .get(attrs.gid)
            .map_or_else(|| "UNKNOWN".to_owned(), |group| group.name().to_owned());
        Ok(FileMetadata {
            owner,
            group,
            mode: attrs.mode,
            size: self.engine().size(actor, object)?,
        })
    }

    /// Lists process records from the selected OS's own process namespace.
    ///
    /// This facade does not make processes an Engine concept: Unix and
    /// Windows allocate and maintain their namespaces, while VCE only maps
    /// those records into a stable embedding shape.
    pub fn processes(&self) -> Result<Vec<Process>, MachineError> {
        let actor = Some(self.admin_actor()?);
        let namespace = match &self.inner {
            MachineInner::Linux(os) => os.unix().namespace("processes")?,
            MachineInner::MacOS(os) => os.unix().namespace("processes")?,
            MachineInner::Windows(os) => os.processes()?.id(),
        };
        os::process::reconcile(self.engine(), actor, namespace)?;
        Ok(os::process::list(self.engine(), actor, namespace)?
            .into_iter()
            .map(|(_, process)| Process {
                pid: process.pid,
                user: process.user,
                executable: process.executable,
                arguments: process.arguments,
                state: process.state,
                cwd: process.cwd,
            })
            .collect())
    }

    /// Reads Windows password and lockout policy from the SAM registry hive.
    pub fn password_policy(&self) -> Result<PasswordPolicy, MachineError> {
        let MachineInner::Windows(os) = &self.inner else {
            return Err(MachineError::UnsupportedCapability {
                capability: Capability::AuthenticationPolicy,
                os: self.os_kind(),
            });
        };
        let policy = os.policy();
        Ok(PasswordPolicy {
            min_length: policy.min_length,
            max_age_days: policy.max_age_days,
            min_age_days: policy.min_age_days,
            history: policy.history,
            complexity: policy.complexity,
            reversible_encryption: policy.reversible_encryption,
            lockout_threshold: policy.lockout_threshold,
            lockout_duration: policy.lockout_duration,
            lockout_window: policy.lockout_window,
        })
    }

    /// Reads Windows audit categories from the SECURITY registry hive.
    pub fn audit_policy(&self) -> Result<Vec<AuditCategory>, MachineError> {
        let MachineInner::Windows(os) = &self.inner else {
            return Err(MachineError::UnsupportedCapability {
                capability: Capability::Audit,
                os: self.os_kind(),
            });
        };
        let policy = os.audit_policy();
        Ok([
            ("System", policy.system),
            ("Logon/Logoff", policy.logon),
            ("Account Management", policy.account_management),
            ("Account Logon", policy.account_logon),
            ("Policy Change", policy.policy_change),
            ("Privilege Use", policy.privilege_use),
            ("Object Access", policy.object_access),
        ]
        .into_iter()
        .map(|(name, (success, failure))| AuditCategory {
            name: name.to_owned(),
            success,
            failure,
        })
        .collect())
    }

    /// Reads every value directly under a Windows registry key.
    pub fn registry_values(
        &self,
        hive: &str,
        path: &str,
    ) -> Result<Vec<RegistryValue>, MachineError> {
        let MachineInner::Windows(os) = &self.inner else {
            return Err(MachineError::UnsupportedCapability {
                capability: Capability::Registry,
                os: self.os_kind(),
            });
        };
        let actor = Some(self.admin_actor()?);
        let registry = os.registry()?;
        let Some(key) = registry.key(actor, hive, path)? else {
            return Ok(Vec::new());
        };
        Ok(registry
            .values(actor, key)?
            .into_iter()
            .map(|value| RegistryValue {
                name: value.name,
                value_type: value.value_type,
                data: value.data,
            })
            .collect())
    }

    /// Reads a macOS preference domain from its actual plist file.
    pub fn preferences(
        &self,
        domain: &str,
    ) -> Result<std::collections::BTreeMap<String, PreferenceValue>, MachineError> {
        let MachineInner::MacOS(os) = &self.inner else {
            return Err(MachineError::UnsupportedCapability {
                capability: Capability::Preferences,
                os: self.os_kind(),
            });
        };
        let user = os
            .unix()
            .users()
            .by_name(&self.default_user)
            .ok_or_else(|| MachineError::Login("default macOS account is missing".to_owned()))?;
        let preferences =
            os::macos::preferences::Preferences::new(os.unix(), user.uid(), user.home());
        Ok(preferences
            .domain(Some(self.admin_actor()?), domain)?
            .unwrap_or_default()
            .into_iter()
            .map(|(key, value)| (key, preference_from_os(value)))
            .collect())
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
    ///
    /// Returns `None` when `path` does not exist or identifies an object that
    /// has no file content, such as a directory.
    pub fn read_file(&self, path: &str) -> Result<Option<Vec<u8>>, MachineError> {
        let path: VirtualPath = path.parse()?;
        let object = match self.engine().lookup(Some(self.admin_actor()?), &path) {
            Ok(object) => object,
            Err(engine::Error::PathNotFound(_)) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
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

    // --- OS-semantic methods for embedding applications ---

    /// Adds a Unix user to the machine.
    ///
    /// This directly manipulates the user database, equivalent to `useradd`.
    /// Only works on Linux and macOS.
    #[allow(clippy::too_many_arguments)]
    pub fn add_user(
        &self,
        username: &str,
        uid: u32,
        gid: u32,
        full_name: &str,
        home_dir: &str,
        shell: &str,
        password: &str,
    ) -> Result<(), MachineError> {
        use os::unix::group::GroupId;
        use os::unix::password::PasswordState;
        use os::unix::user::{UnixUser, UserId};

        let user = UnixUser::new(
            username,
            UserId::new(uid),
            GroupId::new(gid),
            full_name,
            home_dir,
            shell,
            PasswordState::hashed(password),
        );
        match &self.inner {
            MachineInner::Linux(os) => {
                if os.unix().groups().get(GroupId::new(gid)).is_none() {
                    return Err(OsError::UnknownGroupId(gid).into());
                }
                os.unix().users().add(user)?;
                os::setup::rerender_accounts(os.unix())?;
                Ok(())
            }
            MachineInner::MacOS(os) => {
                if os.unix().groups().get(GroupId::new(gid)).is_none() {
                    return Err(OsError::UnknownGroupId(gid).into());
                }
                os.unix().users().add(user)?;
                os::setup::rerender_accounts(os.unix())?;
                Ok(())
            }
            MachineInner::Windows(_) => Err(MachineError::Unsupported(
                "add_user is not available on Windows",
            )),
        }
    }

    /// Removes a Unix user from the machine.
    ///
    /// Only works on Linux and macOS.
    pub fn delete_user(&self, username: &str) -> Result<(), MachineError> {
        match &self.inner {
            MachineInner::Linux(os) => {
                os.unix().users().delete(username);
                os::setup::rerender_accounts(os.unix())?;
                Ok(())
            }
            MachineInner::MacOS(os) => {
                os.unix().users().delete(username);
                os::setup::rerender_accounts(os.unix())?;
                Ok(())
            }
            MachineInner::Windows(_) => Err(MachineError::Unsupported(
                "delete_user is not available on Windows",
            )),
        }
    }

    /// Whether an account exists (Windows names are case-insensitive).
    pub fn user_exists(&self, username: &str) -> bool {
        match &self.inner {
            MachineInner::Linux(os) => os.unix().users().by_name(username).is_some(),
            MachineInner::MacOS(os) => os.unix().users().by_name(username).is_some(),
            MachineInner::Windows(os) => os
                .users()
                .users()
                .iter()
                .any(|user| user.name().eq_ignore_ascii_case(username)),
        }
    }

    /// Adds a Unix group to the machine.
    ///
    /// Only works on Linux and macOS.
    /// If the group already exists, this is a no-op.
    pub fn add_group(&self, name: &str, gid: u32) -> Result<(), MachineError> {
        use os::unix::group::{GroupId, UnixGroup};

        let group = UnixGroup::new(name, GroupId::new(gid), []);
        match &self.inner {
            MachineInner::Linux(os) => {
                // Check if group already exists
                if os.unix().groups().by_name(name).is_some() {
                    return Ok(());
                }
                os.unix().groups().add(group)?;
                os::setup::rerender_accounts(os.unix())?;
                Ok(())
            }
            MachineInner::MacOS(os) => {
                // Check if group already exists
                if os.unix().groups().by_name(name).is_some() {
                    return Ok(());
                }
                os.unix().groups().add(group)?;
                os::setup::rerender_accounts(os.unix())?;
                Ok(())
            }
            MachineInner::Windows(_) => Err(MachineError::Unsupported(
                "add_group is not available on Windows",
            )),
        }
    }

    /// Adds a user to a group.
    ///
    /// Only works on Linux and macOS.
    pub fn add_user_to_group(&self, username: &str, group_name: &str) -> Result<(), MachineError> {
        match &self.inner {
            MachineInner::Linux(os) => {
                let unix = os.unix();
                let user = unix
                    .users()
                    .by_name(username)
                    .ok_or_else(|| MachineError::Login(format!("user '{username}' not found")))?;
                let group = unix.groups().by_name(group_name).ok_or_else(|| {
                    MachineError::Login(format!("group '{group_name}' not found"))
                })?;
                unix.groups().add_member(group.gid(), user.name())?;
                os::setup::rerender_accounts(unix)?;
                Ok(())
            }
            MachineInner::MacOS(os) => {
                let unix = os.unix();
                let user = unix
                    .users()
                    .by_name(username)
                    .ok_or_else(|| MachineError::Login(format!("user '{username}' not found")))?;
                let group = unix.groups().by_name(group_name).ok_or_else(|| {
                    MachineError::Login(format!("group '{group_name}' not found"))
                })?;
                unix.groups().add_member(group.gid(), user.name())?;
                os::setup::rerender_accounts(unix)?;
                Ok(())
            }
            MachineInner::Windows(_) => Err(MachineError::Unsupported(
                "add_user_to_group is not available on Windows",
            )),
        }
    }

    /// Whether a user is a member of a group (primary or supplementary on
    /// Unix; a local group member on Windows).
    pub fn user_in_group(&self, username: &str, group_name: &str) -> bool {
        let unix = match &self.inner {
            MachineInner::Linux(os) => os.unix(),
            MachineInner::MacOS(os) => os.unix(),
            MachineInner::Windows(os) => {
                return os.groups().iter().any(|group| {
                    group.name.eq_ignore_ascii_case(group_name)
                        && group
                            .members
                            .iter()
                            .any(|member| member.eq_ignore_ascii_case(username))
                });
            }
        };
        let Some(user) = unix.users().by_name(username) else {
            return false;
        };
        let Some(group) = unix.groups().by_name(group_name) else {
            return false;
        };
        user.primary_group() == group.gid() || group.has_member(user.name())
    }

    /// Turns the host firewall on or off: UFW, the macOS application
    /// firewall's `globalstate`, or Windows Defender Firewall.
    pub fn set_firewall_enabled(&self, enabled: bool) -> Result<(), MachineError> {
        match &self.inner {
            MachineInner::Linux(os) => {
                os.unix()
                    .firewall()?
                    .set_enabled(Some(self.admin_actor()?), enabled)?;
                Ok(())
            }
            MachineInner::MacOS(_) => self.configuration().set_preference(
                MACOS_FIREWALL,
                "globalstate",
                PreferenceValue::Integer(i64::from(enabled)),
            ),
            MachineInner::Windows(os) => Ok(os.firewall()?.set_enabled(enabled)?),
        }
    }

    /// Whether the host firewall is on.
    pub fn firewall_enabled(&self) -> Result<bool, MachineError> {
        match &self.inner {
            MachineInner::Linux(os) => Ok(os
                .unix()
                .firewall()?
                .is_enabled(Some(self.admin_actor()?))?),
            MachineInner::MacOS(_) => Ok(matches!(
                self.preferences(MACOS_FIREWALL)?.get("globalstate"),
                Some(PreferenceValue::Integer(state)) if *state > 0
            )),
            MachineInner::Windows(os) => Ok(os.firewall()?.is_enabled()?),
        }
    }

    /// Sets the file permission mode on a Unix file.
    pub fn set_file_mode(&self, path: &str, mode: FileMode) -> Result<(), MachineError> {
        match &self.inner {
            MachineInner::Linux(os) => {
                os::setup::set_file_mode(os.unix(), Some(self.admin_actor()?), path, mode)?;
                Ok(())
            }
            MachineInner::MacOS(os) => {
                os::setup::set_file_mode(os.unix(), Some(self.admin_actor()?), path, mode)?;
                Ok(())
            }
            MachineInner::Windows(_) => Err(MachineError::Unsupported(
                "set_file_mode is not available on Windows",
            )),
        }
    }

    /// Re-renders account files (/etc/passwd, /etc/group, /etc/shadow)
    /// from the live databases.
    ///
    /// Only works on Linux and macOS.
    pub fn rerender_accounts(&self) -> Result<(), MachineError> {
        match &self.inner {
            MachineInner::Linux(os) => {
                os::setup::rerender_accounts(os.unix())?;
                Ok(())
            }
            MachineInner::MacOS(os) => {
                os::setup::rerender_accounts(os.unix())?;
                Ok(())
            }
            MachineInner::Windows(_) => Err(MachineError::Unsupported(
                "rerender_accounts is not available on Windows",
            )),
        }
    }

    /// Gets the file permission mode for a Unix file.
    ///
    /// Returns the FileMode (e.g., 600, 644, 755) for the specified path.
    /// Only works on Linux and macOS.
    pub fn file_mode(&self, path: &str) -> Result<FileMode, MachineError> {
        if self.os_kind() == OsKind::Windows {
            return Err(MachineError::Unsupported(
                "Unix file modes are unavailable on Windows",
            ));
        }
        let path: VirtualPath = path.parse()?;
        let object = self.engine().lookup(Some(self.admin_actor()?), &path)?;
        let metadata = self.engine().metadata(Some(self.admin_actor()?), object)?;

        // Extract the UnixAttrs from the authorization to get the mode
        let attrs = os::unix::attrs::UnixAttrs::from_authorization(metadata.authorization())
            .map_err(|reason| MachineError::Os(OsError::InvalidUnixAttrs(object, reason)))?;

        Ok(attrs.mode)
    }

    /// Installs a systemd service unit.
    ///
    /// Creates the unit definition file, sets its state, and enables/disables it.
    /// Only works on Linux.
    pub fn install_service(
        &self,
        name: &str,
        description: &str,
        state: &str,
        enabled: bool,
    ) -> Result<(), MachineError> {
        match &self.inner {
            MachineInner::Linux(os) => {
                os.unix().service_state()?.install_unit(
                    Some(self.admin_actor()?),
                    name,
                    description,
                    state,
                    enabled,
                )?;
                Ok(())
            }
            MachineInner::MacOS(_) => Err(MachineError::Unsupported(
                "install_service is not available on macOS",
            )),
            MachineInner::Windows(_) => Err(MachineError::Unsupported(
                "install_service is not available on Windows",
            )),
        }
    }

    /// Sets the state of a systemd service (active/inactive).
    pub fn set_service_state(&self, name: &str, state: &str) -> Result<(), MachineError> {
        match &self.inner {
            MachineInner::Linux(os) => {
                os.unix()
                    .service_state()?
                    .set_state(Some(self.admin_actor()?), name, state)?;
                Ok(())
            }
            MachineInner::MacOS(_) => Err(MachineError::Unsupported(
                "set_service_state is not available on macOS",
            )),
            MachineInner::Windows(_) => Err(MachineError::Unsupported(
                "set_service_state is not available on Windows",
            )),
        }
    }

    /// Sets the start type of a systemd service (enabled/disabled).
    pub fn set_service_start_type(&self, name: &str, start_type: &str) -> Result<(), MachineError> {
        match &self.inner {
            MachineInner::Linux(os) => {
                os.unix().service_state()?.set_start_type(
                    Some(self.admin_actor()?),
                    name,
                    start_type,
                )?;
                Ok(())
            }
            MachineInner::MacOS(_) => Err(MachineError::Unsupported(
                "set_service_start_type is not available on macOS",
            )),
            MachineInner::Windows(_) => Err(MachineError::Unsupported(
                "set_service_start_type is not available on Windows",
            )),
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
        os::Credentials::login(root.clone(), unix.groups().memberships_of(root.name()));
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

    /// Creates or replaces a Unix file with bytes, owner, group, and mode as
    /// one atomic mutation. Missing parent directories are root-owned 0755.
    pub fn write_file_with_metadata(
        &self,
        path: &str,
        content: impl AsRef<[u8]>,
        owner: &str,
        group: &str,
        mode: FileMode,
    ) -> Result<(), MachineError> {
        let unix = match &self.machine.inner {
            MachineInner::Linux(os) => os.unix(),
            MachineInner::MacOS(os) => os.unix(),
            MachineInner::Windows(_) => {
                return Err(MachineError::UnsupportedCapability {
                    capability: Capability::FileMetadata,
                    os: self.machine.os_kind(),
                });
            }
        };
        os::setup::write_file_with_metadata(
            unix,
            Some(self.machine.admin_actor()?),
            path,
            content.as_ref(),
            owner,
            group,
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

    /// Runs one privileged command and promotes a nonzero shell status into
    /// a structured error that retains stdout, stderr, and the exit status.
    pub fn run_checked(&self, command: &str) -> Result<CommandOutput, MachineError> {
        let output = self.run(command)?;
        if output.success() {
            Ok(output)
        } else {
            Err(MachineError::CommandFailed(output))
        }
    }

    /// Replaces Windows password and lockout policy in its SAM registry keys.
    pub fn set_password_policy(&self, policy: &PasswordPolicy) -> Result<(), MachineError> {
        let MachineInner::Windows(os) = &self.machine.inner else {
            return Err(MachineError::UnsupportedCapability {
                capability: Capability::AuthenticationPolicy,
                os: self.machine.os_kind(),
            });
        };
        os.set_policy(os::windows::PasswordPolicy {
            min_length: policy.min_length,
            max_age_days: policy.max_age_days,
            min_age_days: policy.min_age_days,
            history: policy.history,
            complexity: policy.complexity,
            reversible_encryption: policy.reversible_encryption,
            lockout_threshold: policy.lockout_threshold,
            lockout_duration: policy.lockout_duration,
            lockout_window: policy.lockout_window,
        });
        Ok(())
    }

    /// Replaces Windows audit policy in its SECURITY registry keys.
    pub fn set_audit_policy(&self, categories: &[AuditCategory]) -> Result<(), MachineError> {
        let MachineInner::Windows(os) = &self.machine.inner else {
            return Err(MachineError::UnsupportedCapability {
                capability: Capability::Audit,
                os: self.machine.os_kind(),
            });
        };
        let setting = |name: &str| {
            categories
                .iter()
                .find(|category| category.name.eq_ignore_ascii_case(name))
                .map_or((false, false), |category| {
                    (category.success, category.failure)
                })
        };
        os.set_audit_policy(os::windows::AuditPolicy {
            system: setting("System"),
            logon: setting("Logon/Logoff"),
            account_management: setting("Account Management"),
            account_logon: setting("Account Logon"),
            policy_change: setting("Policy Change"),
            privilege_use: setting("Privilege Use"),
            object_access: setting("Object Access"),
        });
        Ok(())
    }

    /// Sets one Windows registry value in the real hive-file tree.
    pub fn set_registry_value(
        &self,
        hive: &str,
        path: &str,
        name: &str,
        value_type: &str,
        data: &str,
    ) -> Result<(), MachineError> {
        let MachineInner::Windows(os) = &self.machine.inner else {
            return Err(MachineError::UnsupportedCapability {
                capability: Capability::Registry,
                os: self.machine.os_kind(),
            });
        };
        os.registry()?.set_value(
            Some(self.machine.admin_actor()?),
            hive,
            path,
            name,
            value_type,
            data,
        )?;
        Ok(())
    }

    /// Sets one macOS preference key in the same plist used by `defaults`.
    pub fn set_preference(
        &self,
        domain: &str,
        key: &str,
        value: PreferenceValue,
    ) -> Result<(), MachineError> {
        let MachineInner::MacOS(os) = &self.machine.inner else {
            return Err(MachineError::UnsupportedCapability {
                capability: Capability::Preferences,
                os: self.machine.os_kind(),
            });
        };
        let user = os
            .unix()
            .users()
            .by_name(&self.machine.default_user)
            .ok_or_else(|| MachineError::Login("default macOS account is missing".to_owned()))?;
        os::macos::preferences::Preferences::new(os.unix(), user.uid(), user.home()).set(
            Some(self.machine.admin_actor()?),
            domain,
            key,
            preference_to_os(value),
        )?;
        Ok(())
    }
}

fn preference_from_os(value: os::macos::plist::PlistValue) -> PreferenceValue {
    match value {
        os::macos::plist::PlistValue::String(value) => PreferenceValue::String(value),
        os::macos::plist::PlistValue::Integer(value) => PreferenceValue::Integer(value),
        os::macos::plist::PlistValue::Boolean(value) => PreferenceValue::Boolean(value),
    }
}

fn preference_to_os(value: PreferenceValue) -> os::macos::plist::PlistValue {
    match value {
        PreferenceValue::String(value) => os::macos::plist::PlistValue::String(value),
        PreferenceValue::Integer(value) => os::macos::plist::PlistValue::Integer(value),
        PreferenceValue::Boolean(value) => os::macos::plist::PlistValue::Boolean(value),
    }
}

/// An error from the supported VCE embedding API.
#[derive(Debug)]
#[non_exhaustive]
pub enum MachineError {
    /// Machine builder input cannot produce a usable standard account.
    InvalidConfiguration(String),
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
    /// A semantic operation is not implemented by this OS profile.
    UnsupportedCapability {
        /// The requested semantic feature.
        capability: Capability,
        /// The selected OS profile.
        os: OsKind,
    },
    /// A checked command ran but returned a nonzero status.
    CommandFailed(CommandOutput),
}

impl std::fmt::Display for MachineError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfiguration(message) => {
                write!(formatter, "invalid machine configuration: {message}")
            }
            Self::Os(error) => error.fmt(formatter),
            Self::Engine(error) => error.fmt(formatter),
            Self::Session(error) => error.fmt(formatter),
            Self::Login(message) => formatter.write_str(message),
            Self::Unsupported(message) => formatter.write_str(message),
            Self::UnsupportedCapability { capability, os } => {
                write!(formatter, "{capability:?} is not supported by {os:?}")
            }
            Self::CommandFailed(output) => write!(
                formatter,
                "command failed with status {}: {}",
                output.status(),
                output.stderr_text().trim_end()
            ),
        }
    }
}

impl std::error::Error for MachineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Os(error) => Some(error),
            Self::Engine(error) => Some(error),
            Self::Session(error) => Some(error),
            Self::InvalidConfiguration(_)
            | Self::Login(_)
            | Self::Unsupported(_)
            | Self::UnsupportedCapability { .. }
            | Self::CommandFailed(_) => None,
        }
    }
}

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
