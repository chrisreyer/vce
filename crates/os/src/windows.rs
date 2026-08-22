//! The Windows operating system (spec §18).
//!
//! This is a deliberate foundation, not a full model: Windows boots with a
//! realistic `C:\` layout, user accounts (modeled by their security
//! identifier RID), and environment, and its authorization policy requires a
//! known account for every operation. The Windows security model proper —
//! SIDs, DACLs/ACEs, password authentication, drive letters — is future work
//! and is documented where relevant.
//!
//! Paths are stored with `/` separators internally (the Engine's convention);
//! Windows path presentation (backslashes, drive letters) is a later concern.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use engine::{
    ActorId, AuthorizationPolicy, AuthorizationRequest, AuthorizationResult, CreateOptions,
    DetachedNamespace, Engine, MetadataPatch, MetadataValue, ObjectId, Timestamp, VirtualClock,
    VirtualPath,
};

use super::{Environment, HostIdentity, OperatingSystem, OsError};

pub mod command;
pub mod commands;
pub mod path;
pub mod registry;

/// The RID of the built-in `Administrator` account.
const ADMINISTRATOR_RID: u32 = 500;

/// The RID of the first non-built-in (standard) user account.
const FIRST_STANDARD_USER_RID: u32 = 1001;

/// The environment variable holding the executable search path (see
/// [`crate::environment::PATH_KEY`]).
///
/// Paths use the engine's internal `/` convention (drive-letter
/// presentation is a later concern), so entries resolve against the virtual
/// filesystem directly.
const PATH: &str = "/Windows/System32;/Windows";

/// The environment variable holding the computer (machine) name.
const COMPUTERNAME_KEY: &str = "COMPUTERNAME";

/// The layout of the `C:\` drive.
const LAYOUT: &[&str] = &[
    "/",
    "/Windows",
    "/Windows/System32",
    "/Windows/System32/drivers",
    "/Windows/System32/drivers/etc",
    "/Windows/Temp",
    "/Program Files",
    "/Program Files (x86)",
    "/ProgramData",
    "/Users",
    "/Users/Administrator",
    "/Users/Public",
];

/// The `C:\Windows\System32\drivers\etc\hosts` content of a clean install.
const HOSTS: &str = "# Copyright (c) 1993-2009 Microsoft Corp.\n\
#\n\
# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\n\
127.0.0.1       localhost\n\
::1             localhost\n";

/// A Windows user account.
///
/// Accounts are identified by their relative identifier (RID), the numeric
/// suffix of a security identifier. The full SID structure is future work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsUser {
    name: String,
    rid: u32,
    /// Whether the account is enabled (built-in accounts such as
    /// `Administrator` are disabled by default, like real Windows).
    enabled: bool,
    /// The account's password, stored as a deterministic digest (no
    /// plaintext is kept in virtual memory).
    password: String,
    /// Whether the account's password expires per the policy.
    password_expires: bool,
}

impl WindowsUser {
    /// Creates a user account.
    pub fn new(name: impl Into<String>, rid: u32) -> Self {
        Self {
            name: name.into(),
            rid,
            enabled: true,
            password: password_digest(""),
            password_expires: true,
        }
    }

    /// Marks the account enabled or disabled (builder form).
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Sets the account's password (builder form).
    pub fn with_password(mut self, password: &str) -> Self {
        self.password = password_digest(password);
        self
    }

    /// Whether the account is enabled.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Whether the account has a password set (an empty password means a
    /// fresh install: the logon does not prompt).
    pub fn has_password(&self) -> bool {
        self.password != password_digest("")
    }

    /// The account name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The relative identifier of the account.
    pub fn rid(&self) -> u32 {
        self.rid
    }

    /// Sets the account's password.
    pub fn set_password(&mut self, password: &str) {
        self.password = password_digest(password);
    }

    /// Sets whether the account is enabled.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// Whether the account's password expires according to the policy.
    pub fn password_expires(&self) -> bool {
        self.password_expires
    }

    /// Sets whether the account's password expires.
    pub fn set_password_expires(&mut self, expires: bool) {
        self.password_expires = expires;
    }
}

/// A deterministic digest of a password, in place of a real hash.
fn password_digest(password: &str) -> String {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in password.bytes().chain([0xff]) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

/// The Windows user database.
pub struct WindowsUserDatabase {
    users: Mutex<BTreeMap<u32, WindowsUser>>,
}

impl WindowsUserDatabase {
    /// Creates an empty database.
    pub fn new() -> Self {
        Self {
            users: Mutex::new(BTreeMap::new()),
        }
    }

    /// Adds a user. Fails if a user with the same name or RID exists.
    pub fn add(&self, user: WindowsUser) -> Result<(), OsError> {
        let mut users = self
            .users
            .lock()
            .expect("windows user database lock poisoned");
        if users
            .values()
            .any(|existing| existing.name() == user.name())
        {
            return Err(OsError::UserAlreadyExists(user.name().to_owned()));
        }
        if users.contains_key(&user.rid()) {
            return Err(OsError::UserAlreadyExists(user.rid().to_string()));
        }
        users.insert(user.rid(), user);
        Ok(())
    }

    /// Returns a user by RID.
    pub fn get(&self, rid: u32) -> Option<WindowsUser> {
        self.users
            .lock()
            .expect("windows user database lock poisoned")
            .get(&rid)
            .cloned()
    }

    /// Returns a user by name (case-insensitive, like Windows accounts).
    pub fn by_name(&self, name: &str) -> Option<WindowsUser> {
        self.users
            .lock()
            .expect("windows user database lock poisoned")
            .values()
            .find(|user| user.name().eq_ignore_ascii_case(name))
            .cloned()
    }

    /// All users, sorted by RID.
    pub fn users(&self) -> Vec<WindowsUser> {
        self.users
            .lock()
            .expect("windows user database lock poisoned")
            .values()
            .cloned()
            .collect()
    }

    /// Removes a user by name; returns whether the account existed.
    pub fn delete(&self, name: &str) -> bool {
        let mut users = self
            .users
            .lock()
            .expect("windows user database lock poisoned");
        let Some(rid) = users
            .values()
            .find(|user| user.name().eq_ignore_ascii_case(name))
            .map(|user| user.rid())
        else {
            return false;
        };
        users.remove(&rid);
        true
    }

    /// Sets a user's password; returns whether the account exists.
    pub fn set_password(&self, name: &str, password: &str) -> bool {
        let mut users = self
            .users
            .lock()
            .expect("windows user database lock poisoned");
        let Some(user) = users
            .values_mut()
            .find(|user| user.name().eq_ignore_ascii_case(name))
        else {
            return false;
        };
        user.set_password(password);
        true
    }

    /// Sets whether a user's password expires; returns whether the
    /// account exists.
    pub fn set_password_expires(&self, name: &str, expires: bool) -> bool {
        let mut users = self
            .users
            .lock()
            .expect("windows user database lock poisoned");
        let Some(user) = users
            .values_mut()
            .find(|user| user.name().eq_ignore_ascii_case(name))
        else {
            return false;
        };
        user.set_password_expires(expires);
        true
    }

    /// Enables or disables a user; returns whether the account exists.
    pub fn set_enabled(&self, name: &str, enabled: bool) -> bool {
        let mut users = self
            .users
            .lock()
            .expect("windows user database lock poisoned");
        let Some(user) = users
            .values_mut()
            .find(|user| user.name().eq_ignore_ascii_case(name))
        else {
            return false;
        };
        user.set_enabled(enabled);
        true
    }

    /// The next free RID, starting after the highest in use (standard users
    /// begin at 1001, like real Windows).
    pub fn next_rid(&self) -> u32 {
        let users = self
            .users
            .lock()
            .expect("windows user database lock poisoned");
        (users.keys().next_back().copied().unwrap_or(1000) + 1).max(1001)
    }
}

/// The Windows password policy (`net accounts`), as a shared cell so
/// `net accounts /minpwlen:8` takes effect immediately.
#[derive(Clone, Debug)]
pub struct PasswordPolicy {
    /// Minimum password length (0 by default, like a fresh install).
    pub min_length: u32,
    /// Maximum password age in days (42 by default).
    pub max_age_days: u32,
    /// Minimum password age in days.
    pub min_age_days: u32,
    /// Length of password history maintained.
    pub history: u32,
    /// Whether passwords must meet complexity requirements.
    pub complexity: bool,
    /// Whether passwords are stored using reversible encryption.
    pub reversible_encryption: bool,
    /// Lockout threshold: failed logons before lockout (0 is never).
    pub lockout_threshold: u32,
    /// Lockout duration in minutes.
    pub lockout_duration: u32,
    /// Lockout observation window in minutes.
    pub lockout_window: u32,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            min_length: 0,
            max_age_days: 42,
            min_age_days: 0,
            history: 0,
            complexity: false,
            reversible_encryption: false,
            lockout_threshold: 10,
            lockout_duration: 10,
            lockout_window: 10,
        }
    }
}

/// The audit policy (secpol "Audit Policy", spec §46): which categories
/// record success and/or failure events. `secedit` exports it and
/// `auditpol` reads and sets it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditPolicy {
    /// System: security state change, system integrity, and so on.
    pub system: (bool, bool),
    /// Logon and logoff events.
    pub logon: (bool, bool),
    /// Account management (user and group changes).
    pub account_management: (bool, bool),
    /// Account logon events (credential validation, Kerberos).
    pub account_logon: (bool, bool),
    /// Policy change.
    pub policy_change: (bool, bool),
    /// Privilege use.
    pub privilege_use: (bool, bool),
    /// Object access (file share, registry, removable storage).
    pub object_access: (bool, bool),
}

impl Default for WindowsUserDatabase {
    fn default() -> Self {
        Self::new()
    }
}

/// The Engine authorization policy for Windows.
///
/// Every operation requires an actor that maps to a known account. ACL
/// enforcement (DACLs/ACEs) is future work; this is the authentication gate.
pub struct WindowsAuthorizationPolicy {
    users: Arc<WindowsUserDatabase>,
}

impl WindowsAuthorizationPolicy {
    /// Creates the policy over the user database.
    pub fn new(users: Arc<WindowsUserDatabase>) -> Self {
        Self { users }
    }
}

impl AuthorizationPolicy for WindowsAuthorizationPolicy {
    fn authorize(&self, request: &AuthorizationRequest<'_>) -> AuthorizationResult {
        match request.actor {
            Some(actor) if self.users.get(actor.get() as u32).is_some() => {
                AuthorizationResult::Allowed
            }
            _ => AuthorizationResult::Denied {
                reason: Some("a known account is required".to_owned()),
            },
        }
    }
}

/// A local group (for example `Administrators`), with its members.
#[derive(Clone, Debug)]
pub struct WindowsGroup {
    /// The group name.
    pub name: String,
    /// The member account names.
    pub members: Vec<String>,
}

/// The Windows operating system.
pub struct Windows {
    engine: Engine,
    users: Arc<WindowsUserDatabase>,
    environment: Environment,
    commands: Arc<Mutex<BTreeMap<engine::ObjectId, std::sync::Arc<dyn command::WindowsCommand>>>>,
    boot_time: Timestamp,
    /// The local groups (spec §18: OS state commands observe and mutate).
    groups: Arc<Mutex<Vec<WindowsGroup>>>,
    /// The password policy (`net accounts`).
    policy: Arc<Mutex<PasswordPolicy>>,
    /// The audit policy (`auditpol`, `secedit`).
    audit_policy: Arc<Mutex<AuditPolicy>>,
    /// The cached detached namespaces.
    namespaces: Mutex<BTreeMap<String, engine::ObjectId>>,
    /// The next process id to allocate (spec §38).
    next_pid: AtomicU32,
}

impl Windows {
    /// Boots a Windows system at the given virtual time, mirroring the host
    /// machine's user and computer name.
    pub fn new(boot_time: Timestamp) -> Result<Self, OsError> {
        Self::with_identity(&HostIdentity::from_host(), boot_time)
    }

    /// Boots a Windows system with an explicit identity, at the given
    /// virtual time.
    ///
    /// The standard user account is named after the identity's username
    /// unless it is reserved (a built-in account such as `Administrator`),
    /// in which case only the built-in accounts exist.
    pub fn with_identity(identity: &HostIdentity, boot_time: Timestamp) -> Result<Self, OsError> {
        let users = Arc::new(WindowsUserDatabase::new());
        users.add(WindowsUser::new("Administrator", ADMINISTRATOR_RID).with_enabled(false))?;

        let standard_user = if identity.is_reserved_username() {
            None
        } else {
            let name = identity.username().to_owned();
            users.add(WindowsUser::new(&name, FIRST_STANDARD_USER_RID))?;
            Some(name)
        };

        let policy = WindowsAuthorizationPolicy::new(Arc::clone(&users));
        let engine = Engine::new(Box::new(policy), Box::new(VirtualClock::new()));
        engine.set_time(boot_time);

        let mut environment = Environment::new();
        environment.set(crate::environment::PATH_KEY, PATH);
        environment.set(COMPUTERNAME_KEY, identity.hostname());

        // The standard local groups, with the standard user and the
        // built-in accounts as members.
        let all_users: Vec<String> = users
            .users()
            .iter()
            .map(|user| user.name().to_owned())
            .collect();
        let groups = vec![
            WindowsGroup {
                name: "Administrators".to_owned(),
                members: all_users.clone(),
            },
            WindowsGroup {
                name: "Users".to_owned(),
                members: all_users.clone(),
            },
            WindowsGroup {
                name: "Guests".to_owned(),
                members: Vec::new(),
            },
        ];
        let windows = Self {
            engine,
            users,
            environment,
            commands: Arc::new(Mutex::new(BTreeMap::new())),
            boot_time,
            groups: Arc::new(Mutex::new(groups)),
            policy: Arc::new(Mutex::new(PasswordPolicy::default())),
            audit_policy: Arc::new(Mutex::new(AuditPolicy::default())),
            namespaces: Mutex::new(BTreeMap::new()),
            next_pid: AtomicU32::new(1024),
        };
        // The service state model: the standard Windows services, as
        // Engine objects in a detached namespace (spec §46: OS state
        // commands such as `sc` observe). Each object's content is its
        // state; its metadata carries the display name, binary path, and
        // account of the real service.
        if let Ok(services) = windows.namespace("services") {
            let admin = engine::ActorId::new(500);
            for (name, state, display, binary, account, start_type) in [
                (
                    "PlugPlay",
                    "running",
                    "auto",
                    "Plug and Play",
                    "C:\\Windows\\system32\\services.exe",
                    "LocalSystem",
                ),
                (
                    "Power",
                    "running",
                    "auto",
                    "Power",
                    "C:\\Windows\\system32\\services.exe",
                    "LocalSystem",
                ),
                (
                    "RpcSs",
                    "running",
                    "auto",
                    "Remote Procedure Call (RPC)",
                    "C:\\Windows\\system32\\svchost.exe -k rpcss",
                    "LocalSystem",
                ),
                (
                    "DcomLaunch",
                    "running",
                    "auto",
                    "DCOM Server Process Launcher",
                    "C:\\Windows\\system32\\svchost.exe -k DcomLaunch",
                    "LocalSystem",
                ),
                (
                    "EventLog",
                    "running",
                    "auto",
                    "Windows Event Log",
                    "C:\\Windows\\System32\\svchost.exe -k LocalServiceNetworkRestricted",
                    "LocalService",
                ),
                (
                    "LanmanWorkstation",
                    "running",
                    "auto",
                    "Workstation",
                    "C:\\Windows\\System32\\svchost.exe -k NetworkService",
                    "NetworkService",
                ),
                (
                    "LanmanServer",
                    "running",
                    "auto",
                    "Server",
                    "C:\\Windows\\System32\\svchost.exe -k netsvcs",
                    "LocalSystem",
                ),
                (
                    "Dhcp",
                    "running",
                    "auto",
                    "DHCP Client",
                    "C:\\Windows\\System32\\svchost.exe -k LocalServiceNetworkRestricted",
                    "LocalService",
                ),
                (
                    "Dnscache",
                    "running",
                    "auto",
                    "DNS Client",
                    "C:\\Windows\\System32\\svchost.exe -k NetworkService",
                    "NetworkService",
                ),
                (
                    "Spooler",
                    "stopped",
                    "auto",
                    "Print Spooler",
                    "C:\\Windows\\System32\\spoolsv.exe",
                    "LocalSystem",
                ),
                (
                    "W32Time",
                    "stopped",
                    "demand",
                    "Windows Time",
                    "C:\\Windows\\System32\\svchost.exe -k LocalService",
                    "LocalService",
                ),
                (
                    "TermService",
                    "running",
                    "demand",
                    "Remote Desktop Services",
                    "C:\\Windows\\System32\\svchost.exe -k NetworkService",
                    "NetworkService",
                ),
            ] {
                let object = windows.engine.create_file_with_options(
                    Some(admin),
                    services,
                    engine::Name::new(name).expect("valid service name"),
                    Some(state.as_bytes().to_vec()),
                    engine::CreateOptions {
                        owner: Some(admin),
                        authorization: crate::unix::attrs::UnixAttrs {
                            mode: crate::unix::mode::FileMode::FILE_644,
                            gid: crate::unix::group::GroupId::ROOT,
                        }
                        .to_authorization(),
                    },
                );
                let Ok(object) = object else {
                    continue;
                };
                let _ = windows.engine.update_metadata(
                    Some(admin),
                    object,
                    &MetadataPatch {
                        extensions: [
                            (
                                "display_name".to_owned(),
                                Some(MetadataValue::String(display.to_owned())),
                            ),
                            (
                                "binary_path".to_owned(),
                                Some(MetadataValue::String(binary.to_owned())),
                            ),
                            (
                                "account".to_owned(),
                                Some(MetadataValue::String(account.to_owned())),
                            ),
                            (
                                "start_type".to_owned(),
                                Some(MetadataValue::String(start_type.to_owned())),
                            ),
                        ]
                        .into(),
                        ..MetadataPatch::default()
                    },
                );
            }
        }
        // The registry: a detached namespace of keys (directories) and
        // values (files with a `type` extension), seeded with the standard
        // Windows entries teams inspect in a CyberPatriot image.
        if let Ok(registry) = windows.namespace("registry") {
            let state = crate::windows::registry::RegistryState::new(&windows.engine, registry);
            let admin = Some(ActorId::new(ADMINISTRATOR_RID as u64));
            let run = "SOFTWARE/Microsoft/Windows/CurrentVersion/Run";
            let _ = state.set_value(
                admin,
                "HKLM",
                run,
                "SecurityHealth",
                "REG_SZ",
                "C:\\Program Files\\Windows Defender\\MSASCuiL.exe",
            );
            let _ = state.set_value(
                admin,
                "HKLM",
                run,
                "RTHDVCPL",
                "REG_SZ",
                "C:\\Program Files\\Realtek\\Audio\\HDA\\RAVBg64.exe",
            );
            let _ = state.set_value(
                admin,
                "HKLM",
                "SOFTWARE/Microsoft/Windows/CurrentVersion/Policies/System",
                "EnableLUA",
                "REG_DWORD",
                "1",
            );
            let _ = state.set_value(
                admin,
                "HKLM",
                "SOFTWARE/Microsoft/Windows/CurrentVersion/Policies/System",
                "ConsentPromptBehaviorAdmin",
                "REG_DWORD",
                "5",
            );
            let _ = state.set_value(
                admin,
                "HKLM",
                "SYSTEM/CurrentControlSet/Control/Lsa",
                "RestrictAnonymous",
                "REG_DWORD",
                "0",
            );
            let _ = state.set_value(
                admin,
                "HKLM",
                "SYSTEM/CurrentControlSet/Control/Lsa",
                "LimitBlankPasswordUse",
                "REG_DWORD",
                "1",
            );
            let _ = state.set_value(
                admin,
                "HKLM",
                "SYSTEM/CurrentControlSet/Control/Lsa",
                "NoLMHash",
                "REG_DWORD",
                "1",
            );
        }
        // The share state (spec §46): the default administrative shares of
        // a fresh install. Each share is an object with its resource path
        // and remark as metadata; `net share` lists and mutates them.
        if let Ok(shares) = windows.namespace("shares") {
            let admin = Some(ActorId::new(ADMINISTRATOR_RID as u64));
            for (name, resource, remark) in [
                ("C$", "C:\\", "Default share"),
                ("ADMIN$", "C:\\Windows", "Remote Admin"),
                ("IPC$", "", "Remote IPC"),
            ] {
                if let Ok(object) = windows.engine.create_directory(
                    admin,
                    shares,
                    engine::Name::new(name).expect("valid share name"),
                ) {
                    let _ = windows.engine.update_metadata(
                        admin,
                        object,
                        &MetadataPatch {
                            extensions: [
                                (
                                    "resource".to_owned(),
                                    Some(MetadataValue::String(resource.to_owned())),
                                ),
                                (
                                    "remark".to_owned(),
                                    Some(MetadataValue::String(remark.to_owned())),
                                ),
                            ]
                            .into(),
                            ..MetadataPatch::default()
                        },
                    );
                }
            }
        }
        // The firewall (spec §41): enabled by default, like a fresh install.
        if let Ok(firewall) = windows.namespace("firewall") {
            let state = crate::firewall::FirewallState::new(&windows.engine, firewall);
            let admin = Some(ActorId::new(ADMINISTRATOR_RID as u64));
            let _ = state.set_enabled(admin, true);
        }
        // The network state: a virtual Ethernet adapter (the VM's NIC) and
        // the standard service listeners (spec §40), so `ipconfig` and
        // `netstat` report real state.
        if let Ok(network) = windows.namespace("network") {
            let state = crate::network::NetworkState::new(&windows.engine, network);
            let actor = Some(ActorId::new(ADMINISTRATOR_RID as u64));
            let _ = state.set_interface(actor, "Ethernet", "10.0.2.15", "255.255.255.0");
            let _ = state.set_gateway(actor, "Ethernet", "10.0.2.2");
            for (name, protocol, port) in [
                ("RpcSs", "tcp", 135),
                ("RpcSs", "udp", 135),
                ("LanmanServer", "tcp", 445),
                ("LanmanServer", "udp", 445),
                ("TermService", "tcp", 3389),
                ("W32Time", "udp", 123),
            ] {
                let _ = state.set_listener(actor, name, protocol, "0.0.0.0", port, "LISTENING");
            }
        }
        windows.bootstrap_filesystem(standard_user.as_deref())?;
        // Installed programs: the real programs under `C:\Program Files`,
        // each carrying its version as metadata (`wmic product` reads it).
        let admin_actor = ActorId::new(ADMINISTRATOR_RID as u64);
        if let Ok(program_files) = windows.engine.lookup(
            Some(admin_actor),
            &"/Program Files".parse().expect("valid path"),
        ) {
            let options = CreateOptions {
                owner: Some(admin_actor),
                ..CreateOptions::default()
            };
            for (name, version) in [
                ("Google Chrome", "122.0.6261.129"),
                ("Mozilla Firefox", "123.0"),
                ("Adobe Acrobat Reader DC", "24.001.20604"),
            ] {
                let _ = crate::programs::install(
                    &windows.engine,
                    Some(admin_actor),
                    program_files,
                    name,
                    version,
                    &options,
                );
            }
        }

        // Install Windows-specific commands (spec §18).
        if let Ok(bindings) = crate::windows::commands::install(&windows) {
            let mut commands = windows
                .commands
                .lock()
                .expect("windows commands lock poisoned");
            for (object, command) in bindings {
                commands.insert(object, command);
            }
        }
        Ok(windows)
    }

    /// The boot time of this OS (virtual time at initialization).
    pub fn boot_time(&self) -> Timestamp {
        self.boot_time
    }

    /// The local groups.
    pub fn groups(&self) -> Vec<WindowsGroup> {
        self.groups
            .lock()
            .expect("windows groups lock poisoned")
            .clone()
    }

    /// The group membership operation: adds or removes a member.
    pub fn set_group_member(
        &self,
        group_name: &str,
        user_name: &str,
        member: bool,
    ) -> Result<bool, OsError> {
        let mut groups = self.groups.lock().expect("windows groups lock poisoned");
        let Some(group) = groups
            .iter_mut()
            .find(|group| group.name.eq_ignore_ascii_case(group_name))
        else {
            return Ok(false);
        };
        let present = group
            .members
            .iter()
            .any(|member_name| member_name.eq_ignore_ascii_case(user_name));
        if member && !present {
            group.members.push(user_name.to_owned());
        } else if !member && present {
            group
                .members
                .retain(|member_name| !member_name.eq_ignore_ascii_case(user_name));
        }
        Ok(true)
    }

    /// The password policy.
    pub fn policy(&self) -> PasswordPolicy {
        self.policy
            .lock()
            .expect("windows policy lock poisoned")
            .clone()
    }

    /// Updates the password policy (`net accounts`).
    pub fn set_policy(&self, policy: PasswordPolicy) {
        *self.policy.lock().expect("windows policy lock poisoned") = policy;
    }

    /// The audit policy.
    pub fn audit_policy(&self) -> AuditPolicy {
        self.audit_policy
            .lock()
            .expect("windows audit policy lock poisoned")
            .clone()
    }

    /// Replaces the audit policy (`auditpol`, `secedit`).
    pub fn set_audit_policy(&self, policy: AuditPolicy) {
        *self
            .audit_policy
            .lock()
            .expect("windows audit policy lock poisoned") = policy;
    }

    /// The registry state (spec §46).
    pub fn registry(&self) -> Result<crate::windows::registry::RegistryState<'_>, OsError> {
        let namespace = self.namespace("registry")?;
        Ok(crate::windows::registry::RegistryState::new(
            &self.engine,
            namespace,
        ))
    }

    /// The firewall state (spec §41).
    pub fn firewall(&self) -> Result<crate::firewall::FirewallState<'_>, OsError> {
        let namespace = self.namespace("firewall")?;
        Ok(crate::firewall::FirewallState::new(&self.engine, namespace))
    }

    /// The service state (spec §46): the `services` namespace view shared
    /// by `sc` and `Get-Service`.
    pub fn service_state(&self) -> Result<crate::service_state::ServiceState<'_>, OsError> {
        let namespace = self.namespace("services")?;
        Ok(crate::service_state::ServiceState::new(
            &self.engine,
            namespace,
        ))
    }

    /// Returns (creating if needed) a detached namespace by name.
    pub fn namespace(&self, name: &str) -> Result<engine::ObjectId, OsError> {
        let mut namespaces = self.namespaces.lock().expect("namespace lock poisoned");
        if let Some(id) = namespaces.get(name) {
            return Ok(*id);
        }
        let namespace_name = engine::Name::new(name).expect("valid namespace name");
        let namespace = self
            .engine
            .create_detached_namespace(Some(engine::ActorId::new(500)), namespace_name)
            .map_err(OsError::Engine)?;
        let id = namespace.id();
        namespaces.insert(name.to_owned(), id);
        Ok(id)
    }

    /// The process namespace (spec §38): one object per invocation,
    /// observable by `tasklist` and removable by `taskkill`, mirroring the
    /// Unix process namespace.
    pub fn processes(&self) -> Result<DetachedNamespace, OsError> {
        Ok(DetachedNamespace::new(self.namespace("processes")?))
    }

    /// The virtual network state (spec §40).
    pub fn network(&self) -> Result<crate::network::NetworkState<'_>, OsError> {
        let namespace = self.namespace("network")?;
        Ok(crate::network::NetworkState::new(&self.engine, namespace))
    }

    /// The next process id to assign (Windows pids are opaque numbers).
    pub fn allocate_pid(&self) -> u32 {
        self.next_pid.fetch_add(1, Ordering::Relaxed)
    }

    /// Records a launched invocation as an OS-visible process object.
    ///
    /// The object's name is the pid, so `taskkill /PID` finds it by name.
    /// The invocation is created `running`; [`Self::finish_process`] records
    /// its final state.
    pub fn record_process(
        &self,
        actor: ActorId,
        pid: u32,
        executable: &str,
        arguments: &[String],
        cwd: &VirtualPath,
    ) -> Result<ObjectId, OsError> {
        let parent = self.namespace("processes")?;
        let user = self
            .users
            .get(actor.get() as u32)
            .map(|user| user.name().to_owned())
            .unwrap_or_default();
        crate::process::create(
            &self.engine,
            parent,
            Some(actor),
            pid,
            0,
            &user,
            executable,
            &arguments.join(" "),
            cwd,
            self.engine.time().as_nanos(),
            CreateOptions {
                owner: Some(actor),
                ..CreateOptions::default()
            },
        )
    }

    /// Records the final state of a process object.
    pub fn finish_process(
        &self,
        actor: ActorId,
        object: ObjectId,
        exit_status: crate::runtime::ExitStatus,
    ) -> Result<(), OsError> {
        crate::process::finalize(&self.engine, Some(actor), object, exit_status.code())
    }

    /// Records a launched invocation as an OS-visible process object.
    ///
    /// The object's name is the pid, so `taskkill /PID` finds it by name.
    /// The invocation is created `running`; [`Self::finish_process`] records
    /// its final state.
    ///
    /// Resolves a command name for a session: names with a path separator
    /// are used directly, otherwise each `PATH` entry is tried. Returns the
    /// executable object and its behavior when bound.
    pub fn resolve(
        &self,
        name: &str,
        actor: ActorId,
        cwd: &engine::VirtualPath,
        environment: &Environment,
    ) -> Option<(
        engine::ObjectId,
        std::sync::Arc<dyn command::WindowsCommand>,
    )> {
        let resolve_in = |directory: &engine::VirtualPath| -> Option<engine::ObjectId> {
            let candidate = directory.join(&engine::Name::new(name).ok()?);
            self.engine.lookup(Some(actor), &candidate).ok()
        };
        let object = if name.contains('/') {
            let path = if name.starts_with('/') {
                name.parse::<engine::VirtualPath>().ok()?
            } else {
                let mut path = cwd.clone();
                for component in name.split('/') {
                    match component {
                        "" | "." => {}
                        ".." => {
                            path = path.parent()?;
                        }
                        _ => path = path.join(&engine::Name::new(component).ok()?),
                    }
                }
                path
            };
            self.engine.lookup(Some(actor), &path).ok()
        } else {
            environment.path_entries().iter().find_map(resolve_in)
        };
        let object = object?;
        let binding = self
            .commands
            .lock()
            .expect("windows commands lock poisoned")
            .get(&object)
            .cloned()?;
        Some((object, binding))
    }

    /// Creates the `C:\` layout as the Administrator.
    fn bootstrap_filesystem(&self, standard_user: Option<&str>) -> Result<(), OsError> {
        let actor = Some(ActorId::new(ADMINISTRATOR_RID as u64));
        let options = engine::CreateOptions::default();
        let mut paths: Vec<String> = LAYOUT.iter().map(|path| path.to_string()).collect();
        if let Some(user) = standard_user {
            // The well-known user-profile folders of a clean install.
            for folder in [
                "Desktop",
                "Documents",
                "Downloads",
                "Music",
                "Pictures",
                "Videos",
            ] {
                paths.push(format!("/Users/{user}/{folder}"));
            }
        }
        for path in paths {
            let virtual_path: engine::VirtualPath = path.parse()?;
            crate::fs_util::ensure_directory_chain(&self.engine, actor, &virtual_path, &options)?;
        }
        // The hosts file.
        let hosts_path: engine::VirtualPath = "/Windows/System32/drivers/etc/hosts".parse()?;
        let hosts_parent = hosts_path.parent().expect("hosts has parent");
        let hosts_parent = self
            .engine
            .lookup(actor, &hosts_parent)
            .expect("drivers/etc exists");
        self.engine.create_file(
            actor,
            hosts_parent,
            engine::Name::new("hosts")?,
            Some(HOSTS.as_bytes().to_vec()),
        )?;
        Ok(())
    }

    /// The user database.
    pub fn users(&self) -> &WindowsUserDatabase {
        &self.users
    }

    /// The base environment.
    pub fn environment(&self) -> &Environment {
        &self.environment
    }

    /// The installed command bindings (object id to behavior).
    pub fn command_bindings(
        &self,
    ) -> std::collections::BTreeMap<engine::ObjectId, std::sync::Arc<dyn command::WindowsCommand>>
    {
        self.commands
            .lock()
            .expect("windows commands lock poisoned")
            .clone()
    }

    /// Authenticates a named account against its password and enables a
    /// session when they match (spec §20).
    ///
    /// Unknown accounts, disabled accounts, and wrong passwords are all
    /// refused; the account's existence is not revealed by the error.
    pub fn authenticate(&self, name: &str, password: &str) -> Result<ActorId, OsError> {
        let user = self
            .users
            .by_name(name)
            .ok_or_else(|| OsError::AuthenticationFailed(name.to_owned()))?;
        if !user.enabled() {
            return Err(OsError::LockedAccount(name.to_owned()));
        }
        if user.password != password_digest(password) {
            return Err(OsError::AuthenticationFailed(name.to_owned()));
        }
        Ok(ActorId::new(user.rid() as u64))
    }
}

impl OperatingSystem for Windows {
    fn name(&self) -> &'static str {
        "Windows"
    }

    fn engine(&self) -> &Engine {
        &self.engine
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HostIdentity;

    #[test]
    fn authenticate_accepts_the_right_password_and_hides_the_account() {
        let windows =
            Windows::with_identity(&HostIdentity::new("demo", "vce"), Timestamp::ZERO).unwrap();
        windows.users.set_password("demo", "s3cret");
        assert_eq!(
            windows.authenticate("demo", "s3cret").unwrap().get(),
            windows.users().by_name("demo").unwrap().rid() as u64
        );
        // A wrong password reports the same failure as an unknown account.
        assert!(matches!(
            windows.authenticate("demo", "wrong"),
            Err(OsError::AuthenticationFailed(_))
        ));
        assert!(matches!(
            windows.authenticate("nobody", "anything"),
            Err(OsError::AuthenticationFailed(_))
        ));
    }

    #[test]
    fn authenticate_refuses_disabled_accounts() {
        let windows =
            Windows::with_identity(&HostIdentity::new("Administrator", "vce"), Timestamp::ZERO)
                .unwrap();
        // The built-in Administrator is disabled, like real Windows.
        assert!(matches!(
            windows.authenticate("Administrator", ""),
            Err(OsError::LockedAccount(_))
        ));
    }

    #[test]
    fn empty_password_accounts_open_without_a_password() {
        let windows =
            Windows::with_identity(&HostIdentity::new("demo", "vce"), Timestamp::ZERO).unwrap();
        assert!(!windows.users().by_name("demo").unwrap().has_password());
        assert!(windows.authenticate("demo", "").is_ok());
    }
}
