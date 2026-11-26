//! The Windows operating system.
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
    DetachedNamespace, Engine, ObjectId, Timestamp, VirtualClock, VirtualPath,
};

use super::{Environment, HostIdentity, OperatingSystem, OsError};

pub mod command;
pub mod commands;
pub mod firewall_state;
pub mod path;
pub mod registry;
pub mod service_state;
pub mod share_state;

/// The RID of the built-in `Administrator` account.
///
/// Every site that acts as or references the built-in administrator cites
/// this constant — the actor id *is* the RID (one fact, one authority).
pub(crate) const ADMINISTRATOR_RID: u32 = 500;

/// The registry path of the per-user autorun key (the classic persistence
/// location `msconfig`/Autoruns expose).
const RUN_KEY: &str = "SOFTWARE/Microsoft/Windows/CurrentVersion/Run";

/// The registry path of the system-wide UAC/shell policy keys.
const POLICIES_SYSTEM_KEY: &str = "SOFTWARE/Microsoft/Windows/CurrentVersion/Policies/System";

/// The registry path of the LSA security policy keys (LM hash,
/// `RestrictAnonymous`, and friends).
const LSA_KEY: &str = "SYSTEM/CurrentControlSet/Control/Lsa";

/// The RID of the first non-built-in (standard) user account.
const FIRST_STANDARD_USER_RID: u32 = 1001;

/// The well-known RIDs of the built-in service accounts a fresh install
/// ships (all disabled): the guest account, the system-managed account
/// used by Defender Application Guard, and the legacy helper.
pub(crate) const GUEST_RID: u32 = 501;
pub(crate) const DEFAULT_ACCOUNT_RID: u32 = 503;
pub(crate) const WDAG_UTILITY_ACCOUNT_RID: u32 = 504;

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
    "/ProgramData/Microsoft",
    "/ProgramData/Microsoft/Windows",
    "/ProgramData/Microsoft/Windows/Start Menu",
    "/ProgramData/Microsoft/Windows/Start Menu/Programs",
    "/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp",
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
    /// The logon-screen password hint, like real Windows local accounts.
    hint: Option<String>,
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
            hint: None,
        }
    }

    /// Sets the logon hint (builder form).
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// The logon hint, if any.
    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }

    /// Replaces the hint.
    pub fn set_hint(&mut self, hint: Option<String>) {
        self.hint = hint;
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

/// The FNV-1a 64-bit digest of a byte stream.
///
/// This is the project's single statement of that algorithm: wherever a
/// deterministic, non-cryptographic digest stands in for a real hash
/// (password digests, derived machine SIDs), it goes through here.
pub(crate) fn fnv1a64(bytes: impl Iterator<Item = u8>) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf29ce484222325;
    const PRIME: u64 = 0x100000001b3;
    let mut hash = OFFSET_BASIS;
    for byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

/// A deterministic digest of a password, in place of a real hash.
fn password_digest(password: &str) -> String {
    format!("{:016x}", fnv1a64(password.bytes().chain([0xff])))
}

/// The Windows user database.
///
/// The database is the **authorization cache** of the SAM hive
/// (`C:\Windows\System32\Config\SAM`), which is where user state lives.
/// The policy consults this cache because `authorize` runs under the
/// store lock and cannot read registry state; every account mutation
/// rewrites the SAM, and the cache is loaded from it. Commands
/// (`net user`, `Get-LocalUser`, `wmic useraccount`) surface the same
/// facts.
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

/// The audit policy (secpol "Audit Policy"): which categories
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
    /// The name of the standard user, whose profile hive is `HKCU`.
    standard_user: String,
    /// The cached detached namespaces.
    namespaces: Mutex<BTreeMap<String, engine::ObjectId>>,
    /// The next process id to allocate.
    next_pid: AtomicU32,
}

/// The registry path of the local-group membership store: one subkey per
/// group under the SAM, with the group's members in a `Members` value —
/// the shape `net localgroup` reads and `reg query` can inspect.
const GROUPS_KEY: &str = "SAM/SAM/Domains/Account/Groups/Names";

/// The registry path of the password policy, as one REG_DWORD per
/// `secedit` field, so the exported INF and the registry agree line for
/// line.
const POLICY_KEY: &str = "SAM/SAM/Domains/Account";

/// The registry path of the audit policy: one REG_DWORD bitmask per
/// category (`1` success, `2` failure, `3` both), under the SECURITY hive
/// where real Windows keeps it.
const AUDIT_KEY: &str = "SECURITY/Policy/PolAdtEv";

/// The registry value holding a group's member account names, one per line.
const MEMBERS_VALUE: &str = "Members";

/// The registry path of the SAM user store: one key per account name, the
/// shape forensics tools and `reg query` inspect.
const SAM_USERS_KEY: &str = "SAM/SAM/Domains/Account/Users/Names";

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
            users.add(
                WindowsUser::new(&name, FIRST_STANDARD_USER_RID)
                    .with_password(&name)
                    .with_hint(&name),
            )?;
            Some(name)
        };

        let policy = WindowsAuthorizationPolicy::new(Arc::clone(&users));
        let engine = Engine::new(Box::new(policy), Box::new(VirtualClock::new()));
        engine.set_time(boot_time);
        // NTFS: names are case-insensitive, case-preserving.
        engine.set_case_insensitive_names(true);

        let mut environment = Environment::new();
        environment.set(crate::environment::PATH_KEY, PATH);
        environment.set(COMPUTERNAME_KEY, identity.hostname());

        // The standard local groups, with the standard user and the
        // built-in accounts as members. These are seeded into the registry
        // below; the vector is only the boot-time seed shape.
        let all_users: Vec<String> = users
            .users()
            .iter()
            .map(|user| user.name().to_owned())
            .collect();
        // The built-in service accounts every install ships, disabled:
        // Guest, the system-managed DefaultAccount, and the WDAG helper.
        for (name, rid) in [
            ("Guest", GUEST_RID),
            ("DefaultAccount", DEFAULT_ACCOUNT_RID),
            ("WDAGUtilityAccount", WDAG_UTILITY_ACCOUNT_RID),
        ] {
            let _ = users.add(WindowsUser::new(name, rid).with_enabled(false));
        }
        let windows = Self {
            engine,
            users,
            environment,
            commands: Arc::new(Mutex::new(BTreeMap::new())),
            boot_time,
            standard_user: standard_user
                .clone()
                .unwrap_or_else(|| "Administrator".to_owned()),
            namespaces: Mutex::new(BTreeMap::new()),
            next_pid: AtomicU32::new(1024),
        };
        // Seed the registry state: the standard groups with the booted
        // accounts, the default password policy, and the default audit
        // policy — the same facts a fresh install's SAM and SECURITY
        // hives carry.
        let _ = windows.seed_registry_state(&all_users);
        // The account cache rendered into the SAM hive, where user state
        // lives on a real machine.
        let _ = windows.render_sam();
        // The service state model: the standard Windows services, stored
        // in the registry service database (`sc` reads and mutates these
        // facts, and so does `reg query`). The tuples are
        // `(name, state, start_type, display_name, image_path, account)`,
        // the real service values.
        let _ = windows.seed_services();
        // The registry hive files, seeded with the standard Windows entries
        // teams inspect in a CyberPatriot image. The hives live in the
        // main tree at their real paths (`C:\Windows\System32\Config`).
        {
            let registry = windows.registry().expect("registry view");
            let admin = Some(Self::admin_actor());
            let run = RUN_KEY; // the autorun key: the classic startup location
            let _ = registry.set_value(
                admin,
                "HKLM",
                run,
                "SecurityHealth",
                "REG_SZ",
                "C:\\Program Files\\Windows Defender\\MSASCuiL.exe",
            );
            let _ = registry.set_value(
                admin,
                "HKLM",
                run,
                "RTHDVCPL",
                "REG_SZ",
                "C:\\Program Files\\Realtek\\Audio\\HDA\\RAVBg64.exe",
            );
            let _ = registry.set_value(
                admin,
                "HKLM",
                POLICIES_SYSTEM_KEY,
                "EnableLUA",
                "REG_DWORD",
                "1",
            );
            let _ = registry.set_value(
                admin,
                "HKLM",
                POLICIES_SYSTEM_KEY,
                "ConsentPromptBehaviorAdmin",
                "REG_DWORD",
                "5",
            );
            let _ = registry.set_value(
                admin,
                "HKLM",
                LSA_KEY,
                "RestrictAnonymous",
                "REG_DWORD",
                "0",
            );
            let _ = registry.set_value(
                admin,
                "HKLM",
                LSA_KEY,
                "LimitBlankPasswordUse",
                "REG_DWORD",
                "1",
            );
            let _ = registry.set_value(admin, "HKLM", LSA_KEY, "NoLMHash", "REG_DWORD", "1");
            // The user account hive of the signed-in user.
            let _ = registry.set_value(
                admin,
                "HKCU",
                "Software/Microsoft/Windows/CurrentVersion/Explorer",
                "ShowHidden",
                "REG_DWORD",
                "0",
            );
        }
        // The share state: the default administrative shares of a fresh
        // install, stored in the registry share table (`net share` lists
        // and mutates them; `reg query` shows them).
        let _ = windows.seed_shares();
        // The firewall policy: enabled by default, like a fresh install.
        let _ = windows
            .firewall()
            .and_then(|firewall| firewall.set_enabled(true));
        // The network state: a virtual Ethernet adapter (the VM's NIC) and
        // the standard service listeners, so `ipconfig` and
        // `netstat` report real state.
        if let Ok(network) = windows.namespace("network") {
            let state = crate::network::NetworkState::new(&windows.engine, network);
            let actor = Some(Self::admin_actor());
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
        let admin_actor = Self::admin_actor();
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

        // Install Windows-specific commands.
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

    /// The local groups, read from the registry (one key per group under
    /// the SAM, with a `Members` value holding the account names).
    pub fn groups(&self) -> Vec<WindowsGroup> {
        let Ok(registry) = self.registry() else {
            return Vec::new();
        };
        let actor = Some(Self::admin_actor());
        let Ok(Some(names)) = registry.key(actor, "HKLM", GROUPS_KEY) else {
            return Vec::new();
        };
        let Ok(subkeys) = registry.subkeys(actor, names) else {
            return Vec::new();
        };
        let mut groups = Vec::new();
        for name in subkeys {
            let path = format!("{GROUPS_KEY}/{name}");
            let Ok(Some(key)) = registry.key(actor, "HKLM", &path) else {
                continue;
            };
            let members = registry
                .value(actor, key, MEMBERS_VALUE)
                .ok()
                .flatten()
                .map(|value| {
                    value
                        .data
                        .lines()
                        .filter(|line| !line.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            groups.push(WindowsGroup { name, members });
        }
        groups
    }

    /// The password policy, read from the registry: one REG_DWORD per
    /// `secedit` field name.
    pub fn policy(&self) -> PasswordPolicy {
        let mut policy = PasswordPolicy::default();
        let Ok(registry) = self.registry() else {
            return policy;
        };
        let actor = Some(Self::admin_actor());
        let Ok(Some(key)) = registry.key(actor, "HKLM", POLICY_KEY) else {
            return policy;
        };
        let dword = |name: &str, default: u32| {
            registry
                .value(actor, key, name)
                .ok()
                .flatten()
                .and_then(|value| value.data.trim().parse::<u32>().ok())
                .unwrap_or(default)
        };
        policy.min_age_days = dword("MinimumPasswordAge", policy.min_age_days);
        policy.max_age_days = dword("MaximumPasswordAge", policy.max_age_days);
        policy.min_length = dword("MinimumPasswordLength", policy.min_length);
        policy.history = dword("PasswordHistorySize", policy.history);
        policy.complexity = dword("PasswordComplexity", u32::from(policy.complexity)) != 0;
        policy.reversible_encryption =
            dword("ClearTextPassword", u32::from(policy.reversible_encryption)) != 0;
        policy.lockout_threshold = dword("LockoutBadCount", policy.lockout_threshold);
        policy.lockout_window = dword("ResetLockoutCount", policy.lockout_window);
        policy.lockout_duration = dword("LockoutDuration", policy.lockout_duration);
        policy
    }

    /// Updates the password policy (`net accounts`, `secedit /configure`).
    pub fn set_policy(&self, policy: PasswordPolicy) {
        let Ok(registry) = self.registry() else {
            return;
        };
        let actor = Some(Self::admin_actor());
        let set = |name: &str, value: u32| {
            let _ = registry.set_value(
                actor,
                "HKLM",
                POLICY_KEY,
                name,
                "REG_DWORD",
                &value.to_string(),
            );
        };
        set("MinimumPasswordAge", policy.min_age_days);
        set("MaximumPasswordAge", policy.max_age_days);
        set("MinimumPasswordLength", policy.min_length);
        set("PasswordHistorySize", policy.history);
        set("PasswordComplexity", u32::from(policy.complexity));
        set("ClearTextPassword", u32::from(policy.reversible_encryption));
        set("LockoutBadCount", policy.lockout_threshold);
        set("ResetLockoutCount", policy.lockout_window);
        set("LockoutDuration", policy.lockout_duration);
    }

    /// The audit policy, read from the registry: one REG_DWORD bitmask
    /// per category (`1` success, `2` failure, `3` both).
    pub fn audit_policy(&self) -> AuditPolicy {
        let mut audit = AuditPolicy::default();
        let Ok(registry) = self.registry() else {
            return audit;
        };
        let actor = Some(Self::admin_actor());
        let Ok(Some(key)) = registry.key(actor, "HKLM", AUDIT_KEY) else {
            return audit;
        };
        let mask = |name: &str, default: u32| {
            registry
                .value(actor, key, name)
                .ok()
                .flatten()
                .and_then(|value| value.data.trim().parse::<u32>().ok())
                .unwrap_or(default)
        };
        let pair = |name: &str, default: (bool, bool)| {
            let value = mask(name, u32::from(default.0) | (u32::from(default.1) << 1));
            (value & 1 != 0, value & 2 != 0)
        };
        audit.system = pair("AuditSystemEvents", audit.system);
        audit.logon = pair("AuditLogonEvents", audit.logon);
        audit.object_access = pair("AuditObjectAccess", audit.object_access);
        audit.privilege_use = pair("AuditPrivilegeUse", audit.privilege_use);
        audit.policy_change = pair("AuditPolicyChange", audit.policy_change);
        audit.account_management = pair("AuditAccountManage", audit.account_management);
        audit.account_logon = pair("AuditAccountLogon", audit.account_logon);
        audit
    }

    /// Replaces the audit policy (`auditpol`, `secedit`).
    pub fn set_audit_policy(&self, policy: AuditPolicy) {
        let Ok(registry) = self.registry() else {
            return;
        };
        let actor = Some(Self::admin_actor());
        let set = |name: &str, pair: (bool, bool)| {
            let mask = u32::from(pair.0) | (u32::from(pair.1) << 1);
            let _ = registry.set_value(
                actor,
                "HKLM",
                AUDIT_KEY,
                name,
                "REG_DWORD",
                &mask.to_string(),
            );
        };
        set("AuditSystemEvents", policy.system);
        set("AuditLogonEvents", policy.logon);
        set("AuditObjectAccess", policy.object_access);
        set("AuditPrivilegeUse", policy.privilege_use);
        set("AuditPolicyChange", policy.policy_change);
        set("AuditAccountManage", policy.account_management);
        set("AuditAccountLogon", policy.account_logon);
    }

    /// Writes the fresh-install registry state: the standard groups, the
    /// default password policy, and the default audit policy.
    fn seed_registry_state(&self, all_users: &[String]) -> Result<(), OsError> {
        let registry = self.registry()?;
        let actor = Some(Self::admin_actor());
        for (name, members) in [
            ("Administrators", all_users.to_vec()),
            ("Users", all_users.to_vec()),
            ("Guests", Vec::new()),
        ] {
            let path = format!("{GROUPS_KEY}/{name}");
            let members = members.join("\n");
            registry.set_value(
                actor,
                "HKLM",
                &path,
                MEMBERS_VALUE,
                "REG_MULTI_SZ",
                &members,
            )?;
        }
        self.set_policy(PasswordPolicy::default());
        self.set_audit_policy(AuditPolicy::default());
        Ok(())
    }

    /// Writes the standard Windows services into the registry service
    /// database — the facts `sc query` reports and `reg query` shows.
    fn seed_services(&self) -> Result<(), OsError> {
        let registry = self.registry()?;
        let actor = Some(Self::admin_actor());
        // `(name, state, start_type, display_name, image_path, account)`.
        for (name, state, start_type, display, binary, account) in [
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
                "running",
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
                "stopped",
                "demand",
                "Remote Desktop Services",
                "C:\\Windows\\System32\\svchost.exe -k NetworkService",
                "NetworkService",
            ),
        ] {
            let path = format!("{}/{}", crate::windows::service_state::SERVICES_KEY, name);
            let start = crate::windows::service_state::start_dword(start_type).unwrap_or("3");
            registry.set_value(actor, "HKLM", &path, "Start", "REG_DWORD", start)?;
            registry.set_value(actor, "HKLM", &path, "State", "REG_SZ", state)?;
            registry.set_value(actor, "HKLM", &path, "DisplayName", "REG_SZ", display)?;
            registry.set_value(actor, "HKLM", &path, "ImagePath", "REG_SZ", binary)?;
            registry.set_value(actor, "HKLM", &path, "ObjectName", "REG_SZ", account)?;
        }
        Ok(())
    }

    /// Writes the default administrative shares of a fresh install into the
    /// registry share table.
    fn seed_shares(&self) -> Result<(), OsError> {
        let shares = self.shares()?;
        for (name, path, remark) in [
            ("C$", "C:\\", "Default share"),
            ("ADMIN$", "C:\\Windows", "Remote Admin"),
            ("IPC$", "", "Remote IPC"),
        ] {
            shares.add(name, path, remark)?;
        }
        Ok(())
    }

    /// Writes the account cache into the SAM hive, where user state lives on
    /// a real machine.
    ///
    /// The database remains the authorization cache (authorize runs under
    /// the store lock and cannot read registry state); the SAM values are
    /// its persisted form, and every account mutation re-renders them, so
    /// `net user` and `reg query HKLM\SAM\...` agree.
    pub fn render_sam(&self) -> Result<(), OsError> {
        let registry = self.registry()?;
        let actor = Some(Self::admin_actor());
        for user in self.users.users() {
            let path = format!("{SAM_USERS_KEY}/{}", user.name());
            registry.set_value(
                actor,
                "HKLM",
                &path,
                "RID",
                "REG_DWORD",
                &user.rid().to_string(),
            )?;
            registry.set_value(
                actor,
                "HKLM",
                &path,
                "UserFlags",
                "REG_DWORD",
                if user.enabled() { "0" } else { "2" },
            )?;
            registry.set_value(
                actor,
                "HKLM",
                &path,
                "PasswordExpires",
                "REG_DWORD",
                if user.password_expires() { "1" } else { "0" },
            )?;
        }
        Ok(())
    }

    /// The administrator actor, used for OS-level registry maintenance.
    pub(crate) fn admin_actor() -> engine::ActorId {
        engine::ActorId::new(u64::from(ADMINISTRATOR_RID))
    }

    /// The authorization data of a standard Windows object.
    ///
    /// The Windows security model is account-gated today: the policy
    /// allows any known account, and per-object ACLs are not enforced yet.
    /// Objects still carry authorization data so the shape is stable when
    /// DACLs arrive — deliberately Windows-flavored, never borrowed from
    /// the Unix encoding.
    pub fn object_authorization() -> engine::AuthorizationData {
        let mut data = engine::AuthorizationData::new();
        data.insert("windows_acl", "none");
        data
    }

    /// Returns `true` when the account holds administrative rights: it is
    /// the built-in Administrator, or a member of the local Administrators
    /// group. Administrative commands (`net user`, `net localgroup`,
    /// `netsh advfirewall`, `secedit /configure`, `auditpol /set`) gate on
    /// this, as their real counterparts gate on the token's elevation.
    pub fn is_administrator(&self, actor: engine::ActorId) -> bool {
        if actor.get() == u64::from(ADMINISTRATOR_RID) {
            return true;
        }
        let account = u32::try_from(actor.get())
            .ok()
            .and_then(|rid| self.users.get(rid))
            .map(|user| user.name().to_owned());
        let Some(account) = account else {
            return false;
        };
        self.groups().iter().any(|group| {
            group.name.eq_ignore_ascii_case("Administrators")
                && group
                    .members
                    .iter()
                    .any(|member| member.eq_ignore_ascii_case(&account))
        })
    }

    /// The group membership operation: adds or removes a member in the
    /// registry. Returns `false` when no such group exists.
    pub fn set_group_member(
        &self,
        group_name: &str,
        user_name: &str,
        member: bool,
    ) -> Result<bool, OsError> {
        let registry = self.registry()?;
        let actor = Some(Self::admin_actor());
        let Ok(Some(names)) = registry.key(actor, "HKLM", GROUPS_KEY) else {
            return Ok(false);
        };
        let Ok(subkeys) = registry.subkeys(actor, names) else {
            return Ok(false);
        };
        // Group names are case-insensitive; find the stored casing.
        let Some(actual_name) = subkeys
            .iter()
            .find(|name| name.eq_ignore_ascii_case(group_name))
        else {
            return Ok(false);
        };
        let path = format!("{GROUPS_KEY}/{actual_name}");
        let Some(key) = registry.key(actor, "HKLM", &path)? else {
            return Ok(false);
        };
        let mut members: Vec<String> = registry
            .value(actor, key, MEMBERS_VALUE)
            .ok()
            .flatten()
            .map(|value| {
                value
                    .data
                    .lines()
                    .filter(|line| !line.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let present = members
            .iter()
            .any(|member_name| member_name.eq_ignore_ascii_case(user_name));
        if member && !present {
            members.push(user_name.to_owned());
        } else if !member && present {
            members.retain(|member_name| !member_name.eq_ignore_ascii_case(user_name));
        }
        registry.set_value(
            actor,
            "HKLM",
            &path,
            MEMBERS_VALUE,
            "REG_MULTI_SZ",
            &members.join("\n"),
        )?;
        Ok(true)
    }

    /// The share state: the registry share table shared by `net share` and
    /// `reg query` — where a real IT professional looks for it.
    pub fn shares(&self) -> Result<crate::windows::share_state::ShareState<'_>, OsError> {
        Ok(crate::windows::share_state::ShareState::new(
            self.registry()?,
        ))
    }

    /// The registry state: the hive files in the main tree
    /// (`C:\Windows\System32\Config`, and the signed-in user's `NTUSER.DAT`
    /// for `HKCU`), shared by `reg` and the registry-backed views — where
    /// a real IT professional looks for it.
    pub fn registry(&self) -> Result<crate::windows::registry::RegistryState<'_>, OsError> {
        let hkcu: engine::VirtualPath = format!("/Users/{}/NTUSER.DAT", self.standard_user)
            .parse()
            .map_err(OsError::from)?;
        Ok(crate::windows::registry::RegistryState::new(
            &self.engine,
            hkcu,
        ))
    }

    /// The firewall state: the registry firewall policy shared by `netsh
    /// advfirewall` and `reg query` — where a real IT professional looks
    /// for it.
    pub fn firewall(&self) -> Result<crate::windows::firewall_state::FirewallState<'_>, OsError> {
        Ok(crate::windows::firewall_state::FirewallState::new(
            self.registry()?,
        ))
    }

    /// The service state: the registry service database shared by `sc`,
    /// `Get-Service`, and `reg query` — where a real IT professional looks
    /// for it.
    pub fn service_state(
        &self,
    ) -> Result<crate::windows::service_state::ServiceState<'_>, OsError> {
        Ok(crate::windows::service_state::ServiceState::new(
            self.registry()?,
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
            .create_detached_namespace(Some(Self::admin_actor()), namespace_name)
            .map_err(OsError::Engine)?;
        let id = namespace.id();
        namespaces.insert(name.to_owned(), id);
        Ok(id)
    }

    /// The process namespace: one object per invocation,
    /// observable by `tasklist` and removable by `taskkill`, mirroring the
    /// Unix process namespace.
    pub fn processes(&self) -> Result<DetachedNamespace, OsError> {
        Ok(DetachedNamespace::new(self.namespace("processes")?))
    }

    /// The virtual network state.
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
        let actor = Some(Self::admin_actor());
        let options = engine::CreateOptions::default();
        let mut paths: Vec<String> = LAYOUT.iter().map(|path| path.to_string()).collect();
        // The registry hive files: the system hives live in the main tree
        // at their real paths, exactly as on a real Windows machine.
        for hive in ["SYSTEM", "SOFTWARE", "SAM", "SECURITY", "DEFAULT"] {
            paths.push(format!("/Windows/System32/Config/{hive}"));
        }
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
            // The user's registry hive file.
            paths.push(format!("/Users/{user}/NTUSER.DAT"));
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
    /// session when they match.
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

    fn display_name(&self) -> String {
        "Windows 10 Pro".to_owned()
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
        // Fresh local accounts (like those created by `net user empty /add`)
        // start with no password and open without one, like a real fresh
        // install. The standard user now ships with a password (like Unix).
        let empty = WindowsUser::new("empty", 2001);
        windows.users().add(empty).unwrap();
        assert!(!windows.users().by_name("empty").unwrap().has_password());
        assert!(windows.authenticate("empty", "").is_ok());
        assert!(windows.users().by_name("demo").unwrap().has_password());
    }
}
