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
use std::sync::{Arc, Mutex};

use engine::{
    ActorId, AuthorizationPolicy, AuthorizationRequest, AuthorizationResult, Engine, Name,
    ObjectId, Timestamp, VirtualClock,
};

use super::{Environment, HostIdentity, OperatingSystem, OsError};

/// The RID of the built-in `Administrator` account.
const ADMINISTRATOR_RID: u32 = 500;

/// The RID of the first non-built-in (standard) user account.
const FIRST_STANDARD_USER_RID: u32 = 1001;

/// The environment variable holding the executable search path (see
/// [`crate::environment::PATH_KEY`]).
const PATH: &str = "C:/Windows/System32:C:/Windows";

/// The environment variable holding the computer (machine) name.
const COMPUTERNAME_KEY: &str = "COMPUTERNAME";

/// The layout of the `C:\` drive.
const LAYOUT: &[&str] = &[
    "/",
    "/Windows",
    "/Windows/System32",
    "/Program Files",
    "/Users",
    "/Users/Administrator",
];

/// A Windows user account.
///
/// Accounts are identified by their relative identifier (RID), the numeric
/// suffix of a security identifier. The full SID structure is future work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsUser {
    name: String,
    rid: u32,
}

impl WindowsUser {
    /// Creates a user account.
    pub fn new(name: impl Into<String>, rid: u32) -> Self {
        Self {
            name: name.into(),
            rid,
        }
    }

    /// The account name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The relative identifier of the account.
    pub fn rid(&self) -> u32 {
        self.rid
    }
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

    /// Returns a user by name.
    pub fn by_name(&self, name: &str) -> Option<WindowsUser> {
        self.users
            .lock()
            .expect("windows user database lock poisoned")
            .values()
            .find(|user| user.name() == name)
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

/// The Windows operating system.
pub struct Windows {
    engine: Engine,
    users: Arc<WindowsUserDatabase>,
    environment: Environment,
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
        users.add(WindowsUser::new("Administrator", ADMINISTRATOR_RID))?;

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

        let windows = Self {
            engine,
            users,
            environment,
        };
        windows.bootstrap_filesystem(standard_user.as_deref())?;
        Ok(windows)
    }

    /// Creates the `C:\` layout as the Administrator.
    fn bootstrap_filesystem(&self, standard_user: Option<&str>) -> Result<(), OsError> {
        let actor = Some(ActorId::new(ADMINISTRATOR_RID as u64));
        for path in LAYOUT.iter().copied().chain(
            standard_user
                .map(|user| format!("/Users/{user}"))
                .as_deref(),
        ) {
            self.ensure_directory_chain(actor, path)?;
        }
        Ok(())
    }

    /// Ensures every directory along `path` exists, creating missing ones.
    fn ensure_directory_chain(
        &self,
        actor: Option<ActorId>,
        path: &str,
    ) -> Result<ObjectId, OsError> {
        let mut current = self.engine.root();
        for segment in path
            .strip_prefix('/')
            .unwrap_or(path)
            .split('/')
            .filter(|segment| !segment.is_empty())
        {
            let name = Name::new(segment)?;
            let children = self.engine.children(actor, current)?;
            let existing = children.into_iter().find(|child| {
                self.engine
                    .metadata(actor, *child)
                    .is_ok_and(|metadata| metadata.name().as_str() == segment)
            });
            current = match existing {
                Some(child) => child,
                None => self.engine.create_directory(actor, current, name)?,
            };
        }
        Ok(current)
    }

    /// The user database.
    pub fn users(&self) -> &WindowsUserDatabase {
        &self.users
    }

    /// The base environment.
    pub fn environment(&self) -> &Environment {
        &self.environment
    }

    /// Opens a session for a named account.
    ///
    /// Password authentication arrives with the Windows security model; for
    /// now, any known account can open a session.
    pub fn session(&self, name: &str) -> Result<ActorId, OsError> {
        let user = self
            .users
            .by_name(name)
            .ok_or_else(|| OsError::UnknownUser(name.to_owned()))?;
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
