//! The shared Unix operating system (spec §18, §19).
//!
//! [`UnixOs`] composes the state every Unix family shares: the Engine with
//! the Unix authorization policy installed, the user and group databases,
//! and the base environment. Concrete OSes ([`crate::linux::Linux`],
//! [`crate::macos::MacOS`]) configure it with their own layouts, default
//! accounts, and environments.
//!
//! The OS-facing helpers (`create_file`, `chmod`, ...) are the primitives
//! that OS commands (Phase 8) are built on. They always run their engine
//! mutations through the actor derived from the caller's credentials, so the
//! policy is enforced on every operation.

use std::sync::Arc;

use engine::{CreateOptions, Engine, Name, ObjectId, Timestamp, VirtualClock, VirtualPath};

use super::attrs::UnixAttrs;
use super::bootstrap::{Entry, materialize};
use super::group_database::UnixGroupDatabase;
use super::mode::FileMode;
use super::policy::UnixAuthorizationPolicy;
use super::user::UserId;
use super::user_database::UnixUserDatabase;
use crate::OsError;
use crate::environment::Environment;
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
}

impl UnixOs {
    /// Constructs a Unix OS.
    ///
    /// The Engine is created with the Unix authorization policy sharing the
    /// given databases, and the virtual clock is seeded at `boot_time`, so
    /// every object created by the subsequent bootstrap carries realistic
    /// timestamps.
    pub fn new(
        name: &'static str,
        users: UnixUserDatabase,
        groups: UnixGroupDatabase,
        environment: Environment,
        boot_time: Timestamp,
    ) -> Result<Self, OsError> {
        let users = Arc::new(users);
        let groups = Arc::new(groups);
        let policy = UnixAuthorizationPolicy::new(Arc::clone(&users), Arc::clone(&groups));
        let engine = Engine::new(Box::new(policy), Box::new(VirtualClock::new()));
        engine.set_time(boot_time);
        Ok(Self {
            name,
            engine,
            users,
            groups,
            environment,
        })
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

    /// Materializes the boot filesystem layout (spec §15: filesystem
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
        self.engine.set_authorization(
            Some(credentials.actor()),
            object,
            attrs.to_authorization(),
        )?;
        Ok(())
    }

    /// Changes an object's owner and/or group (`chown` semantics).
    ///
    /// `None` leaves the corresponding attribute unchanged. Changing the
    /// owner requires root by policy (spec §10).
    pub fn chown(
        &self,
        credentials: &Credentials,
        object: ObjectId,
        owner: Option<UserId>,
        group: Option<super::group::GroupId>,
    ) -> Result<(), OsError> {
        if let Some(uid) = owner {
            self.engine
                .set_owner(Some(credentials.actor()), object, Some(uid.actor_id()))?;
        }
        if let Some(gid) = group {
            let mut attrs = UnixAttrs::read_from(&self.engine, object)?;
            attrs.gid = gid;
            self.engine.set_authorization(
                Some(credentials.actor()),
                object,
                attrs.to_authorization(),
            )?;
        }
        Ok(())
    }

    /// Reads an object's Unix attributes (as root).
    pub fn attrs(&self, object: ObjectId) -> Result<UnixAttrs, OsError> {
        UnixAttrs::read_from(&self.engine, object)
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
