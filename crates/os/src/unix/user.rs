//! Unix users and user ids.

use engine::ActorId;

/// A Unix user id (uid).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct UserId(u32);

impl UserId {
    /// The root user id.
    pub const ROOT: Self = Self(0);

    /// Wraps a raw user id.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// The raw user id.
    pub const fn get(self) -> u32 {
        self.0
    }

    /// The actor reference the Engine sees for this user.
    ///
    /// The OS maps user ids directly onto actor ids, which keeps the Engine's
    /// generic `owner` reference equal to the numeric uid (a single source of
    /// truth).
    pub const fn actor_id(self) -> ActorId {
        ActorId::new(self.0 as u64)
    }

    /// Maps an actor reference back to a user id, if it is in range.
    pub fn from_actor(actor: ActorId) -> Option<Self> {
        u32::try_from(actor.get()).ok().map(Self)
    }
}

/// A Unix user account.
///
/// The user database is authoritative for identity, home, and login state.
/// The password state is a shadow-like representation (see
/// [`PasswordState`](super::password::PasswordState)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnixUser {
    name: String,
    uid: UserId,
    primary_group: super::GroupId,
    gecos: String,
    home: String,
    shell: String,
    password: super::PasswordState,
}

impl UnixUser {
    /// Creates a user account.
    ///
    /// The primary group is the user's owning group; supplementary
    /// memberships are tracked by the group database.
    pub fn new(
        name: impl Into<String>,
        uid: UserId,
        primary_group: super::GroupId,
        gecos: impl Into<String>,
        home: impl Into<String>,
        shell: impl Into<String>,
        password: super::PasswordState,
    ) -> Self {
        Self {
            name: name.into(),
            uid,
            primary_group,
            gecos: gecos.into(),
            home: home.into(),
            shell: shell.into(),
            password,
        }
    }

    /// The login name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The numeric user id.
    pub fn uid(&self) -> UserId {
        self.uid
    }

    /// The user's primary group.
    pub fn primary_group(&self) -> super::GroupId {
        self.primary_group
    }

    /// The GECOS (real-name) field.
    pub fn gecos(&self) -> &str {
        &self.gecos
    }

    /// The home directory path.
    pub fn home(&self) -> &str {
        &self.home
    }

    /// The login shell path.
    pub fn shell(&self) -> &str {
        &self.shell
    }

    /// The password state (shadow-like).
    pub fn password(&self) -> &super::PasswordState {
        &self.password
    }

    /// Replaces the account's password state.
    pub fn set_password(&mut self, state: super::PasswordState) {
        self.password = state;
    }

    /// The actor reference the Engine sees for this user.
    pub fn actor_id(&self) -> ActorId {
        self.uid.actor_id()
    }

    /// Returns `true` for the root user.
    pub fn is_root(&self) -> bool {
        self.uid == UserId::ROOT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actor_round_trip() {
        let uid = UserId::new(501);
        assert_eq!(UserId::from_actor(uid.actor_id()), Some(uid));
        assert_eq!(UserId::ROOT.actor_id().get(), 0);
    }
}
