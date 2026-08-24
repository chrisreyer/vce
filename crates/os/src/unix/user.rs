//! Unix users and user ids.

use engine::ActorId;

/// The uid of the first regular user account (Debian/Ubuntu's `UID_MIN`).
///
/// The boot standard user and `useradd`'s id allocation both derive from
/// this one convention.
pub const FIRST_SYSTEM_UID: u32 = 1000;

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
    /// The login-screen password hint (the display-manager convention:
    /// Windows and macOS accounts carry one; shown after a failed attempt).
    /// Absent on most real accounts, so it is optional.
    hint: Option<String>,
    /// When the password was last changed. `None` means "never changed
    /// since boot", rendered as the boot date in `/etc/shadow`.
    password_changed: Option<engine::Timestamp>,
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
            hint: None,
            password_changed: None,
        }
    }

    /// Attaches a login-screen hint (builder style, so boot code can set
    /// the conventional default without changing every constructor call).
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// The account's login-screen hint, if any.
    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }

    /// Replaces the hint.
    pub fn set_hint(&mut self, hint: Option<String>) {
        self.hint = hint;
    }

    /// When the password was last changed (`None`: unchanged since boot).
    pub fn password_changed(&self) -> Option<engine::Timestamp> {
        self.password_changed
    }

    /// Records that the password changed at this instant.
    pub fn set_password_changed(&mut self, at: engine::Timestamp) {
        self.password_changed = Some(at);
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
