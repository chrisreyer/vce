//! The Unix user database: `/etc/passwd` and `/etc/shadow`, in file order.

use std::sync::Mutex;

use engine::Timestamp;

use super::group::GroupId;
use super::group_database::UnixGroupDatabase;
use super::password::PasswordState;
use super::user::{UnixUser, UserId};
use crate::OsError;

/// The OS's user database, shared with the authorization policy through an
/// [`Arc`](std::sync::Arc). On Linux it mirrors `/etc/passwd` and
/// `/etc/shadow` both ways (see `bootstrap::sync_from_files`), so, as in
/// the real files, two accounts may share a uid (a second uid 0 is root).
pub struct UnixUserDatabase {
    users: Mutex<Vec<UnixUser>>,
}

impl UnixUserDatabase {
    /// Creates an empty database.
    pub fn new() -> Self {
        Self {
            users: Mutex::new(Vec::new()),
        }
    }

    fn with<T>(&self, f: impl FnOnce(&mut Vec<UnixUser>) -> T) -> T {
        f(&mut self.users.lock().expect("user database lock poisoned"))
    }

    /// Adds a user. Fails if a user with the same name or id exists, as
    /// `useradd` does without `-o`.
    pub fn add(&self, user: UnixUser) -> Result<(), OsError> {
        self.with(|users| {
            if users.iter().any(|existing| existing.name() == user.name()) {
                return Err(OsError::UserAlreadyExists(user.name().to_owned()));
            }
            if users.iter().any(|existing| existing.uid() == user.uid()) {
                return Err(OsError::UserAlreadyExists(user.uid().get().to_string()));
            }
            users.push(user);
            Ok(())
        })
    }

    /// The first user with this id (`getpwuid`).
    pub fn get(&self, uid: UserId) -> Option<UnixUser> {
        self.with(|users| users.iter().find(|user| user.uid() == uid).cloned())
    }

    /// The user with this login name (`getpwnam`).
    pub fn by_name(&self, name: &str) -> Option<UnixUser> {
        self.with(|users| users.iter().find(|user| user.name() == name).cloned())
    }

    /// Changes one account in place; `None` when there is no such user.
    pub fn update<T>(&self, name: &str, change: impl FnOnce(&mut UnixUser) -> T) -> Option<T> {
        self.with(|users| {
            users
                .iter_mut()
                .find(|user| user.name() == name)
                .map(change)
        })
    }

    /// Removes a user by name (`userdel`); returns whether it existed.
    pub fn delete(&self, name: &str) -> bool {
        self.with(|users| {
            let before = users.len();
            users.retain(|user| user.name() != name);
            users.len() != before
        })
    }

    /// The next uid `useradd` assigns: one above the highest regular uid
    /// (1000 to 59999), or 1000.
    pub fn next_uid(&self) -> u32 {
        self.with(|users| {
            users
                .iter()
                .map(|user| user.uid().get())
                .filter(|uid| (1000..60_000).contains(uid))
                .max()
                .map_or(1000, |uid| uid + 1)
        })
    }

    /// Replaces a user's password state (the `passwd` command).
    pub fn set_password(&self, name: &str, state: PasswordState) -> Option<()> {
        self.update(name, |user| user.set_password(state))
    }

    /// Records when a user's password changed (`/etc/shadow` field 3).
    pub fn set_password_changed(&self, name: &str, at: Timestamp) -> Option<()> {
        self.update(name, |user| user.set_password_changed(at))
    }

    /// Replaces an account's login-screen hint.
    pub fn set_hint(&self, name: &str, hint: Option<String>) -> Option<()> {
        self.update(name, |user| user.set_hint(hint))
    }

    /// All users, in file order.
    pub fn users(&self) -> Vec<UnixUser> {
        self.with(|users| users.clone())
    }

    /// Replaces every user (a re-read of `/etc/passwd`).
    pub fn replace_all(&self, replacement: Vec<UnixUser>) {
        self.with(|users| *users = replacement);
    }

    /// The number of users.
    pub fn len(&self) -> usize {
        self.with(|users| users.len())
    }

    /// Returns `true` when there are no users.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The groups a user belongs to: the primary group plus every group
    /// listing the user, sorted and deduplicated.
    pub fn groups_of(
        &self,
        uid: UserId,
        groups: &UnixGroupDatabase,
    ) -> Result<Vec<GroupId>, OsError> {
        let user = self
            .get(uid)
            .ok_or_else(|| OsError::UnknownUserId(uid.get()))?;
        let mut result = vec![user.primary_group()];
        result.extend(groups.memberships_of(user.name()));
        result.sort_unstable();
        result.dedup();
        Ok(result)
    }

    /// Authenticates a user against a password.
    ///
    /// An unknown name and a wrong password both yield
    /// [`OsError::AuthenticationFailed`], so the existence of an account is
    /// not revealed; a locked account yields [`OsError::LockedAccount`].
    pub fn authenticate(
        &self,
        name: &str,
        password: &str,
        groups: &UnixGroupDatabase,
    ) -> Result<crate::Credentials, OsError> {
        let user = self
            .by_name(name)
            .ok_or_else(|| OsError::AuthenticationFailed(name.to_owned()))?;
        if user.password().is_locked() {
            return Err(OsError::LockedAccount(name.to_owned()));
        }
        if !user.password().verify(password) {
            return Err(OsError::AuthenticationFailed(name.to_owned()));
        }
        let supplementary = groups.memberships_of(user.name());
        Ok(crate::Credentials::login(user, supplementary))
    }
}

impl Default for UnixUserDatabase {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(name: &str, uid: u32) -> UnixUser {
        UnixUser::new(
            name,
            UserId::new(uid),
            GroupId::new(uid),
            "test user",
            format!("/home/{name}"),
            "/bin/sh",
            PasswordState::hashed("pw"),
        )
    }

    #[test]
    fn add_rejects_duplicates_but_the_file_may_share_a_uid() {
        let db = UnixUserDatabase::new();
        db.add(user("rey", 501)).unwrap();
        assert!(matches!(
            db.add(user("rey", 502)),
            Err(OsError::UserAlreadyExists(_))
        ));
        assert!(matches!(
            db.add(user("rey2", 501)),
            Err(OsError::UserAlreadyExists(_))
        ));
        db.replace_all(vec![user("root", 0), user("toor", 0)]);
        assert_eq!(db.get(UserId::new(0)).unwrap().name(), "root");
        assert_eq!(db.by_name("toor").unwrap().uid(), UserId::ROOT);
    }

    #[test]
    fn authenticate_round_trips() {
        let users = UnixUserDatabase::new();
        users.add(user("rey", 501)).unwrap();
        let groups = UnixGroupDatabase::new();
        let creds = users.authenticate("rey", "pw", &groups).unwrap();
        assert_eq!(creds.username(), "rey");
        assert!(matches!(
            users.authenticate("rey", "wrong", &groups),
            Err(OsError::AuthenticationFailed(_))
        ));
        assert!(matches!(
            users.authenticate("ghost", "pw", &groups),
            Err(OsError::AuthenticationFailed(_))
        ));
    }
}
