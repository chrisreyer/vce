//! The Unix user database.

use std::collections::BTreeMap;
use std::sync::Mutex;

use engine::Timestamp;

use super::group::GroupId;
use super::group_database::UnixGroupDatabase;
use super::password::PasswordState;
use super::user::{UnixUser, UserId};
use crate::OsError;

/// The OS's user database.
///
/// The database is the authoritative source of user identity, home
/// directories, and login state. It is shared with the authorization policy
/// through an [`Arc`](std::sync::Arc), so lookups are cheap and safe across
/// threads; mutations take an internal lock.
pub struct UnixUserDatabase {
    users: Mutex<BTreeMap<UserId, UnixUser>>,
}

impl UnixUserDatabase {
    /// Creates an empty database.
    pub fn new() -> Self {
        Self {
            users: Mutex::new(BTreeMap::new()),
        }
    }

    /// Adds a user. Fails if a user with the same name or id already exists.
    pub fn add(&self, user: UnixUser) -> Result<(), OsError> {
        let mut users = self.users.lock().expect("user database lock poisoned");
        if users
            .values()
            .any(|existing| existing.name() == user.name())
        {
            return Err(OsError::UserAlreadyExists(user.name().to_owned()));
        }
        if users.contains_key(&user.uid()) {
            return Err(OsError::UserAlreadyExists(user.uid().get().to_string()));
        }
        users.insert(user.uid(), user);
        Ok(())
    }

    /// Returns a user by id.
    pub fn get(&self, uid: UserId) -> Option<UnixUser> {
        self.users
            .lock()
            .expect("user database lock poisoned")
            .get(&uid)
            .cloned()
    }

    /// Returns a user by login name.
    pub fn by_name(&self, name: &str) -> Option<UnixUser> {
        self.users
            .lock()
            .expect("user database lock poisoned")
            .values()
            .find(|user| user.name() == name)
            .cloned()
    }

    /// Removes a user by name (`userdel`); returns whether the account
    /// existed.
    pub fn delete(&self, name: &str) -> bool {
        let mut users = self.users.lock().expect("user database lock poisoned");
        let Some(uid) = users
            .values()
            .find(|user| user.name() == name)
            .map(|user| user.uid())
        else {
            return false;
        };
        users.remove(&uid);
        true
    }

    /// The next free uid above 1000 (system accounts occupy 0-999).
    ///
    /// Deleted accounts leave holes; the first free id is returned, as the
    /// real `useradd` chooses, rather than highest+1.
    pub fn next_uid(&self) -> u32 {
        let users = self.users.lock().expect("user database lock poisoned");
        let mut candidate = 1001u32;
        for id in users.keys() {
            let id = id.get();
            if id < 1001 {
                continue;
            }
            if id > candidate {
                break;
            }
            candidate = candidate.max(id + 1);
        }
        candidate
    }

    /// Replaces a user's password state (the `passwd` command).
    ///
    /// Returns `None` when no such user exists.
    pub fn set_password(&self, name: &str, state: super::password::PasswordState) -> Option<()> {
        let mut users = self.users.lock().expect("user database lock poisoned");
        let user = users.values_mut().find(|user| user.name() == name)?;
        user.set_password(state);
        Some(())
    }

    /// Records when a user's password changed (the `/etc/shadow` field-3
    /// fact). Called by `passwd` alongside [`Self::set_password`].
    pub fn set_password_changed(&self, name: &str, at: Timestamp) -> Option<()> {
        let mut users = self.users.lock().expect("user database lock poisoned");
        let user = users.values_mut().find(|user| user.name() == name)?;
        user.set_password_changed(at);
        Some(())
    }

    /// Replaces an account's login-screen hint.
    pub fn set_hint(&self, name: &str, hint: Option<String>) -> Option<()> {
        let mut users = self.users.lock().expect("user database lock poisoned");
        let user = users.values_mut().find(|user| user.name() == name)?;
        user.set_hint(hint);
        Some(())
    }

    /// All users, sorted by id.
    pub fn users(&self) -> Vec<UnixUser> {
        self.users
            .lock()
            .expect("user database lock poisoned")
            .values()
            .cloned()
            .collect()
    }

    /// The number of users.
    pub fn len(&self) -> usize {
        self.users
            .lock()
            .expect("user database lock poisoned")
            .len()
    }

    /// Returns `true` when there are no users.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The groups a user belongs to: the primary group plus any group the
    /// user is a member of, sorted and deduplicated.
    pub fn groups_of(
        &self,
        uid: UserId,
        groups: &UnixGroupDatabase,
    ) -> Result<Vec<GroupId>, OsError> {
        let user = self
            .get(uid)
            .ok_or_else(|| OsError::UnknownUserId(uid.get()))?;
        let mut result = vec![user.primary_group()];
        result.extend(groups.memberships_of(uid));
        result.sort_unstable();
        result.dedup();
        Ok(result)
    }

    /// Authenticates a user against a password.
    ///
    /// - An unknown name and a wrong password both yield
    ///   [`OsError::AuthenticationFailed`], so the existence of an account
    ///   is not revealed.
    /// - A locked account yields [`OsError::LockedAccount`].
    /// - Success yields [`Credentials`](crate::Credentials) for the user,
    ///   including their supplementary groups.
    pub fn authenticate(
        &self,
        name: &str,
        password: &str,
        groups: &UnixGroupDatabase,
    ) -> Result<crate::Credentials, OsError> {
        let user = self
            .by_name(name)
            .ok_or_else(|| OsError::AuthenticationFailed(name.to_owned()))?;
        match user.password() {
            PasswordState::Locked => Err(OsError::LockedAccount(name.to_owned())),
            PasswordState::None => {
                let supplementary = groups.memberships_of(user.uid());
                Ok(crate::Credentials::login(user, supplementary))
            }
            PasswordState::Hashed { .. } => {
                if user.password().verify(password) {
                    let supplementary = groups.memberships_of(user.uid());
                    Ok(crate::Credentials::login(user, supplementary))
                } else {
                    Err(OsError::AuthenticationFailed(name.to_owned()))
                }
            }
        }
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
    use crate::unix::password::PasswordState;

    fn add_user(db: &UnixUserDatabase, name: &str, uid: u32) {
        db.add(UnixUser::new(
            name,
            UserId::new(uid),
            GroupId::new(uid),
            "test user",
            format!("/home/{name}"),
            "/bin/sh",
            PasswordState::hashed("pw"),
        ))
        .unwrap();
    }

    #[test]
    fn add_rejects_duplicates() {
        let db = UnixUserDatabase::new();
        add_user(&db, "rey", 501);
        assert!(matches!(
            db.add(UnixUser::new(
                "rey",
                UserId::new(502),
                GroupId::new(502),
                "x",
                "/home/rey",
                "/bin/sh",
                PasswordState::Locked,
            )),
            Err(OsError::UserAlreadyExists(_))
        ));
        assert!(matches!(
            db.add(UnixUser::new(
                "rey2",
                UserId::new(501),
                GroupId::new(501),
                "x",
                "/home/rey2",
                "/bin/sh",
                PasswordState::Locked,
            )),
            Err(OsError::UserAlreadyExists(_))
        ));
    }

    #[test]
    fn authenticate_round_trips() {
        let users = UnixUserDatabase::new();
        add_user(&users, "rey", 501);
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
