//! The Unix group database.

use std::collections::BTreeMap;
use std::sync::Mutex;

use super::group::{GroupId, UnixGroup};
use super::user::UserId;
use crate::OsError;

/// The OS's group database.
///
/// Like the user database, this is the authoritative source of group
/// identity and membership, shared with the authorization policy.
pub struct UnixGroupDatabase {
    groups: Mutex<BTreeMap<GroupId, UnixGroup>>,
}

impl UnixGroupDatabase {
    /// Creates an empty database.
    pub fn new() -> Self {
        Self {
            groups: Mutex::new(BTreeMap::new()),
        }
    }

    /// Adds a group. Fails if a group with the same name or id already
    /// exists.
    pub fn add(&self, group: UnixGroup) -> Result<(), OsError> {
        let mut groups = self.groups.lock().expect("group database lock poisoned");
        if groups
            .values()
            .any(|existing| existing.name() == group.name())
        {
            return Err(OsError::GroupAlreadyExists(group.name().to_owned()));
        }
        if groups.contains_key(&group.gid()) {
            return Err(OsError::GroupAlreadyExists(group.gid().get().to_string()));
        }
        groups.insert(group.gid(), group);
        Ok(())
    }

    /// Returns a group by id.
    pub fn get(&self, gid: GroupId) -> Option<UnixGroup> {
        self.groups
            .lock()
            .expect("group database lock poisoned")
            .get(&gid)
            .cloned()
    }

    /// Returns a group by name.
    pub fn by_name(&self, name: &str) -> Option<UnixGroup> {
        self.groups
            .lock()
            .expect("group database lock poisoned")
            .values()
            .find(|group| group.name() == name)
            .cloned()
    }

    /// Removes a group by name (`groupdel`); returns whether it existed.
    pub fn delete(&self, name: &str) -> bool {
        let mut groups = self.groups.lock().expect("group database lock poisoned");
        let Some(gid) = groups
            .values()
            .find(|group| group.name() == name)
            .map(|group| group.gid())
        else {
            return false;
        };
        groups.remove(&gid);
        true
    }

    /// The next free gid above 1000.
    ///
    /// Deleted groups leave holes; the first free id is returned, as the
    /// real `groupadd` chooses, rather than highest+1.
    pub fn next_gid(&self) -> u32 {
        let groups = self.groups.lock().expect("group database lock poisoned");
        let mut candidate = 1001u32;
        for id in groups.keys() {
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

    /// All groups, sorted by id.
    pub fn groups(&self) -> Vec<UnixGroup> {
        self.groups
            .lock()
            .expect("group database lock poisoned")
            .values()
            .cloned()
            .collect()
    }

    /// The groups a user belongs to beyond their primary group.
    pub fn memberships_of(&self, uid: UserId) -> Vec<GroupId> {
        self.groups
            .lock()
            .expect("group database lock poisoned")
            .values()
            .filter(|group| group.members().contains(&uid))
            .map(UnixGroup::gid)
            .collect()
    }

    /// Adds a user to a group's member list. Idempotent; fails if the group
    /// is unknown.
    pub fn add_member(&self, gid: GroupId, uid: UserId) -> Result<(), OsError> {
        let mut groups = self.groups.lock().expect("group database lock poisoned");
        let group = groups
            .get_mut(&gid)
            .ok_or_else(|| OsError::UnknownGroupId(gid.get()))?;
        if !group.members().contains(&uid) {
            group.add_member(uid);
        }
        Ok(())
    }

    /// Removes a user from a group's member list. Idempotent; fails if the
    /// group is unknown.
    pub fn remove_member(&self, gid: GroupId, uid: UserId) -> Result<(), OsError> {
        let mut groups = self.groups.lock().expect("group database lock poisoned");
        groups
            .get_mut(&gid)
            .ok_or_else(|| OsError::UnknownGroupId(gid.get()))?
            .remove_member(uid);
        Ok(())
    }

    /// Removes a user from every group's member list (account deletion).
    pub fn remove_from_all(&self, uid: UserId) {
        let mut groups = self.groups.lock().expect("group database lock poisoned");
        for group in groups.values_mut() {
            group.remove_member(uid);
        }
    }

    /// The number of groups.
    pub fn len(&self) -> usize {
        self.groups
            .lock()
            .expect("group database lock poisoned")
            .len()
    }

    /// Returns `true` when there are no groups.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for UnixGroupDatabase {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memberships_collects_supplementary_groups() {
        let db = UnixGroupDatabase::new();
        db.add(UnixGroup::new("wheel", GroupId::new(0), [UserId::new(501)]))
            .unwrap();
        db.add(UnixGroup::new(
            "admin",
            GroupId::new(80),
            [UserId::new(501)],
        ))
        .unwrap();
        db.add(UnixGroup::new("staff", GroupId::new(20), []))
            .unwrap();
        assert_eq!(
            db.memberships_of(UserId::new(501)),
            vec![GroupId::new(0), GroupId::new(80)]
        );
    }
}
