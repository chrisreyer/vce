//! The Unix group database: `/etc/group`, in file order.

use std::sync::Mutex;

use super::group::{GroupId, UnixGroup};
use crate::OsError;

/// The OS's group database, shared with the authorization policy. On
/// Linux it mirrors `/etc/group` both ways (see `bootstrap::sync_from_files`).
pub struct UnixGroupDatabase {
    groups: Mutex<Vec<UnixGroup>>,
}

impl UnixGroupDatabase {
    /// Creates an empty database.
    pub fn new() -> Self {
        Self {
            groups: Mutex::new(Vec::new()),
        }
    }

    fn with<T>(&self, f: impl FnOnce(&mut Vec<UnixGroup>) -> T) -> T {
        f(&mut self.groups.lock().expect("group database lock poisoned"))
    }

    /// Adds a group. Fails if a group with the same name or id exists.
    pub fn add(&self, group: UnixGroup) -> Result<(), OsError> {
        self.with(|groups| {
            if groups
                .iter()
                .any(|existing| existing.name() == group.name())
            {
                return Err(OsError::GroupAlreadyExists(group.name().to_owned()));
            }
            if groups.iter().any(|existing| existing.gid() == group.gid()) {
                return Err(OsError::GroupAlreadyExists(group.gid().get().to_string()));
            }
            groups.push(group);
            Ok(())
        })
    }

    /// The first group with this id (`getgrgid`).
    pub fn get(&self, gid: GroupId) -> Option<UnixGroup> {
        self.with(|groups| groups.iter().find(|group| group.gid() == gid).cloned())
    }

    /// The group with this name (`getgrnam`).
    pub fn by_name(&self, name: &str) -> Option<UnixGroup> {
        self.with(|groups| groups.iter().find(|group| group.name() == name).cloned())
    }

    /// Removes a group by name; returns whether it existed.
    pub fn delete(&self, name: &str) -> bool {
        self.with(|groups| {
            let before = groups.len();
            groups.retain(|group| group.name() != name);
            groups.len() != before
        })
    }

    /// The next free gid in the regular range, as `groupadd` picks it:
    /// one above the highest in use, starting at 1000.
    pub fn next_gid(&self) -> u32 {
        self.with(|groups| {
            groups
                .iter()
                .map(|group| group.gid().get())
                .filter(|gid| (1000..60_000).contains(gid))
                .max()
                .map_or(1000, |gid| gid + 1)
        })
    }

    /// All groups, in file order.
    pub fn groups(&self) -> Vec<UnixGroup> {
        self.with(|groups| groups.clone())
    }

    /// Replaces every group (a re-read of `/etc/group`).
    pub fn replace_all(&self, replacement: Vec<UnixGroup>) {
        self.with(|groups| *groups = replacement);
    }

    /// The groups listing `name` as a supplementary member.
    pub fn memberships_of(&self, name: &str) -> Vec<GroupId> {
        self.with(|groups| {
            groups
                .iter()
                .filter(|group| group.has_member(name))
                .map(UnixGroup::gid)
                .collect()
        })
    }

    /// Adds `name` to a group's members.
    pub fn add_member(&self, gid: GroupId, name: &str) -> Result<(), OsError> {
        self.with(|groups| {
            groups
                .iter_mut()
                .find(|group| group.gid() == gid)
                .ok_or(OsError::UnknownGroupId(gid.get()))?
                .add_member(name.to_owned());
            Ok(())
        })
    }

    /// Removes `name` from a group's members.
    pub fn remove_member(&self, gid: GroupId, name: &str) -> Result<(), OsError> {
        self.with(|groups| {
            groups
                .iter_mut()
                .find(|group| group.gid() == gid)
                .ok_or(OsError::UnknownGroupId(gid.get()))?
                .remove_member(name);
            Ok(())
        })
    }

    /// Removes `name` from every group (`userdel`).
    pub fn remove_from_all(&self, name: &str) {
        self.with(|groups| {
            groups
                .iter_mut()
                .for_each(|group| group.remove_member(name))
        });
    }

    /// Renames a member everywhere (`usermod -l`).
    pub fn rename_member(&self, old: &str, new: &str) {
        self.with(|groups| {
            groups
                .iter_mut()
                .for_each(|group| group.rename_member(old, new))
        });
    }

    /// The number of groups.
    pub fn len(&self) -> usize {
        self.with(|groups| groups.len())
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
    fn memberships_collect_supplementary_groups() {
        let db = UnixGroupDatabase::new();
        db.add(UnixGroup::new(
            "wheel",
            GroupId::new(0),
            ["alice".to_owned()],
        ))
        .unwrap();
        db.add(UnixGroup::new(
            "admin",
            GroupId::new(80),
            ["alice".to_owned()],
        ))
        .unwrap();
        db.add(UnixGroup::new("staff", GroupId::new(20), []))
            .unwrap();
        assert_eq!(
            db.memberships_of("alice"),
            vec![GroupId::new(0), GroupId::new(80)]
        );
        db.remove_from_all("alice");
        assert!(db.memberships_of("alice").is_empty());
    }
}
