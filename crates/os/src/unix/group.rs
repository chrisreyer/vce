//! Unix groups and group ids.

/// A Unix group id (gid).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct GroupId(u32);

impl GroupId {
    /// The root group id.
    pub const ROOT: Self = Self(0);

    /// Creates a group id.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// The numeric value.
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// A Unix group: an `/etc/group` line. Supplementary members are login
/// names, as in the file (membership resolves by name, like `initgroups`),
/// in the order the file lists them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnixGroup {
    name: String,
    gid: GroupId,
    members: Vec<String>,
}

impl UnixGroup {
    /// Creates a group. Duplicate member names are dropped.
    pub fn new(
        name: impl Into<String>,
        gid: GroupId,
        members: impl IntoIterator<Item = String>,
    ) -> Self {
        let mut group = Self {
            name: name.into(),
            gid,
            members: Vec::new(),
        };
        for member in members {
            group.add_member(member);
        }
        group
    }

    /// The group name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The group id.
    pub fn gid(&self) -> GroupId {
        self.gid
    }

    /// Supplementary member login names.
    pub fn members(&self) -> &[String] {
        &self.members
    }

    /// Whether `name` is a supplementary member.
    pub fn has_member(&self, name: &str) -> bool {
        self.members.iter().any(|member| member == name)
    }

    pub(crate) fn add_member(&mut self, name: String) {
        if !self.has_member(&name) {
            self.members.push(name);
        }
    }

    pub(crate) fn remove_member(&mut self, name: &str) {
        self.members.retain(|member| member != name);
    }

    pub(crate) fn rename_member(&mut self, old: &str, new: &str) {
        for member in &mut self.members {
            if member == old {
                new.clone_into(member);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn members_keep_file_order_without_duplicates() {
        let group = UnixGroup::new(
            "admin",
            GroupId::new(80),
            ["bob", "alice", "bob"].map(String::from),
        );
        assert_eq!(group.members(), &["bob".to_owned(), "alice".to_owned()]);
    }
}
