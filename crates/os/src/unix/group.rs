//! Unix groups and group ids.

use super::user::UserId;

/// A Unix group id (gid).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct GroupId(u32);

impl GroupId {
    /// The root group id.
    pub const ROOT: Self = Self(0);

    /// Wraps a raw group id.
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// The raw group id.
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// A Unix group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnixGroup {
    name: String,
    gid: GroupId,
    members: Vec<UserId>,
}

impl UnixGroup {
    /// Creates a group.
    ///
    /// `members` lists the users that belong to this group in addition to
    /// those whose primary group this is.
    pub fn new(
        name: impl Into<String>,
        gid: GroupId,
        members: impl IntoIterator<Item = UserId>,
    ) -> Self {
        let mut members: Vec<UserId> = members.into_iter().collect();
        members.sort_unstable();
        members.dedup();
        Self {
            name: name.into(),
            gid,
            members,
        }
    }

    /// The group name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The numeric group id.
    pub fn gid(&self) -> GroupId {
        self.gid
    }

    /// The users that belong to this group beyond their primary group.
    pub fn members(&self) -> &[UserId] {
        &self.members
    }

    /// Removes a member; absent members are ignored.
    pub(crate) fn remove_member(&mut self, uid: UserId) {
        self.members.retain(|member| *member != uid);
    }

    /// Adds a member, keeping the member list sorted and deduplicated.
    pub(crate) fn add_member(&mut self, uid: UserId) {
        self.members.push(uid);
        self.members.sort_unstable();
        self.members.dedup();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn members_are_sorted_and_deduplicated() {
        let group = UnixGroup::new(
            "admin",
            GroupId::new(80),
            [UserId::new(2), UserId::new(1), UserId::new(1)],
        );
        assert_eq!(group.members(), &[UserId::new(1), UserId::new(2)]);
    }
}
