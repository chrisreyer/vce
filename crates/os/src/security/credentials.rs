//! Credentials for an authenticated session.

use engine::ActorId;

use crate::unix::group::GroupId;
use crate::unix::user::{UnixUser, UserId};

/// The credentials of an authenticated session (spec §10.1).
///
/// A session is created by authentication ([`UnixUserDatabase::authenticate`](crate::unix::user_database::UnixUserDatabase::authenticate))
/// or by elevating existing credentials (the mechanism behind `su` and
/// `sudo`). The real identity is always the authenticated user; the effective
/// identity (the user id and group id used for authorization) may differ
/// after elevation.
///
/// # Notes
///
/// - The shape of this type is Unix-flavored (real/effective uid and gid).
///   A Windows variant (tokens, SIDs) will join it when the Windows security
///   model is implemented.
/// - The Engine treats actors as opaque references. The OS maps the
///   effective uid onto an [`ActorId`]; see [`UserId::actor_id`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credentials {
    user: UnixUser,
    effective_uid: UserId,
    effective_gid: GroupId,
    supplementary_groups: Vec<GroupId>,
}

impl Credentials {
    /// Creates credentials for a freshly authenticated session.
    ///
    /// The effective identity starts as the user's real identity.
    /// `supplementary_groups` are the groups the user belongs to in addition
    /// to their primary group.
    pub fn login(user: UnixUser, supplementary_groups: Vec<GroupId>) -> Self {
        Self {
            effective_uid: user.uid(),
            effective_gid: user.primary_group(),
            user,
            supplementary_groups,
        }
    }

    /// Elevates the effective identity to another user and group.
    ///
    /// This is the pure mechanism behind `su` and `sudo` (spec §10.1): the
    /// caller is responsible for whatever authentication or policy checks
    /// elevation requires. The real identity is unchanged.
    pub fn elevate(&self, uid: UserId, gid: GroupId) -> Result<Self, crate::OsError> {
        if uid == self.user.uid() && gid == self.user.primary_group() {
            return Ok(self.clone());
        }
        Ok(Self {
            effective_uid: uid,
            effective_gid: gid,
            ..self.clone()
        })
    }

    /// The real (authenticated) user.
    pub fn user(&self) -> &UnixUser {
        &self.user
    }

    /// The username of the real user.
    pub fn username(&self) -> &str {
        self.user.name()
    }

    /// The effective user id used for authorization.
    pub fn effective_uid(&self) -> UserId {
        self.effective_uid
    }

    /// The effective group id used for authorization.
    pub fn effective_gid(&self) -> GroupId {
        self.effective_gid
    }

    /// The supplementary groups of the session.
    pub fn supplementary_groups(&self) -> &[GroupId] {
        &self.supplementary_groups
    }

    /// All groups the session can act as: the effective group plus the
    /// supplementary groups.
    pub fn all_groups(&self) -> Vec<GroupId> {
        let mut groups = vec![self.effective_gid];
        groups.extend(self.supplementary_groups.iter().copied());
        groups.sort_unstable();
        groups.dedup();
        groups
    }

    /// Returns `true` when the effective identity is root (uid 0).
    pub fn is_root(&self) -> bool {
        self.effective_uid == UserId::ROOT
    }

    /// The actor reference the Engine sees for this session.
    pub fn actor(&self) -> ActorId {
        self.effective_uid.actor_id()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unix::password::PasswordState;

    fn user(name: &str, uid: u32, gid: u32) -> UnixUser {
        UnixUser::new(
            name,
            UserId::new(uid),
            GroupId::new(gid),
            "test user",
            format!("/home/{name}"),
            "/bin/sh",
            PasswordState::Locked,
        )
    }

    #[test]
    fn login_starts_as_the_real_identity() {
        let credentials = Credentials::login(user("rey", 501, 20), vec![GroupId::new(80)]);
        assert_eq!(credentials.effective_uid(), UserId::new(501));
        assert_eq!(credentials.effective_gid(), GroupId::new(20));
        assert_eq!(credentials.username(), "rey");
        assert!(!credentials.is_root());
    }

    #[test]
    fn elevate_changes_only_the_effective_identity() {
        let credentials = Credentials::login(user("rey", 501, 20), vec![]);
        let root = credentials.elevate(UserId::ROOT, GroupId::ROOT).unwrap();
        assert!(root.is_root());
        assert_eq!(root.username(), "rey");
        assert_eq!(root.user().uid(), UserId::new(501));
    }

    #[test]
    fn all_groups_combines_effective_and_supplementary() {
        let credentials = Credentials::login(user("rey", 501, 20), vec![GroupId::new(80)]);
        assert_eq!(
            credentials.all_groups(),
            vec![GroupId::new(20), GroupId::new(80)]
        );
    }
}
