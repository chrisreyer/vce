//! The Unix authorization policy.
//!
//! This is the Engine policy that gives the OS's permission representation
//! meaning (spec §10): it maps each generic Engine operation onto a Unix
//! permission check against the object's mode bits, owner, and group.

use std::sync::Arc;

use engine::{AuthorizationPolicy, AuthorizationRequest, AuthorizationResult, Operation};

use super::attrs::UnixAttrs;
use super::group::GroupId;
use super::group_database::UnixGroupDatabase;
use super::mode::{AccessClass, Permission};
use super::user::UserId;
use super::user_database::UnixUserDatabase;

/// The Engine authorization policy implementing the Unix security model.
///
/// The policy shares the user and group databases with the OS, so it can
/// resolve an actor to a user and its groups. The rules mirror real Unix as
/// closely as the Engine's authorization model allows:
///
/// - The root user (uid 0) is allowed everything.
/// - An actor that is not a known user is denied.
/// - Objects without valid Unix attributes are denied to non-root users.
/// - `Create` on a directory requires write + execute on it.
/// - `Read` requires the read bit; `Write` the write bit; `Copy` the read
///   bit of the source; `Execute` the execute bit.
/// - `Move` and `Delete` require write + execute on the *parent* directory
///   (as on real Unix, where removal and renaming are governed by the
///   containing directory). If the parent is sticky, the actor must also be
///   the owner of the object.
/// - `ChangeMetadata` (chmod, touch, metadata patches) requires owning the
///   object.
/// - `ChangeOwner` is root-only, as on real Unix.
pub struct UnixAuthorizationPolicy {
    users: Arc<UnixUserDatabase>,
    groups: Arc<UnixGroupDatabase>,
}

impl UnixAuthorizationPolicy {
    /// Creates the policy over the OS's user and group databases.
    pub fn new(users: Arc<UnixUserDatabase>, groups: Arc<UnixGroupDatabase>) -> Self {
        Self { users, groups }
    }

    /// The class of the actor relative to an object with `owner` and `gid`.
    fn class(&self, uid: UserId, owner: Option<engine::ActorId>, gid: GroupId) -> AccessClass {
        if owner == Some(uid.actor_id()) {
            AccessClass::Owner
        } else if self
            .users
            .groups_of(uid, &self.groups)
            .is_ok_and(|groups| groups.contains(&gid))
        {
            AccessClass::Group
        } else {
            AccessClass::Other
        }
    }
}

impl AuthorizationPolicy for UnixAuthorizationPolicy {
    fn authorize(&self, request: &AuthorizationRequest<'_>) -> AuthorizationResult {
        fn denied(reason: &str) -> AuthorizationResult {
            AuthorizationResult::Denied {
                reason: Some(reason.to_owned()),
            }
        }

        let Some(actor) = request.actor else {
            return denied("no actor");
        };
        let Some(uid) = UserId::from_actor(actor) else {
            return denied("actor id out of range");
        };
        if uid == UserId::ROOT {
            return AuthorizationResult::Allowed;
        }
        if self.users.get(uid).is_none() {
            return denied("unknown user");
        }

        // Operations governed by the object's own attributes.
        match request.operation {
            Operation::ChangeOwner => return denied("only root may change ownership"),
            Operation::ChangeMetadata => {
                if request.metadata.owner() == request.actor {
                    return AuthorizationResult::Allowed;
                }
                return denied("ownership required");
            }
            // Operations governed by the parent directory.
            Operation::Move | Operation::Delete => {
                let Some(parent) = request.parent.as_ref() else {
                    return denied("no parent directory");
                };
                let attrs = match UnixAttrs::from_authorization(parent.metadata.authorization()) {
                    Ok(attrs) => attrs,
                    Err(reason) => return denied(&reason),
                };
                let class = self.class(uid, parent.metadata.owner(), attrs.gid);
                if !attrs.mode.allows(class, Permission::Write)
                    || !attrs.mode.allows(class, Permission::Execute)
                {
                    return denied("write and execute on the parent directory required");
                }
                if attrs.mode.is_sticky() && request.metadata.owner() != request.actor {
                    return denied(
                        "sticky directory: only the owner of the object may remove or rename it",
                    );
                }
                return AuthorizationResult::Allowed;
            }
            _ => {}
        }

        let attrs = match UnixAttrs::from_authorization(request.metadata.authorization()) {
            Ok(attrs) => attrs,
            Err(reason) => return denied(&reason),
        };
        let class = self.class(uid, request.metadata.owner(), attrs.gid);

        let (read, write, execute) = match request.operation {
            Operation::Create => (false, true, true),
            Operation::Read | Operation::Copy => (true, false, false),
            Operation::Write => (false, true, false),
            Operation::Execute => (false, false, true),
            Operation::Move
            | Operation::Delete
            | Operation::ChangeMetadata
            | Operation::ChangeOwner => return denied("unreachable"),
        };
        let permission_ok = (!read || attrs.mode.allows(class, Permission::Read))
            && (!write || attrs.mode.allows(class, Permission::Write))
            && (!execute || attrs.mode.allows(class, Permission::Execute));
        if permission_ok {
            AuthorizationResult::Allowed
        } else {
            denied("permission denied")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unix::UnixGroup;
    use crate::unix::password::PasswordState;
    use crate::unix::user::{UnixUser, UserId};
    use engine::{Engine, Name};

    fn users() -> Arc<UnixUserDatabase> {
        let db = UnixUserDatabase::new();
        db.add(UnixUser::new(
            "root",
            UserId::ROOT,
            GroupId::ROOT,
            "root",
            "/root",
            "/bin/sh",
            PasswordState::Locked,
        ))
        .unwrap();
        db.add(UnixUser::new(
            "rey",
            UserId::new(501),
            GroupId::new(20),
            "Rey",
            "/Users/rey",
            "/bin/zsh",
            PasswordState::hashed("pw"),
        ))
        .unwrap();
        Arc::new(db)
    }

    fn groups() -> Arc<UnixGroupDatabase> {
        let db = UnixGroupDatabase::new();
        db.add(UnixGroup::new("wheel", GroupId::new(0), []))
            .unwrap();
        db.add(UnixGroup::new(
            "staff",
            GroupId::new(20),
            [UserId::new(501)],
        ))
        .unwrap();
        db.add(UnixGroup::new(
            "admin",
            GroupId::new(80),
            [UserId::new(501)],
        ))
        .unwrap();
        Arc::new(db)
    }

    fn policy() -> UnixAuthorizationPolicy {
        UnixAuthorizationPolicy::new(users(), groups())
    }

    fn request(
        policy: &UnixAuthorizationPolicy,
        actor: Option<engine::ActorId>,
        operation: Operation,
    ) -> AuthorizationResult {
        let engine = Engine::default();
        let root = engine.root();
        engine
            .set_owner(None, root, Some(UserId::new(501).actor_id()))
            .unwrap();
        engine
            .set_authorization(
                None,
                root,
                UnixAttrs {
                    mode: super::super::mode::FileMode::DIR_755,
                    gid: GroupId::new(20),
                }
                .to_authorization(),
            )
            .unwrap();
        let id = engine
            .create_file(None, root, Name::new("f").unwrap(), None)
            .unwrap();
        engine
            .set_owner(None, id, Some(UserId::new(501).actor_id()))
            .unwrap();
        engine
            .set_authorization(
                None,
                id,
                UnixAttrs {
                    mode: super::super::mode::FileMode::FILE_644,
                    gid: GroupId::new(20),
                }
                .to_authorization(),
            )
            .unwrap();
        let metadata = engine.metadata(None, id).unwrap();
        let parent = engine.metadata(None, root).unwrap();
        let req = AuthorizationRequest {
            actor,
            operation,
            object: id,
            metadata: &metadata,
            parent: Some(engine::ParentReference {
                object: root,
                metadata: &parent,
            }),
        };
        policy.authorize(&req)
    }

    /// Builds a request against a file created under a parent directory with
    /// the given mode, owner, and sticky bit.
    fn request_in(
        policy: &UnixAuthorizationPolicy,
        actor: Option<engine::ActorId>,
        operation: Operation,
        parent_mode: u16,
        parent_owner: u32,
        file_owner: u32,
    ) -> AuthorizationResult {
        let engine = Engine::default();
        let root = engine.root();
        let parent = engine
            .create_directory(None, root, Name::new("dir").unwrap())
            .unwrap();
        engine
            .set_owner(
                None,
                parent,
                Some(engine::ActorId::new(u64::from(parent_owner))),
            )
            .unwrap();
        engine
            .set_authorization(
                None,
                parent,
                UnixAttrs {
                    mode: super::super::mode::FileMode::new(parent_mode),
                    gid: GroupId::new(0),
                }
                .to_authorization(),
            )
            .unwrap();
        let id = engine
            .create_file(None, parent, Name::new("f").unwrap(), None)
            .unwrap();
        engine
            .set_owner(None, id, Some(engine::ActorId::new(u64::from(file_owner))))
            .unwrap();
        engine
            .set_authorization(
                None,
                id,
                UnixAttrs {
                    mode: super::super::mode::FileMode::FILE_644,
                    gid: GroupId::new(0),
                }
                .to_authorization(),
            )
            .unwrap();
        let metadata = engine.metadata(None, id).unwrap();
        let parent_metadata = engine.metadata(None, parent).unwrap();
        let req = AuthorizationRequest {
            actor,
            operation,
            object: id,
            metadata: &metadata,
            parent: Some(engine::ParentReference {
                object: parent,
                metadata: &parent_metadata,
            }),
        };
        policy.authorize(&req)
    }

    #[test]
    fn root_can_do_anything() {
        let policy = policy();
        let actor = UserId::ROOT.actor_id();
        assert!(request(&policy, Some(actor), Operation::Delete).is_allowed());
        assert!(request(&policy, Some(actor), Operation::ChangeOwner).is_allowed());
    }

    #[test]
    fn owner_reads_own_file() {
        let policy = policy();
        let actor = UserId::new(501).actor_id();
        assert!(request(&policy, Some(actor), Operation::Read).is_allowed());
        assert!(request(&policy, Some(actor), Operation::Write).is_allowed());
    }

    #[test]
    fn no_actor_is_denied() {
        let policy = policy();
        assert!(!request(&policy, None, Operation::Read).is_allowed());
    }

    #[test]
    fn unknown_user_is_denied() {
        let policy = policy();
        let actor = UserId::new(999).actor_id();
        assert!(!request(&policy, Some(actor), Operation::Read).is_allowed());
    }

    #[test]
    fn delete_requires_write_and_execute_on_the_parent() {
        let policy = policy();
        let actor = UserId::new(501).actor_id();
        assert!(request_in(&policy, Some(actor), Operation::Delete, 0o777, 0, 501).is_allowed());
        assert!(request_in(&policy, Some(actor), Operation::Move, 0o777, 0, 501).is_allowed());
        assert!(request_in(&policy, Some(actor), Operation::Delete, 0o755, 501, 501).is_allowed());
        assert!(!request_in(&policy, Some(actor), Operation::Delete, 0o555, 0, 501).is_allowed());
        assert!(!request_in(&policy, Some(actor), Operation::Delete, 0o755, 502, 501).is_allowed());
    }

    #[test]
    fn sticky_directories_only_allow_the_owner_to_remove() {
        let policy = policy();
        let actor = UserId::new(501).actor_id();
        assert!(request_in(&policy, Some(actor), Operation::Delete, 0o1777, 0, 501).is_allowed());
        assert!(!request_in(&policy, Some(actor), Operation::Delete, 0o1777, 0, 502).is_allowed());
    }

    #[test]
    fn chmod_requires_ownership_but_not_parent_access() {
        let policy = policy();
        let actor = UserId::new(501).actor_id();
        assert!(request(&policy, Some(actor), Operation::ChangeMetadata).is_allowed());
        let other = UserId::new(502).actor_id();
        assert!(!request(&policy, Some(other), Operation::ChangeMetadata).is_allowed());
    }
}
