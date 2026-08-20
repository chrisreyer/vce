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
/// resolve an actor to a user and its groups. The rules, mirroring real
/// Unix as closely as the Engine's single-object authorization model allows:
///
/// - The root user (uid 0) is allowed everything.
/// - An actor that is not a known user is denied.
/// - Objects without valid Unix attributes are denied to non-root users.
/// - `Create` on a directory requires write + execute on it.
/// - `Read` requires the read bit; `Write` the write bit; `Copy` the read
///   bit of the source; `Execute` the execute bit.
/// - `Move`, `Delete`, and metadata changes require owning the object.
///   (Real Unix checks the parent directory for move/delete; the Engine only
///   exposes the object itself, so ownership is the conservative equivalent.
///   Sticky-directory behavior falls out of this for free.)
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

    /// The class of the actor relative to the target object.
    fn class(&self, request: &AuthorizationRequest<'_>, uid: UserId, gid: GroupId) -> AccessClass {
        if request.metadata.owner() == request.actor {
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
        let attrs = match UnixAttrs::from_authorization(request.metadata.authorization()) {
            Ok(attrs) => attrs,
            Err(reason) => return denied(&reason),
        };
        let class = self.class(request, uid, attrs.gid);

        // Operations that require ownership rather than a permission bit.
        match request.operation {
            Operation::Move | Operation::Delete | Operation::ChangeMetadata => {
                if request.metadata.owner() == request.actor {
                    return AuthorizationResult::Allowed;
                }
                return denied("ownership required");
            }
            Operation::ChangeOwner => return denied("only root may change ownership"),
            _ => {}
        }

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
                    mode: super::super::mode::FileMode::new(0o644),
                    gid: GroupId::new(20),
                }
                .to_authorization(),
            )
            .unwrap();
        let metadata = engine.metadata(None, id).unwrap();
        let req = AuthorizationRequest {
            actor,
            operation,
            object: id,
            metadata: &metadata,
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
}
