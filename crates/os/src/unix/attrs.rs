//! Unix security attributes of an object.
//!
//! The OS encodes the Unix permission model into the Engine's opaque
//! [`AuthorizationData`]: the mode as an octal string and the group id as a
//! decimal string. The owning user is *not* stored here — it is the Engine's
//! generic `owner` reference, with the user id used directly as the actor id
//! (see [`super::user::UserId::actor_id`]), so there is a single source of
//! truth for the owner.

use engine::{AuthorizationData, ObjectId};

use super::group::GroupId;
use super::mode::FileMode;
use crate::OsError;

/// The authorization-data key holding the octal permission mode.
pub const MODE_KEY: &str = "mode";

/// The authorization-data key holding the decimal group id.
pub const GROUP_KEY: &str = "gid";

/// The Unix security attributes of an object: its permission mode and group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnixAttrs {
    /// The permission mode.
    pub mode: FileMode,
    /// The owning group.
    pub gid: GroupId,
}

impl UnixAttrs {
    /// Encodes the attributes into engine authorization data.
    pub fn to_authorization(&self) -> AuthorizationData {
        let mut data = AuthorizationData::new();
        data.insert(MODE_KEY, self.mode.to_octal_string());
        data.insert(GROUP_KEY, self.gid.get().to_string());
        data
    }

    /// Builds [`engine::CreateOptions`] carrying these attributes and an owner.
    pub fn to_create_options(&self, owner: Option<engine::ActorId>) -> engine::CreateOptions {
        engine::CreateOptions {
            owner,
            authorization: self.to_authorization(),
        }
    }

    /// Decodes attributes from engine authorization data.
    ///
    /// Returns an error string describing the first malformed or missing
    /// field, so callers can propagate it as a denial reason.
    pub fn from_authorization(data: &AuthorizationData) -> Result<Self, String> {
        let mode = data
            .get(MODE_KEY)
            .ok_or_else(|| format!("missing `{MODE_KEY}`"))?;
        let mode =
            FileMode::from_octal(mode).map_err(|_| format!("bad `{MODE_KEY}` value `{mode}`"))?;
        let gid = data
            .get(GROUP_KEY)
            .ok_or_else(|| format!("missing `{GROUP_KEY}`"))?;
        let gid = gid
            .parse::<u32>()
            .map_err(|_| format!("bad `{GROUP_KEY}` value `{gid}`"))?;
        Ok(Self {
            mode,
            gid: GroupId::new(gid),
        })
    }

    /// Reads an object's attributes from the engine, as the root user.
    ///
    /// Used by OS operations that must inspect attributes without requiring
    /// read permission on the object itself (for example `chmod` on an
    /// otherwise unreadable file). Root is the engine actor that the Unix
    /// policy always allows.
    pub(crate) fn read_from(engine: &engine::Engine, object: ObjectId) -> Result<Self, OsError> {
        let metadata = engine.metadata(Some(super::user::UserId::ROOT.actor_id()), object)?;
        Self::from_authorization(metadata.authorization()).map_err(|reason| {
            if metadata.authorization().is_empty() {
                OsError::MissingUnixAttrs(object)
            } else {
                OsError::InvalidUnixAttrs(object, reason)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorization_round_trip() {
        let attrs = UnixAttrs {
            mode: FileMode::FILE_644,
            gid: GroupId::new(20),
        };
        let data = attrs.to_authorization();
        assert_eq!(UnixAttrs::from_authorization(&data), Ok(attrs));
    }

    #[test]
    fn empty_authorization_is_an_error() {
        assert!(UnixAttrs::from_authorization(&AuthorizationData::new()).is_err());
    }

    #[test]
    fn malformed_values_are_an_error() {
        let mut data = AuthorizationData::new();
        data.insert(MODE_KEY, "zzz");
        data.insert(GROUP_KEY, "20");
        assert!(UnixAttrs::from_authorization(&data).is_err());
    }
}
