//! Service and unit state as Engine state (spec §46).
//!
//! Windows services and Linux systemd units are the same underlying
//! relation: a named unit in the OS's `services` detached namespace whose
//! *content* is its run state, with its start type and description as
//! metadata extensions. This module is the single description of that
//! schema, so `sc`, `systemctl`, and `Get-Service` observe and mutate the
//! same shape instead of each restating it.
//!
//! The state vocabulary is per-OS domain truth and lives with each flavor
//! (Windows: `running`/`stopped`, `auto`/`demand`/`disabled`; Linux:
//! `active`/`inactive`, `enabled`/`disabled`), exactly as the real tools
//! report it.

use engine::{ActorId, Engine, MetadataPatch, MetadataValue, ObjectId};

use crate::OsError;

/// The metadata extension key holding a unit's start type.
pub const START_TYPE_KEY: &str = "start_type";

/// The metadata extension key holding a unit's human description.
pub const DESCRIPTION_KEY: &str = "description";

/// A view over an OS's service state.
///
/// The handle borrows the OS's engine and `services` namespace; the state
/// itself lives in Engine objects.
pub struct ServiceState<'a> {
    engine: &'a Engine,
    namespace: ObjectId,
}

impl<'a> ServiceState<'a> {
    /// Creates a view over a `services` namespace.
    pub fn new(engine: &'a Engine, namespace: ObjectId) -> Self {
        Self { engine, namespace }
    }

    /// Every unit in the namespace, as `(name, object)`.
    pub fn entries(&self, actor: Option<ActorId>) -> Result<Vec<(String, ObjectId)>, OsError> {
        Ok(self
            .engine
            .list(actor, self.namespace)?
            .into_iter()
            .map(|(name, object)| (name.as_str().to_owned(), object))
            .collect())
    }

    /// Finds a unit by name (case-insensitive, like the real tools).
    pub fn find(&self, actor: Option<ActorId>, name: &str) -> Result<Option<ObjectId>, OsError> {
        for (entry, object) in self.engine.list(actor, self.namespace)? {
            if entry.as_str().eq_ignore_ascii_case(name) {
                return Ok(Some(object));
            }
        }
        Ok(None)
    }

    /// A unit's run state: the content of its state object.
    pub fn state(&self, actor: Option<ActorId>, object: ObjectId) -> String {
        self.engine
            .read(actor, object)
            .ok()
            .flatten()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_default()
    }

    /// Sets a unit's run state.
    pub fn set_state(
        &self,
        actor: Option<ActorId>,
        object: ObjectId,
        state: &str,
    ) -> Result<(), OsError> {
        self.engine
            .write(actor, object, state.as_bytes().to_vec())?;
        Ok(())
    }

    /// A unit's start type, from its metadata.
    pub fn start_type(&self, actor: Option<ActorId>, object: ObjectId) -> String {
        self.extension(actor, object, START_TYPE_KEY)
    }

    /// Sets a unit's start type.
    pub fn set_start_type(
        &self,
        actor: Option<ActorId>,
        object: ObjectId,
        start_type: &str,
    ) -> Result<(), OsError> {
        self.patch_extension(actor, object, START_TYPE_KEY, start_type)
    }

    /// A unit's description, from its metadata.
    pub fn description(&self, actor: Option<ActorId>, object: ObjectId) -> String {
        self.extension(actor, object, DESCRIPTION_KEY)
    }

    /// Reads a metadata extension of a unit.
    fn extension(&self, actor: Option<ActorId>, object: ObjectId, key: &str) -> String {
        self.engine
            .metadata(actor, object)
            .ok()
            .and_then(|metadata| {
                metadata
                    .extension(key)
                    .cloned()
                    .and_then(|value| match value {
                        MetadataValue::String(text) => Some(text),
                        _ => None,
                    })
            })
            .unwrap_or_default()
    }

    /// Writes a metadata extension of a unit.
    fn patch_extension(
        &self,
        actor: Option<ActorId>,
        object: ObjectId,
        key: &str,
        value: &str,
    ) -> Result<(), OsError> {
        let patch = MetadataPatch {
            extensions: [(
                key.to_owned(),
                Some(MetadataValue::String(value.to_owned())),
            )]
            .into(),
            ..MetadataPatch::default()
        };
        self.engine.update_metadata(actor, object, &patch)?;
        Ok(())
    }
}
