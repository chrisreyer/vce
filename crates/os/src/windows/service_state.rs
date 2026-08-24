//! Windows service state, stored where a real IT professional looks for
//! it: the registry service database.
//!
//! Every service is a key under `HKLM\SYSTEM\CurrentControlSet\Services`
//! carrying the values real Windows keeps — `Start` (a REG_DWORD start
//! type), `DisplayName`, `ImagePath`, `ObjectName` — plus `State`, the
//! run state the SCM database tracks. `reg query`, `sc`, and
//! `Get-Service` all read and mutate the same facts.
//!
//! The state vocabulary is per-OS domain truth: `running`/`stopped`,
//! `auto`/`demand`/`disabled`, exactly as the real tools report it.

use engine::{ActorId, ObjectId};

use crate::OsError;
use crate::windows::registry::RegistryState;

/// The registry path of the service database, below the HKLM hive.
pub const SERVICES_KEY: &str = "SYSTEM/CurrentControlSet/Services";

/// The registry value holding the run state (`running`/`stopped`).
pub const STATE_VALUE: &str = "State";

/// The registry value holding the start type, as a REG_DWORD.
pub const START_VALUE: &str = "Start";

/// A view over the OS's service state, backed by the registry service
/// database.
pub struct ServiceState<'a> {
    registry: RegistryState<'a>,
}

impl<'a> ServiceState<'a> {
    /// Creates a view over an OS's registry.
    pub fn new(registry: RegistryState<'a>) -> Self {
        Self { registry }
    }

    /// The administrator actor the registry service database belongs to.
    fn admin() -> ActorId {
        engine::ActorId::new(u64::from(crate::windows::ADMINISTRATOR_RID))
    }

    /// Every service in the database, as `(name, key object)`.
    pub fn entries(&self, _actor: Option<ActorId>) -> Result<Vec<(String, ObjectId)>, OsError> {
        let admin = Some(Self::admin());
        let Some(services) = self.registry.key(admin, "HKLM", SERVICES_KEY)? else {
            return Ok(Vec::new());
        };
        let mut entries = Vec::new();
        for name in self.registry.subkeys(admin, services)? {
            let path = format!("{SERVICES_KEY}/{name}");
            if let Some(object) = self.registry.key(admin, "HKLM", &path)? {
                entries.push((name, object));
            }
        }
        Ok(entries)
    }

    /// Finds a service's registry key by name (case-insensitive, like the
    /// real tools).
    pub fn find(&self, _actor: Option<ActorId>, name: &str) -> Result<Option<ObjectId>, OsError> {
        let admin = Some(Self::admin());
        let Some(services) = self.registry.key(admin, "HKLM", SERVICES_KEY)? else {
            return Ok(None);
        };
        for subkey in self.registry.subkeys(admin, services)? {
            if subkey.eq_ignore_ascii_case(name) {
                let path = format!("{SERVICES_KEY}/{subkey}");
                return self.registry.key(admin, "HKLM", &path);
            }
        }
        Ok(None)
    }

    /// A service's run state (`running`/`stopped`), from its `State` value.
    pub fn state(&self, actor: Option<ActorId>, object: ObjectId) -> String {
        self.value(actor, object, STATE_VALUE)
    }

    /// Sets a service's run state.
    pub fn set_state(
        &self,
        actor: Option<ActorId>,
        object: ObjectId,
        state: &str,
    ) -> Result<(), OsError> {
        self.set_value(actor, object, STATE_VALUE, "REG_SZ", state)
    }

    /// A service's start type (`disabled`/`system`/`auto`/`demand`), from
    /// its `Start` REG_DWORD.
    pub fn start_type(&self, actor: Option<ActorId>, object: ObjectId) -> String {
        match self.value(actor, object, START_VALUE).trim().parse::<u32>() {
            Ok(0) => "disabled".to_owned(),
            Ok(1) => "system".to_owned(),
            Ok(2) => "auto".to_owned(),
            Ok(3) => "demand".to_owned(),
            _ => "auto".to_owned(),
        }
    }

    /// Sets a service's start type, as its `Start` REG_DWORD.
    pub fn set_start_type(
        &self,
        actor: Option<ActorId>,
        object: ObjectId,
        start_type: &str,
    ) -> Result<(), OsError> {
        let dword = match start_type {
            "disabled" => "0",
            "system" => "1",
            "auto" => "2",
            "demand" => "3",
            _ => return Err(OsError::InvalidPathArgument(start_type.to_owned())),
        };
        self.set_value(actor, object, START_VALUE, "REG_DWORD", dword)
    }

    /// A service's display name, from its `DisplayName` value.
    pub fn display_name(&self, actor: Option<ActorId>, object: ObjectId) -> String {
        self.value(actor, object, "DisplayName")
    }

    /// A service's binary path, from its `ImagePath` value.
    pub fn binary_path(&self, actor: Option<ActorId>, object: ObjectId) -> String {
        self.value(actor, object, "ImagePath")
    }

    /// The account a service runs as, from its `ObjectName` value.
    pub fn account(&self, actor: Option<ActorId>, object: ObjectId) -> String {
        self.value(actor, object, "ObjectName")
    }

    /// Reads one registry value of a service key.
    fn value(&self, _actor: Option<ActorId>, object: ObjectId, name: &str) -> String {
        self.registry
            .value(Some(Self::admin()), object, name)
            .ok()
            .flatten()
            .map(|value| value.data)
            .unwrap_or_default()
    }

    /// Writes one registry value of a service key.
    fn set_value(
        &self,
        _actor: Option<ActorId>,
        object: ObjectId,
        name: &str,
        value_type: &str,
        data: &str,
    ) -> Result<(), OsError> {
        self.registry
            .set_value_at(Some(Self::admin()), object, name, value_type, data)
    }
}
