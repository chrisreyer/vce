//! Windows service state, stored where a real IT professional looks for
//! it: the registry service database.
//!
//! Every service is a key under `HKLM\SYSTEM\CurrentControlSet\Services`
//! carrying the values real Windows keeps — `Start` (a REG_DWORD start
//! type), `DisplayName`, `ImagePath`, `ObjectName` — plus `State`, the
//! run state the SCM database tracks. `sc`, `Get-Service`, and `reg query`
//! read and mutate the same facts.
//!
//! The state vocabulary is per-OS domain truth: `running`/`stopped`,
//! `auto`/`demand`/`disabled`, exactly as the real tools report it.

use engine::ObjectId;

use crate::OsError;
use crate::windows::Windows;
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

    /// Every service in the database, as `(name, key object)`.
    pub fn entries(&self) -> Result<Vec<(String, ObjectId)>, OsError> {
        let admin = Some(Windows::admin_actor());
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
    pub fn find(&self, name: &str) -> Result<Option<ObjectId>, OsError> {
        let admin = Some(Windows::admin_actor());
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
    pub fn state(&self, object: ObjectId) -> String {
        self.value(object, STATE_VALUE)
    }

    /// Sets a service's run state.
    pub fn set_state(&self, object: ObjectId, state: &str) -> Result<(), OsError> {
        self.set_value(object, STATE_VALUE, "REG_SZ", state)
    }

    /// A service's start type (`boot`/`system`/`auto`/`demand`/`disabled`),
    /// from its `Start` REG_DWORD.
    pub fn start_type(&self, object: ObjectId) -> String {
        match self.value(object, START_VALUE).trim().parse::<u32>() {
            Ok(0) => "boot",
            Ok(1) => "system",
            Ok(3) => "demand",
            Ok(4) => "disabled",
            _ => "auto",
        }
        .to_owned()
    }

    /// Sets a service's start type, as its `Start` REG_DWORD.
    pub fn set_start_type(&self, object: ObjectId, start_type: &str) -> Result<(), OsError> {
        let dword = start_dword(start_type)
            .ok_or_else(|| OsError::InvalidPathArgument(start_type.to_owned()))?;
        self.set_value(object, START_VALUE, "REG_DWORD", dword)
    }

    /// A service's display name, from its `DisplayName` value.
    pub fn display_name(&self, object: ObjectId) -> String {
        self.value(object, "DisplayName")
    }

    /// A service's binary path, from its `ImagePath` value.
    pub fn binary_path(&self, object: ObjectId) -> String {
        self.value(object, "ImagePath")
    }

    /// The account a service runs as, from its `ObjectName` value.
    pub fn account(&self, object: ObjectId) -> String {
        self.value(object, "ObjectName")
    }

    /// Reads one registry value of a service key.
    fn value(&self, object: ObjectId, name: &str) -> String {
        self.registry
            .value(Some(Windows::admin_actor()), object, name)
            .ok()
            .flatten()
            .map(|value| value.data)
            .unwrap_or_default()
    }

    /// Writes one registry value of a service key.
    fn set_value(
        &self,
        object: ObjectId,
        name: &str,
        value_type: &str,
        data: &str,
    ) -> Result<(), OsError> {
        self.registry
            .set_value_at(Some(Windows::admin_actor()), object, name, value_type, data)
    }
}

/// The `Start` REG_DWORD of a start type, as the Service Control Manager
/// stores it.
pub(crate) fn start_dword(start_type: &str) -> Option<&'static str> {
    Some(match start_type {
        "boot" => "0",
        "system" => "1",
        "auto" => "2",
        "demand" => "3",
        "disabled" => "4",
        _ => return None,
    })
}
