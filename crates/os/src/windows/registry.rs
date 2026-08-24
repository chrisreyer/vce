//! The Windows registry.
//!
//! Registry state is Engine state like everything else: a detached
//! `registry` namespace whose directories are keys and whose files are
//! values. A value's file content is its data; its `type` extension is the
//! value type (`REG_SZ`, `REG_DWORD`, ...). The root has one child per
//! hive, so `reg` and the PowerShell registry cmdlets observe and mutate
//! genuine state.

use engine::{ActorId, Engine, MetadataPatch, MetadataValue, Name, ObjectId};

use crate::OsError;

/// The metadata extension key holding a value's type.
pub const TYPE_KEY: &str = "type";

/// A registry value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryValue {
    /// The value name.
    pub name: String,
    /// The value type (`REG_SZ`, `REG_DWORD`, ...).
    pub value_type: String,
    /// The value data, as text.
    pub data: String,
}

/// A view over the OS's registry state.
pub struct RegistryState<'a> {
    engine: &'a Engine,
    namespace: ObjectId,
}

impl<'a> RegistryState<'a> {
    /// Creates a view over the registry namespace.
    pub fn new(engine: &'a Engine, namespace: ObjectId) -> Self {
        Self { engine, namespace }
    }

    /// Resolves a hive alias to its namespace child name.
    fn hive_name(hive: &str) -> Option<&'static str> {
        Some(match hive.to_ascii_uppercase().as_str() {
            "HKLM" | "HKEY_LOCAL_MACHINE" => "HKLM",
            "HKCU" | "HKEY_CURRENT_USER" => "HKCU",
            "HKCR" | "HKEY_CLASSES_ROOT" => "HKCR",
            "HKU" | "HKEY_USERS" => "HKU",
            "HKCC" | "HKEY_CURRENT_CONFIG" => "HKCC",
            _ => return None,
        })
    }

    /// The engine name of a hive (the `HKEY_LOCAL_MACHINE` display form).
    pub fn hive_display(hive: &str) -> String {
        let canonical = Self::hive_name(hive).unwrap_or("HKLM");
        match canonical {
            "HKLM" => "HKEY_LOCAL_MACHINE".to_owned(),
            "HKCU" => "HKEY_CURRENT_USER".to_owned(),
            "HKCR" => "HKEY_CLASSES_ROOT".to_owned(),
            "HKU" => "HKEY_USERS".to_owned(),
            _ => "HKEY_CURRENT_CONFIG".to_owned(),
        }
    }

    /// Whether the text is a known hive name or alias.
    pub fn is_hive(hive: &str) -> bool {
        Self::hive_name(hive).is_some()
    }

    /// Walks a key path below a hive, returning the key object if it exists.
    ///
    /// `path` uses `/` separators (`SOFTWARE/Microsoft/Windows`).
    pub fn key(
        &self,
        actor: Option<ActorId>,
        hive: &str,
        path: &str,
    ) -> Result<Option<ObjectId>, OsError> {
        let Some(hive) = Self::hive_name(hive) else {
            return Ok(None);
        };
        let mut object = self.namespace;
        if let Some(child) = self.child(actor, object, hive)? {
            object = child;
        } else {
            return Ok(None);
        }
        for component in path.split('/').filter(|part| !part.is_empty()) {
            let Some(child) = self.child(actor, object, component)? else {
                return Ok(None);
            };
            object = child;
        }
        Ok(Some(object))
    }

    /// Creates a key (and any missing ancestors) below a hive.
    pub fn create_key(
        &self,
        actor: Option<ActorId>,
        hive: &str,
        path: &str,
    ) -> Result<ObjectId, OsError> {
        let Some(hive) = Self::hive_name(hive) else {
            return Err(OsError::InvalidPathArgument(hive.to_owned()));
        };
        let mut object = self.namespace;
        for component in
            std::iter::once(hive).chain(path.split('/').filter(|part| !part.is_empty()))
        {
            object = match self.child(actor, object, component)? {
                Some(child) => child,
                None => self.engine.create_directory(
                    actor,
                    object,
                    Name::new(component)
                        .map_err(|_| OsError::InvalidPathArgument(component.to_owned()))?,
                )?,
            };
        }
        Ok(object)
    }

    /// The child object of a directory by name.
    fn child(
        &self,
        actor: Option<ActorId>,
        directory: ObjectId,
        name: &str,
    ) -> Result<Option<ObjectId>, OsError> {
        for (entry, object) in self.engine.list(actor, directory)? {
            if entry.as_str() == name {
                return Ok(Some(object));
            }
        }
        Ok(None)
    }

    /// Returns a value of a key, if it exists.
    pub fn value(
        &self,
        actor: Option<ActorId>,
        key: ObjectId,
        name: &str,
    ) -> Result<Option<RegistryValue>, OsError> {
        for (entry, object) in self.engine.list(actor, key)? {
            if entry.as_str() == name {
                let metadata = self.engine.metadata(actor, object)?;
                let value_type = metadata
                    .extension(TYPE_KEY)
                    .and_then(|value| match value {
                        MetadataValue::String(text) => Some(text.clone()),
                        _ => None,
                    })
                    .unwrap_or_else(|| "REG_SZ".to_owned());
                let data = self
                    .engine
                    .read(actor, object)
                    .ok()
                    .flatten()
                    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                    .unwrap_or_default();
                return Ok(Some(RegistryValue {
                    name: name.to_owned(),
                    value_type,
                    data,
                }));
            }
        }
        Ok(None)
    }

    /// All values of a key.
    pub fn values(
        &self,
        actor: Option<ActorId>,
        key: ObjectId,
    ) -> Result<Vec<RegistryValue>, OsError> {
        let mut values = Vec::new();
        for (entry, object) in self.engine.list(actor, key)? {
            if self.engine.read(actor, object).ok().flatten().is_some() {
                let metadata = self.engine.metadata(actor, object)?;
                let value_type = metadata
                    .extension(TYPE_KEY)
                    .and_then(|value| match value {
                        MetadataValue::String(text) => Some(text.clone()),
                        _ => None,
                    })
                    .unwrap_or_else(|| "REG_SZ".to_owned());
                let data = self
                    .engine
                    .read(actor, object)
                    .ok()
                    .flatten()
                    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                    .unwrap_or_default();
                values.push(RegistryValue {
                    name: entry.as_str().to_owned(),
                    value_type,
                    data,
                });
            }
        }
        Ok(values)
    }

    /// The direct subkey names of a key.
    pub fn subkeys(&self, actor: Option<ActorId>, key: ObjectId) -> Result<Vec<String>, OsError> {
        let mut subkeys = Vec::new();
        for (entry, object) in self.engine.list(actor, key)? {
            if self.engine.list(actor, object).is_ok() {
                subkeys.push(entry.as_str().to_owned());
            }
        }
        Ok(subkeys)
    }

    /// Sets a value, creating the key chain and the value if needed.
    pub fn set_value(
        &self,
        actor: Option<ActorId>,
        hive: &str,
        path: &str,
        name: &str,
        value_type: &str,
        data: &str,
    ) -> Result<(), OsError> {
        let key = self.create_key(actor, hive, path)?;
        self.set_value_at(actor, key, name, value_type, data)
    }

    /// Sets a value on an existing key object, creating the value if
    /// needed.
    pub fn set_value_at(
        &self,
        actor: Option<ActorId>,
        key: ObjectId,
        name: &str,
        value_type: &str,
        data: &str,
    ) -> Result<(), OsError> {
        let existing = self.child(actor, key, name)?;
        let object = match existing {
            Some(object) => object,
            None => self.engine.create_file(
                actor,
                key,
                Name::new(name).map_err(|_| OsError::InvalidPathArgument(name.to_owned()))?,
                Some(data.as_bytes().to_vec()),
            )?,
        };
        if existing.is_none() {
            let patch = MetadataPatch {
                extensions: [(
                    TYPE_KEY.to_owned(),
                    Some(MetadataValue::String(value_type.to_owned())),
                )]
                .into(),
                ..MetadataPatch::default()
            };
            self.engine.update_metadata(actor, object, &patch)?;
        } else {
            self.engine.write(actor, object, data.as_bytes().to_vec())?;
            let patch = MetadataPatch {
                extensions: [(
                    TYPE_KEY.to_owned(),
                    Some(MetadataValue::String(value_type.to_owned())),
                )]
                .into(),
                ..MetadataPatch::default()
            };
            self.engine.update_metadata(actor, object, &patch)?;
        }
        Ok(())
    }

    /// Deletes a value from a key; returns whether it existed.
    pub fn delete_value(
        &self,
        actor: Option<ActorId>,
        key: ObjectId,
        name: &str,
    ) -> Result<bool, OsError> {
        let Some(object) = self.child(actor, key, name)? else {
            return Ok(false);
        };
        if self.engine.list(actor, object).is_ok() {
            return Ok(false);
        }
        self.engine.delete(actor, object)?;
        Ok(true)
    }

    /// Deletes a key (and everything below it); returns whether it existed.
    pub fn delete_key(
        &self,
        actor: Option<ActorId>,
        hive: &str,
        path: &str,
    ) -> Result<bool, OsError> {
        if path.split('/').all(|part| part.is_empty()) {
            return Ok(false);
        }
        let Some(key) = self.key(actor, hive, path)? else {
            return Ok(false);
        };
        let parent = self.key(actor, hive, parent_of(path))?;
        self.engine.delete(actor, key)?;
        let _ = parent;
        Ok(true)
    }
}

/// The parent of a `/`-separated key path (empty for a top-level key).
fn parent_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(index) => &path[..index],
        None => "",
    }
}
