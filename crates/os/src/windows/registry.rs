//! The Windows registry.
//!
//! Registry state is Engine state like everything else — but like the real
//! machine, the registry *lives in the main filesystem tree*: the system
//! hives are the `C:\Windows\System32\Config` directory (`SYSTEM`,
//! `SOFTWARE`, `SAM`, `SECURITY`, `DEFAULT`), and each user's hive is
//! `C:\Users\<user>\NTUSER.DAT`. Keys are directories, values are files
//! (a value's `type` extension is its registry type, `REG_SZ`,
//! `REG_DWORD`, ...). `reg` and the registry-backed views (`secedit`,
//! `auditpol`, `net localgroup`, `sc`, `netsh advfirewall`) read and
//! mutate genuine files a player can inspect.
//!
//! Hive aliases resolve to their files: `HKLM\SYSTEM\...` is
//! `C:\Windows\System32\Config\SYSTEM\...`, `HKCU` is the signed-in
//! user's `NTUSER.DAT`, `HKCR` is `SOFTWARE\Classes`, and `HKCC` is the
//! current hardware profile.

use engine::{ActorId, Engine, Name, ObjectId, VirtualPath};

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

/// A view over the OS's registry state in its hive files.
///
/// `hkcu_root` is the main-tree path of the signed-in user's `NTUSER.DAT`
/// hive; the system hives resolve under `C:\Windows\System32\Config`.
pub struct RegistryState<'a> {
    engine: &'a Engine,
    hkcu_root: VirtualPath,
}

impl<'a> RegistryState<'a> {
    /// Creates a view over an OS's registry hive files.
    pub fn new(engine: &'a Engine, hkcu_root: VirtualPath) -> Self {
        Self { engine, hkcu_root }
    }

    /// The main-tree directory holding the system hives.
    fn system_hives_root() -> VirtualPath {
        "/Windows/System32/Config".parse().expect("valid path")
    }

    /// Resolves a hive alias to the main-tree root of its hive.
    fn hive_root(&self, hive: &str) -> Option<VirtualPath> {
        Some(match Self::hive_name(hive)? {
            "HKLM" => Self::system_hives_root(),
            "HKCU" => self.hkcu_root.clone(),
            "HKCR" => Self::system_hives_root().join(&Name::new("SOFTWARE").ok()?),
            "HKU" => self.hkcu_root.clone(),
            "HKCC" => Self::system_hives_root()
                .join(&Name::new("SYSTEM").ok()?)
                .join(&Name::new("CurrentControlSet").ok()?),
            _ => return None,
        })
    }

    /// The engine path of a hive (the `HKEY_LOCAL_MACHINE` display form).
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

    /// Resolves a hive alias to its canonical name.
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

    /// The engine path of a key below a hive.
    fn key_path(&self, hive: &str, path: &str) -> Option<VirtualPath> {
        let mut current = self.hive_root(hive)?;
        for component in path.split('/').filter(|part| !part.is_empty()) {
            current = current.join(&Name::new(component).ok()?);
        }
        Some(current)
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
        let Some(path) = self.key_path(hive, path) else {
            return Ok(None);
        };
        Ok(self.engine.lookup(actor, &path).ok())
    }

    /// Creates a key (and any missing ancestors, including the hive root
    /// itself) below a hive.
    pub fn create_key(
        &self,
        actor: Option<ActorId>,
        hive: &str,
        path: &str,
    ) -> Result<ObjectId, OsError> {
        let Some(root) = self.hive_root(hive) else {
            return Err(OsError::InvalidPathArgument(hive.to_owned()));
        };
        // Walk the whole chain from the filesystem root, creating any
        // missing directory: the hive files may not exist yet (registry
        // seeding runs before the boot layout materializes).
        let mut current_path = VirtualPath::root();
        let mut current = self.engine.root();
        let segments: Vec<String> = root
            .segments()
            .iter()
            .cloned()
            .chain(
                path.split('/')
                    .filter(|part| !part.is_empty())
                    .map(str::to_owned),
            )
            .collect();
        for segment in segments {
            let name = Name::new(&segment)
                .map_err(|_| OsError::InvalidPathArgument(segment.to_owned()))?;
            current_path = current_path.join(&name);
            current = match self.engine.lookup(actor, &current_path) {
                Ok(object) => object,
                Err(_) => self.engine.create_directory(actor, current, name)?,
            };
        }
        Ok(current)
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
                        engine::MetadataValue::String(text) => Some(text.clone()),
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
                        engine::MetadataValue::String(text) => Some(text.clone()),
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
            let patch = engine::MetadataPatch {
                extensions: [(
                    TYPE_KEY.to_owned(),
                    Some(engine::MetadataValue::String(value_type.to_owned())),
                )]
                .into(),
                ..engine::MetadataPatch::default()
            };
            self.engine.update_metadata(actor, object, &patch)?;
        } else {
            self.engine.write(actor, object, data.as_bytes().to_vec())?;
            let patch = engine::MetadataPatch {
                extensions: [(
                    TYPE_KEY.to_owned(),
                    Some(engine::MetadataValue::String(value_type.to_owned())),
                )]
                .into(),
                ..engine::MetadataPatch::default()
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
        self.engine.delete(actor, key)?;
        Ok(true)
    }
}
