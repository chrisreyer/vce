//! Windows file-share state, stored where a real IT professional looks
//! for it: the registry.
//!
//! `net share` is a thin view over the `Shares` registry key of the
//! LanmanServer service: one REG_MULTI_SZ value per share, named by the
//! share, carrying `Path=` and `Remark=` lines exactly as real Windows
//! stores them. `reg query` shows what `net share` reports.

use engine::ActorId;

use crate::OsError;
use crate::windows::registry::RegistryState;

/// The registry path of the share table, below the HKLM hive.
pub const SHARES_KEY: &str = "SYSTEM/CurrentControlSet/Services/LanmanServer/Shares";

/// The registry value type of each share.
const SHARE_VALUE_TYPE: &str = "REG_MULTI_SZ";

/// A view over the OS's share table in the registry.
pub struct ShareState<'a> {
    registry: RegistryState<'a>,
}

impl<'a> ShareState<'a> {
    /// Creates a view over an OS's registry.
    pub fn new(registry: RegistryState<'a>) -> Self {
        Self { registry }
    }

    /// The administrator actor the share table belongs to.
    fn admin() -> ActorId {
        engine::ActorId::new(u64::from(crate::windows::ADMINISTRATOR_RID))
    }

    /// Every share, as `(name, resource path, remark)`.
    pub fn entries(
        &self,
        _actor: Option<ActorId>,
    ) -> Result<Vec<(String, String, String)>, OsError> {
        let admin = Some(Self::admin());
        let Some(key) = self.registry.key(admin, "HKLM", SHARES_KEY)? else {
            return Ok(Vec::new());
        };
        let mut shares = Vec::new();
        for value in self.registry.values(Some(Self::admin()), key)? {
            let mut path = String::new();
            let mut remark = String::new();
            for line in value.data.lines() {
                if let Some(rest) = line.strip_prefix("Path=") {
                    path = rest.to_owned();
                } else if let Some(rest) = line.strip_prefix("Remark=") {
                    remark = rest.to_owned();
                }
            }
            shares.push((value.name, path, remark));
        }
        Ok(shares)
    }

    /// Adds or replaces a share.
    pub fn add(
        &self,
        _actor: Option<ActorId>,
        name: &str,
        path: &str,
        remark: &str,
    ) -> Result<(), OsError> {
        let admin = Some(Self::admin());
        let data = format!("Path={path}\nRemark={remark}\nType=0");
        self.registry
            .set_value(admin, "HKLM", SHARES_KEY, name, SHARE_VALUE_TYPE, &data)?;
        Ok(())
    }

    /// Removes a share; returns whether it existed.
    pub fn remove(&self, _actor: Option<ActorId>, name: &str) -> Result<bool, OsError> {
        let admin = Some(Self::admin());
        let Some(key) = self.registry.key(admin, "HKLM", SHARES_KEY)? else {
            return Ok(false);
        };
        self.registry.delete_value(admin, key, name)
    }
}
