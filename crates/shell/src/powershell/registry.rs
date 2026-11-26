//! The registry provider: `Get-ItemProperty`, `Set-ItemProperty`,
//! `New-ItemProperty`, `Remove-ItemProperty`, and registry paths in
//! `New-Item`, `Test-Path`, and `Remove-Item` (`HKLM:\...`,
//! `Registry::HKEY_LOCAL_MACHINE\...`).

#[allow(clippy::wildcard_imports)]
use super::*;

/// A registry key named by a PowerShell path.
pub(super) struct KeyPath {
    hive: String,
    /// The key below the hive, with `/` separators.
    path: String,
    /// `HKEY_LOCAL_MACHINE\Software\...`, as `PSPath` shows it.
    display: String,
}

/// The registry type a `-Type`/`-PropertyType` names.
fn value_type(kind: &str) -> Option<&'static str> {
    Some(match kind.to_ascii_lowercase().as_str() {
        "string" => "REG_SZ",
        "expandstring" => "REG_EXPAND_SZ",
        "dword" => "REG_DWORD",
        "qword" => "REG_QWORD",
        "multistring" => "REG_MULTI_SZ",
        "binary" => "REG_BINARY",
        _ => return None,
    })
}

impl PowerShell<'_> {
    /// Splits a registry path, or `None` for a filesystem path.
    pub(super) fn registry_path(path: &str) -> Option<KeyPath> {
        let (hive, rest) = match path
            .strip_prefix("Registry::")
            .or_else(|| path.strip_prefix("registry::"))
        {
            Some(rest) => rest.split_once('\\').unwrap_or((rest, "")),
            None => path.split_once(':')?,
        };
        if !os::windows::registry::RegistryState::is_hive(hive) {
            return None;
        }
        let rest = rest.trim_matches('\\');
        let display = os::windows::registry::RegistryState::hive_display(hive);
        Some(KeyPath {
            hive: hive.to_owned(),
            path: rest.replace('\\', "/"),
            display: if rest.is_empty() {
                display
            } else {
                format!("{display}\\{rest}")
            },
        })
    }

    pub(super) fn registry_error(
        &self,
        cmdlet: &str,
        error: impl std::fmt::Display,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let _ = stderr.write(format!("{cmdlet} : {error}\n").as_bytes());
        ExitStatus::FAILURE
    }

    /// The key's object, or the not-found error.
    pub(super) fn registry_key(
        &self,
        cmdlet: &str,
        target: &str,
        stderr: &mut dyn Output,
    ) -> Option<(KeyPath, engine::ObjectId)> {
        let registry = self.os.registry().ok()?;
        let found = Self::registry_path(target).and_then(|key| {
            let object = registry
                .key(Some(self.actor), &key.hive, &key.path)
                .ok()??;
            Some((key, object))
        });
        if found.is_none() {
            let shown =
                Self::registry_path(target).map_or_else(|| target.to_owned(), |key| key.display);
            let _ = stderr.write(
                format!("{cmdlet} : Cannot find path '{shown}' because it does not exist.\n")
                    .as_bytes(),
            );
        }
        found
    }

    /// `Get-ItemProperty` (`gp`): a key's values, or `-Name` one of them,
    /// with the provider's `PS*` properties, as a list.
    pub(super) fn builtin_get_itemproperty(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(argv, &["Path", "Name"], &[], stderr) else {
            return ExitStatus::FAILURE;
        };
        let target = bound.value("Path").unwrap_or_default();
        let Some((key, object)) = self.registry_key("Get-ItemProperty", &target, stderr) else {
            return ExitStatus::FAILURE;
        };
        let registry = match self.os.registry() {
            Ok(registry) => registry,
            Err(error) => return self.registry_error("Get-ItemProperty", error, stderr),
        };
        let mut values: Vec<(String, String)> = match registry.values(Some(self.actor), object) {
            Ok(values) => values
                .into_iter()
                .map(|value| (value.name, value.data))
                .collect(),
            Err(error) => return self.registry_error("Get-ItemProperty", error, stderr),
        };
        if let Some(name) = bound.value("Name") {
            values.retain(|(value, _)| value.eq_ignore_ascii_case(&name));
            if values.is_empty() {
                let _ = stderr.write(
                    format!(
                        "Get-ItemProperty : Property {name} does not exist at path {}.\n",
                        key.display
                    )
                    .as_bytes(),
                );
                return ExitStatus::FAILURE;
            }
        }
        let provider = "Microsoft.PowerShell.Core\\Registry";
        let (parent, child) = key
            .display
            .rsplit_once('\\')
            .unwrap_or(("", key.display.as_str()));
        values.extend([
            ("PSPath".to_owned(), format!("{provider}::{}", key.display)),
            ("PSParentPath".to_owned(), format!("{provider}::{parent}")),
            ("PSChildName".to_owned(), child.to_owned()),
            ("PSDrive".to_owned(), key.hive.to_ascii_uppercase()),
            ("PSProvider".to_owned(), provider.to_owned()),
        ]);
        let width = values.iter().map(|(name, _)| name.len()).max().unwrap_or(0);
        let mut text = String::from("\n");
        for (name, data) in values {
            text.push_str(&format!("{name:<width$} : {data}\n"));
        }
        text.push_str("\n\n");
        let _ = stdout.write(text.as_bytes());
        ExitStatus::SUCCESS
    }

    /// `Set-ItemProperty` (`sp`) and `New-ItemProperty`: a value keeps its
    /// existing type unless `-Type`/`-PropertyType` says otherwise; a new
    /// value defaults to `REG_SZ`. `New-ItemProperty` refuses an existing
    /// value without `-Force`, and shows what it created.
    pub(super) fn builtin_set_itemproperty(
        &self,
        argv: &[String],
        create: bool,
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let cmdlet = if create {
            "New-ItemProperty"
        } else {
            "Set-ItemProperty"
        };
        let Some(bound) = self.params(
            argv,
            &["Path", "Name", "Value", "Type", "PropertyType"],
            &["Force", "PassThru"],
            stderr,
        ) else {
            return ExitStatus::FAILURE;
        };
        let target = bound.value("Path").unwrap_or_default();
        let Some((key, object)) = self.registry_key(cmdlet, &target, stderr) else {
            return ExitStatus::FAILURE;
        };
        let (Some(name), Some(value)) = (bound.value("Name"), bound.value("Value")) else {
            let _ = stderr.write(format!("{cmdlet} : Cannot bind argument to parameter 'Name' because it is an empty string.\n").as_bytes());
            return ExitStatus::FAILURE;
        };
        let registry = match self.os.registry() {
            Ok(registry) => registry,
            Err(error) => return self.registry_error(cmdlet, error, stderr),
        };
        let existing = registry
            .value(Some(self.actor), object, &name)
            .ok()
            .flatten();
        if create && existing.is_some() && !bound.switch("Force") {
            let _ = stderr.write(format!("{cmdlet} : The property already exists.\n").as_bytes());
            return ExitStatus::FAILURE;
        }
        let requested = bound.value("Type").or_else(|| bound.value("PropertyType"));
        let kind = match requested.as_deref().map(value_type) {
            Some(Some(kind)) => kind.to_owned(),
            Some(None) => {
                let _ = stderr.write(
                    format!(
                        "{cmdlet} : Cannot convert value \"{}\" to type \"Microsoft.Win32.RegistryValueKind\".\n",
                        requested.unwrap_or_default()
                    )
                    .as_bytes(),
                );
                return ExitStatus::FAILURE;
            }
            None => existing.map_or_else(|| "REG_SZ".to_owned(), |value| value.value_type),
        };
        if let Err(error) =
            registry.set_value(Some(self.actor), &key.hive, &key.path, &name, &kind, &value)
        {
            return self.registry_error(cmdlet, error, stderr);
        }
        if create || bound.switch("PassThru") {
            let shown = [
                "Get-ItemProperty".to_owned(),
                target,
                "-Name".to_owned(),
                name,
            ];
            return self.builtin_get_itemproperty(&shown, stdout, stderr);
        }
        ExitStatus::SUCCESS
    }

    /// `Remove-ItemProperty` (`rp`).
    pub(super) fn builtin_remove_itemproperty(
        &self,
        argv: &[String],
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(argv, &["Path", "Name*"], &["Force"], stderr) else {
            return ExitStatus::FAILURE;
        };
        let target = bound.value("Path").unwrap_or_default();
        let Some((key, object)) = self.registry_key("Remove-ItemProperty", &target, stderr) else {
            return ExitStatus::FAILURE;
        };
        let registry = match self.os.registry() {
            Ok(registry) => registry,
            Err(error) => return self.registry_error("Remove-ItemProperty", error, stderr),
        };
        let mut status = ExitStatus::SUCCESS;
        for name in bound.values("Name") {
            match registry.delete_value(Some(self.actor), object, &name) {
                Ok(true) => {}
                Ok(false) => {
                    let _ = stderr.write(
                        format!(
                            "Remove-ItemProperty : Property {name} does not exist at path {}.\n",
                            key.display
                        )
                        .as_bytes(),
                    );
                    status = ExitStatus::FAILURE;
                }
                Err(error) => status = self.registry_error("Remove-ItemProperty", error, stderr),
            }
        }
        status
    }

    /// `New-Item` on a registry path: creates the key (and its parents).
    pub(super) fn new_registry_key(
        &self,
        key: &KeyPath,
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let registry = match self.os.registry() {
            Ok(registry) => registry,
            Err(error) => return self.registry_error("New-Item", error, stderr),
        };
        match registry.create_key(Some(self.actor), &key.hive, &key.path) {
            Ok(_) => {
                let (parent, child) = key
                    .display
                    .rsplit_once('\\')
                    .unwrap_or(("", key.display.as_str()));
                let _ = stdout.write(
                    format!("\n\n    Hive: {parent}\n\n\nName                           Property\n----                           --------\n{child}\n\n\n")
                        .as_bytes(),
                );
                ExitStatus::SUCCESS
            }
            Err(error) => self.registry_error("New-Item", error, stderr),
        }
    }

    /// Whether a registry key exists (`Test-Path`).
    pub(super) fn registry_key_exists(&self, key: &KeyPath) -> bool {
        self.os
            .registry()
            .ok()
            .and_then(|registry| {
                registry
                    .key(Some(self.actor), &key.hive, &key.path)
                    .ok()
                    .flatten()
            })
            .is_some()
    }

    /// `Remove-Item` on a registry path: deletes the key.
    pub(super) fn remove_registry_key(&self, key: &KeyPath, stderr: &mut dyn Output) -> ExitStatus {
        match self
            .os
            .registry()
            .and_then(|registry| registry.delete_key(Some(self.actor), &key.hive, &key.path))
        {
            Ok(true) => ExitStatus::SUCCESS,
            Ok(false) => {
                let _ = stderr.write(
                    format!(
                        "Remove-Item : Cannot find path '{}' because it does not exist.\n",
                        key.display
                    )
                    .as_bytes(),
                );
                ExitStatus::FAILURE
            }
            Err(error) => self.registry_error("Remove-Item", error, stderr),
        }
    }
}
