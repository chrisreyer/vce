//! The `defaults` command: reads and writes the user preference plists.
//!
//! Preference state is plist files — `~/Library/Preferences/<domain>.plist`
//! for user domains and `<path>.plist` for explicit paths (system
//! preferences like `/Library/Preferences/com.apple.alf.plist` live on
//! the machine like any other file). `defaults` is the command over them:
//! the file a player can `cat` is the truth the command reports.

use crate::OsError;
use crate::macos::plist::{self, PlistValue};
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The `defaults` command.
pub struct Defaults;

impl Command for Defaults {
    fn name(&self) -> &'static str {
        "defaults"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let Some(operation) = context.argv.get(1).map(String::as_str) else {
            let _ = context
                .stderr
                .write(b"defaults: illegal argument (use 'read', 'write', or 'delete')\n");
            return Ok(ExitStatus::FAILURE);
        };
        match operation {
            "read" => self.read(context),
            "write" => self.write(context),
            "delete" => self.delete(context),
            _ => {
                let _ = context
                    .stderr
                    .write(b"defaults: illegal argument (use 'read', 'write', or 'delete')\n");
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}

impl Defaults {
    /// Resolves a domain to its plist path: a leading `/` is a path;
    /// a bare name is a domain in the user's preference directory.
    fn domain_path(&self, context: &CommandContext<'_, '_, '_, '_>, domain: &str) -> String {
        if domain == "-g" {
            let home = context.environment.get("HOME").unwrap_or("/Users/user");
            return format!("{home}/Library/Preferences/.GlobalPreferences.plist");
        }
        // `defaults` names a plist by path without its extension.
        if domain.starts_with('/') {
            return if domain.ends_with(".plist") {
                domain.to_owned()
            } else {
                format!("{domain}.plist")
            };
        }
        let home = context.environment.get("HOME").unwrap_or("/Users/user");
        format!("{home}/Library/Preferences/{domain}.plist")
    }

    /// `defaults read [domain [key]]`.
    fn read(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let Some(domain) = context.argv.get(2) else {
            let _ = context.stderr.write(b"defaults: no domain specified\n");
            return Ok(ExitStatus::FAILURE);
        };
        let path = self.domain_path(context, domain);
        let dict = self.read_dict(context, &path);
        let Some(dict) = dict else {
            let _ = context
                .stderr
                .write(format!("defaults: domain {domain} does not exist\n").as_bytes());
            return Ok(ExitStatus::FAILURE);
        };
        if let Some(key) = context.argv.get(3) {
            let Some(value) = dict.get(key) else {
                let _ = context.stderr.write(
                    format!("defaults: key {key} does not exist in domain {domain}\n").as_bytes(),
                );
                return Ok(ExitStatus::FAILURE);
            };
            let _ = context
                .stdout
                .write(format!("{}\n", display_single(value)).as_bytes());
        } else {
            // The domain as an old-style property list.
            let mut text = String::from("{\n");
            for (key, value) in &dict {
                text.push_str(&format!("    {} = {};\n", quoted(key), display(value)));
            }
            text.push_str("}\n");
            let _ = context.stdout.write(text.as_bytes());
        }
        Ok(ExitStatus::SUCCESS)
    }

    /// `defaults write <domain> <key> [type] <value>`.
    fn write(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let Some(domain) = context.argv.get(2) else {
            let _ = context.stderr.write(b"defaults: no domain specified\n");
            return Ok(ExitStatus::FAILURE);
        };
        let Some(key) = context.argv.get(3) else {
            let _ = context.stderr.write(b"defaults: no key specified\n");
            return Ok(ExitStatus::FAILURE);
        };
        let args: Vec<String> = context.argv.iter().skip(4).cloned().collect();
        let (typed, rest) = match args.first().map(String::as_str) {
            Some("-string") => {
                let value = args.get(1).cloned().unwrap_or_default();
                (PlistValue::String(value), 2)
            }
            Some("-int") => {
                let value = args.get(1).cloned().unwrap_or_default();
                (PlistValue::Integer(value.parse::<i64>().unwrap_or(0)), 2)
            }
            Some("-bool") => {
                let value = args.get(1).cloned().unwrap_or_default();
                (
                    PlistValue::Boolean(matches!(value.as_str(), "YES" | "true" | "1")),
                    2,
                )
            }
            _ => (
                PlistValue::String(args.first().cloned().unwrap_or_default()),
                1,
            ),
        };
        let _ = rest;
        let path = self.domain_path(context, domain);
        let mut dict = self.read_dict(context, &path).unwrap_or_default();
        dict.insert(key.clone(), typed);
        if let Err(error) = self.write_dict(context, &path, &dict) {
            let _ = context
                .stderr
                .write(format!("defaults: could not write {path}: {error}\n").as_bytes());
            return Ok(ExitStatus::FAILURE);
        }
        Ok(ExitStatus::SUCCESS)
    }

    /// `defaults delete <domain> [key]`.
    fn delete(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let Some(domain) = context.argv.get(2) else {
            let _ = context.stderr.write(b"defaults: no domain specified\n");
            return Ok(ExitStatus::FAILURE);
        };
        let path = self.domain_path(context, domain);
        let Some(mut dict) = self.read_dict(context, &path) else {
            let _ = context
                .stderr
                .write(format!("defaults: domain {domain} does not exist\n").as_bytes());
            return Ok(ExitStatus::FAILURE);
        };
        if let Some(key) = context.argv.get(3) {
            if dict.remove(key).is_none() {
                let _ = context.stderr.write(
                    format!("defaults: key {key} does not exist in domain {domain}\n").as_bytes(),
                );
                return Ok(ExitStatus::FAILURE);
            }
            if let Err(error) = self.write_dict(context, &path, &dict) {
                let _ = context
                    .stderr
                    .write(format!("defaults: could not write {path}: {error}\n").as_bytes());
                return Ok(ExitStatus::FAILURE);
            }
        } else {
            let _ = self.delete_file(context, &path);
        }
        Ok(ExitStatus::SUCCESS)
    }

    /// Reads a plist file from the virtual filesystem.
    fn read_dict(
        &self,
        context: &CommandContext<'_, '_, '_, '_>,
        path_str: &str,
    ) -> Option<plist::PlistDict> {
        let path: engine::VirtualPath = path_str.parse().ok()?;
        let actor = Some(context.credentials.actor());
        let object = context.os.engine().lookup(actor, &path).ok()?;
        let bytes = context.os.engine().read(actor, object).ok().flatten()?;
        plist::parse(&String::from_utf8_lossy(&bytes))
    }

    /// Writes a plist file to the virtual filesystem, creating it if
    /// needed.
    fn write_dict(
        &self,
        context: &CommandContext<'_, '_, '_, '_>,
        path_str: &str,
        dict: &plist::PlistDict,
    ) -> Result<(), OsError> {
        let actor = Some(context.credentials.actor());
        let path: engine::VirtualPath = path_str.parse().map_err(OsError::from)?;
        let content = plist::render(dict).into_bytes();
        if let Ok(object) = context.os.engine().lookup(actor, &path) {
            context.os.engine().write(actor, object, content)?;
            return Ok(());
        }
        let parent_path = path.parent().expect("path has parent").clone();
        let parent = context.os.engine().lookup(actor, &parent_path)?;
        let name = engine::Name::new(path.name().expect("path has name"))?;
        // The file is created with the OS's ownership and mode semantics,
        // owned by the writing user like any preference file they create.
        context.os.create_file(
            context.credentials,
            parent,
            name,
            Some(content),
            crate::unix::mode::FileMode::FILE_644,
        )?;
        Ok(())
    }

    /// Deletes a plist file from the virtual filesystem.
    fn delete_file(
        &self,
        context: &CommandContext<'_, '_, '_, '_>,
        path_str: &str,
    ) -> Result<(), OsError> {
        let actor = Some(context.credentials.actor());
        let path: engine::VirtualPath = path_str.parse().map_err(OsError::from)?;
        if let Ok(object) = context.os.engine().lookup(actor, &path) {
            context.os.engine().delete(actor, object)?;
        }
        Ok(())
    }
}

/// The display form of a plist value (`defaults read` output).
fn display(value: &PlistValue) -> String {
    match value {
        PlistValue::String(text) => quoted(text),
        PlistValue::Integer(number) => number.to_string(),
        PlistValue::Boolean(value) => u8::from(*value).to_string(),
    }
}

/// An old-style plist string: bare when it is only safe characters,
/// otherwise quoted with `"` and `\\` escaped.
fn quoted(text: &str) -> String {
    let bare = !text.is_empty()
        && text
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "_$+/:.-".contains(ch));
    if bare {
        text.to_owned()
    } else {
        format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

/// The value-only form printed by `defaults read <domain> <key>`.
fn display_single(value: &PlistValue) -> String {
    match value {
        PlistValue::String(text) => text.clone(),
        PlistValue::Integer(number) => number.to_string(),
        PlistValue::Boolean(value) => u8::from(*value).to_string(),
    }
}
