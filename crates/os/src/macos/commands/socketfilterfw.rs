//! The `socketfilterfw` command: the macOS application firewall.
//!
//! The firewall's state is the `com.apple.alf` preference plist in
//! `/Library/Preferences` — `globalstate` is the on/off switch. There is
//! no separate firewall object: `socketfilterfw --getglobalstate` reads
//! the plist, `--setglobalstate` rewrites it, and a player can read the
//! same truth with `defaults read /Library/Preferences/com.apple.alf
//! globalstate` or `cat` of the file. A fresh install ships with the
//! firewall off.

use crate::OsError;
use crate::macos::plist::PlistValue;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The plist that carries the firewall state.
const FIREWALL_PLIST: &str = "/Library/Preferences/com.apple.alf.plist";

/// The plist key holding the on/off switch (`1` on, `0` off).
const GLOBAL_STATE_KEY: &str = "globalstate";

/// The `socketfilterfw` command.
pub struct Socketfilterfw;

impl Command for Socketfilterfw {
    fn name(&self) -> &'static str {
        "socketfilterfw"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let Some(flag) = context.argv.get(1).map(String::as_str) else {
            let _ = context
                .stderr
                .write(b"socketfilterfw: usage: --getglobalstate | --setglobalstate on|off\n");
            return Ok(ExitStatus::FAILURE);
        };
        match flag {
            "--getglobalstate" => {
                let enabled = self.is_enabled(context);
                let _ = context.stdout.write(
                    format!(
                        "Firewall is {} (State = {})\n",
                        if enabled { "enabled." } else { "disabled." },
                        u8::from(enabled)
                    )
                    .as_bytes(),
                );
                Ok(ExitStatus::SUCCESS)
            }
            "--setglobalstate" => {
                let Some(value) = context.argv.get(2).map(String::as_str) else {
                    let _ = context
                        .stderr
                        .write(b"socketfilterfw: missing state (on or off)\n");
                    return Ok(ExitStatus::FAILURE);
                };
                let enabled = match value {
                    "on" => true,
                    "off" => false,
                    _ => {
                        let _ = context
                            .stderr
                            .write(b"socketfilterfw: invalid state (on or off)\n");
                        return Ok(ExitStatus::FAILURE);
                    }
                };
                self.set_enabled(context, enabled)?;
                Ok(ExitStatus::SUCCESS)
            }
            _ => {
                let _ = context
                    .stderr
                    .write(b"socketfilterfw: usage: --getglobalstate | --setglobalstate on|off\n");
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}

impl Socketfilterfw {
    /// Reads the firewall switch from its plist.
    fn is_enabled(&self, context: &CommandContext<'_, '_, '_, '_>) -> bool {
        self.read_state(context).is_some_and(|value| value == 1)
    }

    /// Rewrites the firewall switch in its plist.
    fn set_enabled(
        &self,
        context: &mut CommandContext<'_, '_, '_, '_>,
        enabled: bool,
    ) -> Result<(), OsError> {
        let actor = Some(context.credentials.actor());
        let path: engine::VirtualPath = FIREWALL_PLIST.parse().map_err(OsError::from)?;
        let mut dict = self.read_dict(context).unwrap_or_default();
        dict.insert(
            GLOBAL_STATE_KEY.to_owned(),
            PlistValue::Integer(i64::from(enabled)),
        );
        let content = crate::macos::plist::render(&dict).into_bytes();
        if let Ok(object) = context.os.engine().lookup(actor, &path) {
            context.os.engine().write(actor, object, content)?;
            return Ok(());
        }
        let parent_path = path.parent().expect("path has parent").clone();
        let parent = context.os.engine().lookup(actor, &parent_path)?;
        let name = engine::Name::new(path.name().expect("path has name"))?;
        context.os.create_file(
            context.credentials,
            parent,
            name,
            Some(content),
            crate::unix::mode::FileMode::FILE_644,
        )?;
        Ok(())
    }

    /// The current firewall plist dict, if any.
    fn read_dict(
        &self,
        context: &CommandContext<'_, '_, '_, '_>,
    ) -> Option<crate::macos::plist::PlistDict> {
        let path: engine::VirtualPath = FIREWALL_PLIST.parse().ok()?;
        let actor = Some(context.credentials.actor());
        let object = context.os.engine().lookup(actor, &path).ok()?;
        let bytes = context.os.engine().read(actor, object).ok().flatten()?;
        crate::macos::plist::parse(&String::from_utf8_lossy(&bytes))
    }

    /// The current `globalstate` integer, if the plist carries one.
    fn read_state(&self, context: &CommandContext<'_, '_, '_, '_>) -> Option<i64> {
        let dict = self.read_dict(context)?;
        match dict.get(GLOBAL_STATE_KEY)? {
            PlistValue::Integer(value) => Some(*value),
            _ => None,
        }
    }
}
