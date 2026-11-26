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
        let flag = context.argv.get(1).cloned().unwrap_or_default();
        let value = context.argv.get(2).cloned();
        // Each switch is one integer key of the same plist.
        let (key, label, setting) = match flag.as_str() {
            "--getglobalstate" => (GLOBAL_STATE_KEY, "Firewall", false),
            "--setglobalstate" => (GLOBAL_STATE_KEY, "Firewall", true),
            "--getstealthmode" => ("stealthenabled", "Stealth mode", false),
            "--setstealthmode" => ("stealthenabled", "Stealth mode", true),
            "--getloggingmode" => ("loggingenabled", "Log mode", false),
            "--setloggingmode" => ("loggingenabled", "Log mode", true),
            "--getblockall" => ("allowsignedenabled", "Block all", false),
            _ => {
                let _ = context.stderr.write(USAGE);
                return Ok(ExitStatus::FAILURE);
            }
        };
        if !setting {
            let enabled = matches!(
                super::read_plist(context, FIREWALL_PLIST).get(key),
                Some(PlistValue::Integer(value)) if *value >= 1
            );
            let text = if key == GLOBAL_STATE_KEY {
                format!(
                    "Firewall is {} (State = {})\n",
                    if enabled { "enabled." } else { "disabled." },
                    u8::from(enabled)
                )
            } else {
                format!("{label} {}\n", if enabled { "enabled" } else { "disabled" })
            };
            let _ = context.stdout.write(text.as_bytes());
            return Ok(ExitStatus::SUCCESS);
        }
        let enabled = match value.as_deref() {
            Some("on") => true,
            Some("off") => false,
            _ => {
                let _ = context.stderr.write(USAGE);
                return Ok(ExitStatus::FAILURE);
            }
        };
        if !context.credentials.is_root() {
            let _ = context
                .stderr
                .write(b"Error: must be root to change firewall settings\n");
            return Ok(ExitStatus::FAILURE);
        }
        let mut dict = super::read_plist(context, FIREWALL_PLIST);
        dict.insert(key.to_owned(), PlistValue::Integer(i64::from(enabled)));
        super::write_plist(context, FIREWALL_PLIST, &dict)?;
        let text = if key == GLOBAL_STATE_KEY {
            format!(
                "Firewall is {}. (State = {})\n",
                if enabled { "enabled" } else { "disabled" },
                u8::from(enabled)
            )
        } else {
            format!("{label} {}\n", if enabled { "enabled" } else { "disabled" })
        };
        let _ = context.stdout.write(text.as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}

const USAGE: &[u8] = b"usage: socketfilterfw [-c] [-w] [-d] [-l] [-T] [-U] [-B] [-L] [-a listen or accept] [-b] [-p] [--getglobalstate] [--setglobalstate on | off] [--getblockall] [--getstealthmode] [--setstealthmode on | off] [--getloggingmode] [--setloggingmode on | off]\n";
