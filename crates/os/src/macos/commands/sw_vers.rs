//! The `sw_vers` command: the macOS product version.
//!
//! The version state is the real machine's file:
//! `/System/Library/CoreServices/SystemVersion.plist`. `sw_vers` reads
//! it and prints the product name, version, and build — the same facts a
//! player can `cat` from the plist.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The plist carrying the macOS version.
const SYSTEM_VERSION_PLIST: &str = "/System/Library/CoreServices/SystemVersion.plist";

/// The `sw_vers` command.
pub struct SwVers;

impl Command for SwVers {
    fn name(&self) -> &'static str {
        "sw_vers"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let dict = self.read_version(context);
        let (name, version, build) = dict
            .map(|dict| {
                let get = |key: &str| {
                    dict.get(key).and_then(|value| match value {
                        crate::macos::plist::PlistValue::String(text) => Some(text.clone()),
                        _ => None,
                    })
                };
                (
                    get("ProductName"),
                    get("ProductVersion"),
                    get("ProductBuildVersion"),
                )
            })
            .unwrap_or((None, None, None));
        let product_name = name.unwrap_or_else(|| "macOS".to_owned());
        let product_version = version.unwrap_or_default();
        let build_version = build.unwrap_or_default();

        let flag = context.argv.get(1).map(String::as_str);
        let (line, found) = match flag {
            Some("-productName") => (format!("{product_name}\n"), true),
            Some("-productVersion") => (format!("{product_version}\n"), true),
            Some("-buildVersion") => (format!("{build_version}\n"), true),
            Some(other) => {
                let _ = context
                    .stderr
                    .write(format!("sw_vers: unknown flag {other}\n").as_bytes());
                return Ok(ExitStatus::USAGE);
            }
            None => (
                format!(
                    "ProductName:\t{product_name}\nProductVersion:\t{product_version}\nBuildVersion:\t{build_version}\n"
                ),
                !product_version.is_empty(),
            ),
        };
        if found {
            let _ = context.stdout.write(line.as_bytes());
            Ok(ExitStatus::SUCCESS)
        } else {
            let _ = context
                .stderr
                .write(b"sw_vers: cannot read the system version\n");
            Ok(ExitStatus::FAILURE)
        }
    }
}

impl SwVers {
    /// Reads the version plist.
    fn read_version(
        &self,
        context: &CommandContext<'_, '_, '_, '_>,
    ) -> Option<crate::macos::plist::PlistDict> {
        let path: engine::VirtualPath = SYSTEM_VERSION_PLIST.parse().ok()?;
        let actor = Some(context.credentials.actor());
        let object = context.os.engine().lookup(actor, &path).ok()?;
        let bytes = context.os.engine().read(actor, object).ok().flatten()?;
        crate::macos::plist::parse(&String::from_utf8_lossy(&bytes))
    }
}
