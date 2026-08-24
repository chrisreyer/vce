//! The `fdesetup` command: FileVault full-disk encryption state.
//!
//! FileVault's observable state on a real machine is the presence of the
//! Personal Recovery Key record at `/var/db/FileVaultPRK.plist`: when
//! FileVault is on, the file exists; when it is off, it does not.
//! `fdesetup status` reads that file, `fdesetup enable` writes it, and
//! `fdesetup disable` removes it — a fresh install ships with FileVault
//! off.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The file whose presence is the FileVault state.
const FILEVAULT_PLK: &str = "/var/db/FileVaultPRK.plist";

/// The `fdesetup` command.
pub struct Fdesetup;

impl Command for Fdesetup {
    fn name(&self) -> &'static str {
        "fdesetup"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let Some(operation) = context.argv.get(1).map(String::as_str) else {
            let _ = context
                .stderr
                .write(b"fdesetup: usage: status | enable | disable\n");
            return Ok(ExitStatus::FAILURE);
        };
        match operation {
            "status" => {
                let enabled = self.file_exists(context);
                let _ = context.stdout.write(
                    format!("FileVault is {}.\n", if enabled { "On" } else { "Off" }).as_bytes(),
                );
                Ok(ExitStatus::SUCCESS)
            }
            "enable" => {
                self.set_enabled(context, true)?;
                let _ = context.stdout.write(b"FileVault is On.\n");
                Ok(ExitStatus::SUCCESS)
            }
            "disable" => {
                self.set_enabled(context, false)?;
                let _ = context.stdout.write(b"FileVault is Off.\n");
                Ok(ExitStatus::SUCCESS)
            }
            _ => {
                let _ = context
                    .stderr
                    .write(b"fdesetup: usage: status | enable | disable\n");
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}

impl Fdesetup {
    /// Whether the recovery-key record exists (FileVault on).
    fn file_exists(&self, context: &CommandContext<'_, '_, '_, '_>) -> bool {
        let path: engine::VirtualPath = FILEVAULT_PLK.parse().expect("valid path");
        context
            .os
            .engine()
            .lookup(Some(context.credentials.actor()), &path)
            .is_ok()
    }

    /// Creates or removes the recovery-key record.
    fn set_enabled(
        &self,
        context: &mut CommandContext<'_, '_, '_, '_>,
        enabled: bool,
    ) -> Result<(), OsError> {
        let actor = Some(context.credentials.actor());
        let path: engine::VirtualPath = FILEVAULT_PLK.parse().map_err(OsError::from)?;
        if enabled {
            let content = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<plist version=\"1.0\">\n\
<dict>\n\
\t<key>RecoveryKey</key>\n\
\t<string>XXXX-XXXX-XXXX-XXXX</string>\n\
</dict>\n\
</plist>\n";
            let parent_path = path.parent().expect("path has parent").clone();
            let parent = context.os.engine().lookup(actor, &parent_path)?;
            let name = engine::Name::new(path.name().expect("path has name"))?;
            context.os.create_file(
                context.credentials,
                parent,
                name,
                Some(content.to_vec()),
                crate::unix::mode::FileMode::FILE_644,
            )?;
        } else if let Ok(object) = context.os.engine().lookup(actor, &path) {
            context.os.engine().delete(actor, object)?;
        }
        Ok(())
    }
}
