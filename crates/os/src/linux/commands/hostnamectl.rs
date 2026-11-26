//! `hostnamectl`: the systemd host-name tool, over `/etc/hostname`.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// `hostnamectl [status]`, `hostnamectl hostname [NAME]`,
/// `hostnamectl set-hostname NAME`.
pub struct Hostnamectl;

impl Command for Hostnamectl {
    fn name(&self) -> &'static str {
        "hostnamectl"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let operands: Vec<String> = context
            .argv
            .iter()
            .skip(1)
            .filter(|a| !a.starts_with('-'))
            .cloned()
            .collect();
        let current = crate::unix::unix_os::hostname(context.os);
        match operands
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice()
        {
            [] | ["status"] => {
                let text = format!(
                    " Static hostname: {current}\n       Icon name: computer-vm\n         Chassis: vm 🖴\n      Machine ID: 4f1c2a9e8b3d4c6f9a0e7b5d3c1f2e8a\n         Boot ID: 9d2e7c4b1a3f4e8d8c6b5a4f3e2d1c0b\n  Virtualization: kvm\nOperating System: Ubuntu 24.04.1 LTS\n          Kernel: Linux 6.8.0-31-generic\n    Architecture: x86-64\n Hardware Vendor: QEMU\n  Hardware Model: Standard PC _Q35 + ICH9, 2009_\nFirmware Version: 1.16.3-debian-1.16.3-2\n"
                );
                let _ = context.stdout.write(text.as_bytes());
                Ok(ExitStatus::SUCCESS)
            }
            ["hostname"] => {
                let _ = context.stdout.write(format!("{current}\n").as_bytes());
                Ok(ExitStatus::SUCCESS)
            }
            ["set-hostname" | "hostname", name] => {
                // hostnamed authorizes through polkit: only root, here.
                if !context.credentials.is_root() {
                    let _ = context
                        .stderr
                        .write(b"Could not set static hostname: Access denied\n");
                    return Ok(ExitStatus::FAILURE);
                }
                let valid = !name.is_empty()
                    && name.len() <= 64
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
                if !valid {
                    let _ = context
                        .stderr
                        .write(format!("Invalid static hostname '{name}'\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                }
                crate::fs_util::write_root_file(
                    context.os.engine(),
                    Some(crate::unix::user::UserId::ROOT.actor_id()),
                    "/etc/hostname",
                    format!("{name}\n").as_bytes(),
                )?;
                Ok(ExitStatus::SUCCESS)
            }
            [other, ..] => {
                let _ = context
                    .stderr
                    .write(format!("Unknown command verb '{other}'.\n").as_bytes());
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}
