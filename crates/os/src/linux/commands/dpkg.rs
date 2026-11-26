//! The `dpkg` command (Linux): the package database viewer.
//!
//! Reads `/var/lib/dpkg/status`, the same installed-package database that
//! `apt` writes, so direct inspection and both tools observe one authority.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The `dpkg` command.
pub struct Dpkg;

impl Command for Dpkg {
    fn name(&self) -> &'static str {
        "dpkg"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        match context.argv.get(1).map(String::as_str) {
            Some("-l") | Some("--list") => {
                let _ = context.stdout.write(
                    b"Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n||/ Name           Version      Architecture Description\n+++-==============-============-============-=================================\n",
                );
                let mut packages = super::apt::installed_packages(context)?;
                packages.sort();
                for package in packages {
                    let (version, description) =
                        super::apt::installed_version(context, &package).unwrap_or_default();
                    let _ = context.stdout.write(
                        format!("ii  {package:<14} {version:<12} amd64        {description}\n")
                            .as_bytes(),
                    );
                }
                Ok(ExitStatus::SUCCESS)
            }
            Some("-s") | Some("--status") => {
                let Some(name) = context.argv.get(2) else {
                    let _ = context.stderr.write(b"dpkg: missing package name\n");
                    return Ok(ExitStatus::FAILURE);
                };
                let found = super::apt::installed_packages(context)?
                    .iter()
                    .any(|package| package == name);
                if !found {
                    let _ = context.stderr.write(
                        format!("dpkg-query: no packages found matching {name}\n").as_bytes(),
                    );
                    return Ok(ExitStatus::FAILURE);
                }
                let (version, description) =
                    super::apt::installed_version(context, name).unwrap_or_default();
                let _ = context.stdout.write(
                    format!(
                        "Package: {name}\nStatus: install ok installed\nPriority: optional\nSection: utils\nInstalled-Size: 1\nArchitecture: amd64\nVersion: {version}\nDescription: {description}\n"
                    )
                    .as_bytes(),
                );
                Ok(ExitStatus::SUCCESS)
            }
            _ => {
                let _ = context
                    .stderr
                    .write(b"Usage: dpkg -l [package ...]\n       dpkg -s package\n");
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}
