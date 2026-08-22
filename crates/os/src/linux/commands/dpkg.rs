//! The `dpkg` command (Linux): the package database viewer.
//!
//! Reads the same installed-package namespace that `apt` writes, so
//! `dpkg -l` reports what `apt install` actually installed.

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
                let actor = Some(context.credentials.actor());
                let engine = context.os.engine();
                let namespace = context.os.namespace("apt")?;
                let mut packages: Vec<String> = engine
                    .list(actor, namespace)?
                    .into_iter()
                    .map(|entry| entry.0.as_str().to_owned())
                    .collect();
                packages.sort();
                for package in packages {
                    let _ = context.stdout.write(
                        format!(
                            "ii  {:<15} 1.0         amd64       virtual package\n",
                            package
                        )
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
                let actor = Some(context.credentials.actor());
                let namespace = context.os.namespace("apt")?;
                let found = context
                    .os
                    .engine()
                    .list(actor, namespace)?
                    .into_iter()
                    .any(|entry| entry.0.as_str() == name);
                if !found {
                    let _ = context.stderr.write(
                        format!("dpkg-query: no packages found matching {name}\n").as_bytes(),
                    );
                    return Ok(ExitStatus::FAILURE);
                }
                let _ = context.stdout.write(
                    format!(
                        "Package: {name}\nStatus: install ok installed\nPriority: optional\nSection: utils\nInstalled-Size: 1\nArchitecture: amd64\nVersion: 1.0\nDescription: virtual package\n"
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
