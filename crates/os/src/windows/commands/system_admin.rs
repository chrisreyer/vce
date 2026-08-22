//! Windows system commands: `wmic` and `systeminfo`.
//!
//! `wmic product` lists installed programs from `C:\Program Files` (each
//! directory's version metadata), and `systeminfo` reports the virtual
//! computer's configuration from OS state.

use crate::OperatingSystem;
use crate::OsError;
use crate::runtime::ExitStatus;
use crate::windows::command::{WindowsCommand, WindowsCommandContext};

/// The `wmic` command: Windows Management Instrumentation.
pub struct Wmic;

impl WindowsCommand for Wmic {
    fn name(&self) -> &'static str {
        "wmic"
    }

    fn execute(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        if !context.argv.get(1).is_some_and(|arg| arg == "product") {
            let _ = context
                .stderr
                .write(b"Usage: wmic product get name,version\n");
            return Ok(ExitStatus::FAILURE);
        }
        let actor = Some(context.actor);
        let engine = context.os.engine();
        let Ok(program_files) =
            engine.lookup(actor, &"/Program Files".parse().expect("valid path"))
        else {
            let _ = context
                .stdout
                .write(b"Name                                    Version\n");
            return Ok(ExitStatus::SUCCESS);
        };
        let mut programs: Vec<(String, String)> = Vec::new();
        for (name, object) in engine.list(actor, program_files)? {
            let version = engine
                .metadata(actor, object)
                .ok()
                .and_then(|metadata| {
                    metadata
                        .extension("version")
                        .cloned()
                        .and_then(|value| match value {
                            engine::MetadataValue::String(version) => Some(version),
                            _ => None,
                        })
                })
                .unwrap_or_default();
            programs.push((name.as_str().to_owned(), version));
        }
        programs.sort();
        let _ = context
            .stdout
            .write(b"Name                                    Version\n");
        for (name, version) in programs {
            let _ = context
                .stdout
                .write(format!("{:<40} {}\n", name, version).as_bytes());
        }
        Ok(ExitStatus::SUCCESS)
    }
}

/// The `systeminfo` command: the system configuration.
pub struct Systeminfo;

impl WindowsCommand for Systeminfo {
    fn name(&self) -> &'static str {
        "systeminfo"
    }

    fn execute(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let computer = context
            .environment
            .get("COMPUTERNAME")
            .unwrap_or("VCE")
            .to_owned();
        let boot_time = context.os.boot_time();
        let date = crate::unix::commands::date::format_timestamp(boot_time, "%m/%d/%Y");
        let network = context.os.network()?;
        let address = network
            .interfaces(Some(context.actor))?
            .into_iter()
            .find(|interface| interface.name != "lo")
            .map(|interface| interface.address)
            .unwrap_or_default();
        let _ = context.stdout.write(
            format!(
                "Host Name:                 {computer}\nOS Name:                   Microsoft Windows 10 Pro\nOS Version:                10.0.19045 N/A Build 19045\nOS Manufacturer:           Microsoft Corporation\nOS Configuration:          Standalone Workstation\nOS Build Type:             Multiprocessor Free\nRegistered Owner:          Windows User\nRegistered Organization:   \nProduct ID:                00330-80000-00000-AA902\nOriginal Install Date:     {date}, 12:00:00 AM\nSystem Boot Time:          {date}, 12:00:00 AM\nSystem Manufacturer:       VMware, Inc.\nSystem Model:              VMware Virtual Platform\nSystem Type:               x64-based PC\nProcessor(s):              1 Processor(s) Installed.\n                           [01]: Intel64 Family 6 Model 158 Stepping 10 GenuineIntel ~2592 Mhz\nBIOS Version:              VMware, Inc. VMW71, 1/1/2026\nWindows Directory:         C:\\Windows\nSystem Directory:          C:\\Windows\\system32\nBoot Device:               \\Device\\HarddiskVolume1\nSystem Locale:             en-us;English (United States)\nInput Locale:              en-us;English (United States)\nTime Zone:                 (UTC-08:00) Pacific Time (US & Canada)\nTotal Physical Memory:     2,048 MB\nAvailable Physical Memory: 1,412 MB\nVirtual Memory: Max Size:  3,072 MB\nVirtual Memory: Available: 2,356 MB\nVirtual Memory: In Use:    716 MB\nPage File Location(s):     C:\\pagefile.sys\nDomain:                    WORKGROUP\nLogon Server:              \\\\{computer}\nHotfix(s):                 N/A\nNetwork Card(s):           1 NIC(s) Installed.\n                           [01]: VMware Accelerated AMD PCNet Adapter\n                             Connection Name: Ethernet\n                             DHCP Enabled:    Yes\n                             IP address(es)\n                             [01]: {address}\n"
            )
            .as_bytes(),
        );
        Ok(ExitStatus::SUCCESS)
    }
}
