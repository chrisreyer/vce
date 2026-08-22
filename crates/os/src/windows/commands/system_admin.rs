//! Windows system commands: `wmic` and `systeminfo`.
//!
//! `wmic product` lists installed programs from `C:\Program Files` (each
//! directory's version metadata), `wmic useraccount` reads and sets account
//! password-expiry state, and `systeminfo` reports the virtual computer's
//! configuration from OS state.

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
        match context.argv.get(1).map(String::as_str) {
            Some("product") => self.product(context),
            Some("useraccount") => self.user_account(context),
            _ => {
                let _ = context.stderr.write(
                    b"Usage: wmic product get name,version\n       wmic useraccount get name,passwordexpires,disabled\n",
                );
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}

impl Wmic {
    /// `wmic product get name,version`.
    fn product(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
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
            let version = crate::programs::version(engine, actor, object).unwrap_or_default();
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

    /// `wmic useraccount get name,passwordexpires,disabled` and
    /// `wmic useraccount where Name="x" set PasswordExpires=True`.
    fn user_account(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let args: Vec<String> = context.argv.iter().skip(2).cloned().collect();
        if let Some(where_index) = args.iter().position(|arg| arg == "where") {
            let Some(target) = args.get(where_index + 1).and_then(|clause| {
                clause
                    .strip_prefix("Name=\"")
                    .map(|value| value.trim_end_matches('"'))
            }) else {
                let _ = context
                    .stderr
                    .write(b"wmic: unsupported where clause (Name=\"account\" is supported).\n");
                return Ok(ExitStatus::FAILURE);
            };
            // `set PasswordExpires=False` arrives as two tokens; the
            // assignment is the token after the `set` word.
            let set: Vec<String> = args
                .iter()
                .skip(where_index + 1)
                .skip_while(|arg| arg.as_str() != "set")
                .skip(1)
                .map(ToOwned::to_owned)
                .collect();
            for assignment in &set {
                if let Some(value) = assignment.strip_prefix("PasswordExpires=") {
                    let expires = match value.to_ascii_lowercase().as_str() {
                        "true" => true,
                        "false" => false,
                        _ => {
                            let _ = context
                                .stderr
                                .write(b"wmic: Invalid parameter - PasswordExpires.\n");
                            return Ok(ExitStatus::FAILURE);
                        }
                    };
                    if !context.os.users().set_password_expires(target, expires) {
                        let _ = context.stderr.write(b"wmic: Invalid parameter - Name.\n");
                        return Ok(ExitStatus::FAILURE);
                    }
                    let computer = context.environment.get("COMPUTERNAME").unwrap_or("VCE");
                    let _ = context.stdout.write(
                        format!(
                            "Executing (\\\\{computer}\\ROOT\\CIMV2:Win32_UserAccount.Name=\"{target}\")->set()\nMethod execution successful.\n"
                        )
                        .as_bytes(),
                    );
                    return Ok(ExitStatus::SUCCESS);
                }
            }
            let _ = context
                .stderr
                .write(b"wmic: unsupported set property (PasswordExpires is supported).\n");
            return Ok(ExitStatus::FAILURE);
        }
        // The `get` form: the requested columns, in the requested order.
        let mut columns: Vec<String> = Vec::new();
        if let Some(get_index) = args.iter().position(|arg| arg == "get") {
            for column in args.iter().skip(get_index + 1) {
                for column in column.split(',') {
                    columns.push(column.to_ascii_lowercase());
                }
            }
        }
        if columns.is_empty() {
            columns = vec![
                "name".to_owned(),
                "passwordexpires".to_owned(),
                "disabled".to_owned(),
            ];
        }
        let header: Vec<&str> = columns
            .iter()
            .map(|column| match column.as_str() {
                "name" => "Name",
                "passwordexpires" => "PasswordExpires",
                "disabled" => "Disabled",
                _ => "Unknown",
            })
            .collect();
        let _ = context
            .stdout
            .write(format!("{}\n", header.join("  ")).as_bytes());
        for user in context.os.users().users() {
            let row: Vec<String> = columns
                .iter()
                .map(|column| match column.as_str() {
                    "name" => user.name().to_owned(),
                    "passwordexpires" => if user.password_expires() {
                        "TRUE"
                    } else {
                        "FALSE"
                    }
                    .to_owned(),
                    "disabled" => if user.enabled() { "FALSE" } else { "TRUE" }.to_owned(),
                    _ => String::new(),
                })
                .collect();
            let _ = context
                .stdout
                .write(format!("{}\n", row.join("  ")).as_bytes());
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
        let date = crate::datetime::format_timestamp(boot_time, "%m/%d/%Y");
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
