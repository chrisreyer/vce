//! Firewall profiles and SMB shares: `Get-`/`Set-NetFirewallProfile`,
//! `Get-SmbShare`, `Remove-SmbShare`, over the state `netsh` and `net
//! share` use.

#[allow(clippy::wildcard_imports)]
use super::*;

const PROFILES: [&str; 3] = ["Domain", "Private", "Public"];

impl PowerShell<'_> {
    /// `Get-NetFirewallProfile [-Name|-Profile Domain,Private,Public]`.
    pub(super) fn builtin_get_firewall_profile(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(argv, &["Name*", "Profile*", "All"], &[], stderr) else {
            return ExitStatus::FAILURE;
        };
        let enabled = match self
            .os
            .firewall()
            .and_then(|firewall| firewall.is_enabled())
        {
            Ok(enabled) => enabled,
            Err(error) => {
                let _ = stderr.write(format!("Get-NetFirewallProfile : {error}\n").as_bytes());
                return ExitStatus::FAILURE;
            }
        };
        let wanted: Vec<String> = bound
            .values("Name")
            .into_iter()
            .chain(bound.values("Profile"))
            .collect();
        let mut text = String::new();
        for profile in PROFILES.iter().filter(|profile| {
            wanted.is_empty() || wanted.iter().any(|w| w.eq_ignore_ascii_case(profile))
        }) {
            text.push_str(&format!(
                "\nName                            : {profile}\nEnabled                         : {}\nDefaultInboundAction            : NotConfigured\nDefaultOutboundAction           : NotConfigured\nAllowInboundRules               : NotConfigured\nAllowLocalFirewallRules         : NotConfigured\nAllowLocalIPsecRules            : NotConfigured\nAllowUserApps                   : NotConfigured\nAllowUserPorts                  : NotConfigured\nAllowUnicastResponseToMulticast : NotConfigured\nNotifyOnListen                  : True\nEnableStealthModeForIPsec       : NotConfigured\nLogFileName                     : %systemroot%\\system32\\LogFiles\\Firewall\\pfirewall.log\nLogMaxSizeKilobytes             : 4096\nLogAllowed                      : False\nLogBlocked                      : False\nLogIgnored                      : NotConfigured\nDisabledInterfaceAliases        : {{NotConfigured}}\n",
                if enabled { "True" } else { "False" }
            ));
        }
        text.push_str("\n\n");
        let _ = stdout.write(text.as_bytes());
        ExitStatus::SUCCESS
    }

    /// `Set-NetFirewallProfile [-Profile ...] -Enabled True|False`.
    ///
    /// ponytail: the firewall model has one switch for all profiles, so
    /// any profile set turns it on or off everywhere. Split the state per
    /// profile when a scenario needs mixed profiles.
    pub(super) fn builtin_set_firewall_profile(
        &self,
        argv: &[String],
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(
            argv,
            &[
                "Profile*",
                "Name*",
                "All",
                "Enabled",
                "DefaultInboundAction",
                "DefaultOutboundAction",
                "LogAllowed",
                "LogBlocked",
                "NotifyOnListen",
            ],
            &[],
            stderr,
        ) else {
            return ExitStatus::FAILURE;
        };
        if !self.require_admin("Set-NetFirewallProfile", stderr) {
            return ExitStatus::FAILURE;
        }
        let Some(value) = bound.value("Enabled") else {
            return ExitStatus::SUCCESS;
        };
        let enabled = match value.to_ascii_lowercase().trim_start_matches('$') {
            "true" | "1" => true,
            "false" | "0" => false,
            _ => {
                let _ = stderr.write(
                    format!("Set-NetFirewallProfile : Cannot process argument transformation on parameter 'Enabled'. Cannot convert value \"{value}\" to type \"Microsoft.PowerShell.Cmdletization.GeneratedTypes.NetSecurity.GpoBoolean\".\n")
                        .as_bytes(),
                );
                return ExitStatus::FAILURE;
            }
        };
        match self
            .os
            .firewall()
            .and_then(|firewall| firewall.set_enabled(enabled))
        {
            Ok(()) => ExitStatus::SUCCESS,
            Err(error) => {
                let _ = stderr.write(format!("Set-NetFirewallProfile : {error}\n").as_bytes());
                ExitStatus::FAILURE
            }
        }
    }

    /// `Get-SmbShare`.
    pub(super) fn builtin_get_smbshare(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(argv, &["Name*"], &[], stderr) else {
            return ExitStatus::FAILURE;
        };
        let names = bound.values("Name");
        let shares = self
            .os
            .shares()
            .and_then(|shares| shares.entries())
            .unwrap_or_default();
        let rows: Vec<Vec<String>> = shares
            .into_iter()
            .filter(|(name, _, _)| {
                names.is_empty() || names.iter().any(|wanted| wanted.eq_ignore_ascii_case(name))
            })
            .map(|(name, path, remark)| vec![name.clone(), "*".to_owned(), path, remark])
            .collect();
        if rows.is_empty() && !names.is_empty() {
            let _ = stderr.write(format!("Get-SmbShare : No MSFT_SmbShare objects found with property 'Name' equal to '{}'.\n", names.join(",")).as_bytes());
            return ExitStatus::FAILURE;
        }
        let _ = stdout.write(
            accounts::format_table(&["Name", "ScopeName", "Path", "Description"], &rows).as_bytes(),
        );
        ExitStatus::SUCCESS
    }

    /// `Remove-SmbShare -Name N [-Force]`.
    pub(super) fn builtin_remove_smbshare(
        &self,
        argv: &[String],
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(argv, &["Name*"], &["Force", "Confirm"], stderr) else {
            return ExitStatus::FAILURE;
        };
        if !self.require_admin("Remove-SmbShare", stderr) {
            return ExitStatus::FAILURE;
        }
        let mut status = ExitStatus::SUCCESS;
        for name in bound.values("Name") {
            match self.os.shares().and_then(|shares| shares.remove(&name)) {
                Ok(true) => {}
                Ok(false) => {
                    let _ = stderr.write(format!("Remove-SmbShare : No MSFT_SmbShare objects found with property 'Name' equal to '{name}'.\n").as_bytes());
                    status = ExitStatus::FAILURE;
                }
                Err(error) => {
                    let _ = stderr.write(format!("Remove-SmbShare : {error}\n").as_bytes());
                    status = ExitStatus::FAILURE;
                }
            }
        }
        status
    }
}
