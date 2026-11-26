//! Local accounts and groups: `Get-LocalUser`, `New-LocalUser`,
//! `Remove-LocalUser`, `Enable-`/`Disable-LocalUser`, `Set-LocalUser`,
//! `Get-LocalGroup`, `Get-LocalGroupMember`, `Add-`/`Remove-LocalGroupMember`.
//! They change the same SAM state `net user` and `net localgroup` do.

#[allow(clippy::wildcard_imports)]
use super::*;

/// The descriptions Windows gives its built-in accounts.
fn user_description(name: &str) -> &'static str {
    match name.to_ascii_lowercase().as_str() {
        "administrator" => "Built-in account for administering the computer/domain",
        "guest" => "Built-in account for guest access to the computer/domain",
        "defaultaccount" => "A user account managed by the system.",
        "wdagutilityaccount" => {
            "A user account managed and used by the system for Windows Defender Application Guard scen..."
        }
        _ => "",
    }
}

/// The descriptions Windows gives its built-in groups.
fn group_description(name: &str) -> &'static str {
    match name.to_ascii_lowercase().as_str() {
        "administrators" => {
            "Administrators have complete and unrestricted access to the computer/domain"
        }
        "users" => {
            "Users are prevented from making accidental or intentional system-wide changes and can run most applications"
        }
        "guests" => {
            "Guests have the same access as members of the Users group by default, except for the Guest acco..."
        }
        "remote desktop users" => "Members in this group are granted the right to logon remotely",
        "backup operators" => {
            "Backup Operators can override security restrictions for the sole purpose of backing up or rest..."
        }
        "power users" => {
            "Power Users are included for backwards compatibility and possess limited administrative powers"
        }
        _ => "",
    }
}

/// A table with columns sized to their widest cell, as `Format-Table`
/// lays them out.
pub(super) fn format_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let widths: Vec<usize> = headers
        .iter()
        .enumerate()
        .map(|(column, header)| {
            rows.iter()
                .map(|row| row[column].len())
                .chain([header.len()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    let line = |cells: Vec<String>| {
        let mut text = String::new();
        for (column, cell) in cells.iter().enumerate() {
            if column + 1 == cells.len() {
                text.push_str(cell);
            } else {
                text.push_str(&format!("{cell:<width$} ", width = widths[column]));
            }
        }
        text.trim_end().to_owned() + "\n"
    };
    let mut text = String::from("\n");
    text.push_str(&line(
        headers.iter().map(|header| (*header).to_owned()).collect(),
    ));
    text.push_str(&line(
        headers
            .iter()
            .map(|header| "-".repeat(header.len()))
            .collect(),
    ));
    for row in rows {
        text.push_str(&line(row.clone()));
    }
    text.push('\n');
    text
}

impl PowerShell<'_> {
    /// Fails with PowerShell's "Access denied." unless the session is an
    /// administrator.
    pub(super) fn require_admin(&self, cmdlet: &str, stderr: &mut dyn Output) -> bool {
        let admin = self.os.is_administrator(self.actor);
        if !admin {
            let _ = stderr.write(format!("{cmdlet} : Access denied.\n").as_bytes());
        }
        admin
    }

    pub(super) fn user_named(
        &self,
        cmdlet: &str,
        name: &str,
        stderr: &mut dyn Output,
    ) -> Option<os::windows::WindowsUser> {
        let user = self
            .os
            .users()
            .users()
            .into_iter()
            .find(|user| user.name().eq_ignore_ascii_case(name));
        if user.is_none() {
            let _ = stderr.write(format!("{cmdlet} : User {name} was not found.\n").as_bytes());
        }
        user
    }

    /// `Get-LocalUser` (`glu`): all accounts, or the named ones.
    pub(super) fn builtin_get_localuser(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(argv, &["Name*"], &[], stderr) else {
            return ExitStatus::FAILURE;
        };
        let names = bound.values("Name");
        let mut users = self.os.users().users();
        users.sort_by_key(|user| user.name().to_ascii_lowercase());
        let mut status = ExitStatus::SUCCESS;
        let selected: Vec<_> = if names.is_empty() {
            users
        } else {
            names
                .iter()
                .filter_map(|name| {
                    let user = self.user_named("Get-LocalUser", name, stderr);
                    if user.is_none() {
                        status = ExitStatus::FAILURE;
                    }
                    user
                })
                .collect()
        };
        if !selected.is_empty() {
            let rows: Vec<Vec<String>> = selected
                .iter()
                .map(|user| {
                    vec![
                        user.name().to_owned(),
                        if user.enabled() { "True" } else { "False" }.to_owned(),
                        user_description(user.name()).to_owned(),
                    ]
                })
                .collect();
            let _ =
                stdout.write(format_table(&["Name", "Enabled", "Description"], &rows).as_bytes());
        }
        status
    }

    /// `New-LocalUser -Name N [-Password P | -NoPassword]`. The password
    /// is taken as typed (no SecureString pipeline here).
    pub(super) fn builtin_new_localuser(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(
            argv,
            &["Name", "Password", "FullName", "Description"],
            &["NoPassword", "Disabled", "PasswordNeverExpires"],
            stderr,
        ) else {
            return ExitStatus::FAILURE;
        };
        if !self.require_admin("New-LocalUser", stderr) {
            return ExitStatus::FAILURE;
        }
        let Some(name) = bound.value("Name") else {
            let _ = stderr.write(
                b"New-LocalUser : Cannot bind argument to parameter 'Name' because it is null.\n",
            );
            return ExitStatus::FAILURE;
        };
        if self.os.users().by_name(&name).is_some() {
            let _ =
                stderr.write(format!("New-LocalUser : User {name} already exists.\n").as_bytes());
            return ExitStatus::FAILURE;
        }
        let password = bound.value("Password").unwrap_or_default();
        if !bound.switch("NoPassword") && password.len() < self.os.policy().min_length as usize {
            let _ = stderr.write(b"New-LocalUser : Unable to update the password. The value provided for the new password does not meet the length, complexity, or history requirements of the domain.\n");
            return ExitStatus::FAILURE;
        }
        let user = os::windows::WindowsUser::new(&name, self.os.users().next_rid())
            .with_password(&password)
            .with_enabled(!bound.switch("Disabled"));
        if let Err(error) = self.os.users().add(user) {
            let _ = stderr.write(format!("New-LocalUser : {error}\n").as_bytes());
            return ExitStatus::FAILURE;
        }
        if bound.switch("PasswordNeverExpires") {
            self.os.users().set_password_expires(&name, false);
        }
        let _ = self.os.set_group_member("Users", &name, true);
        let _ = self.os.render_sam();
        let enabled = if bound.switch("Disabled") {
            "False"
        } else {
            "True"
        };
        let rows = vec![vec![
            name,
            enabled.to_owned(),
            bound.value("Description").unwrap_or_default(),
        ]];
        let _ = stdout.write(format_table(&["Name", "Enabled", "Description"], &rows).as_bytes());
        ExitStatus::SUCCESS
    }

    /// `Remove-LocalUser`, `Enable-LocalUser`, `Disable-LocalUser`.
    pub(super) fn builtin_change_localuser(
        &self,
        argv: &[String],
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let cmdlet = argv.first().cloned().unwrap_or_default();
        let Some(bound) = self.params(argv, &["Name*"], &[], stderr) else {
            return ExitStatus::FAILURE;
        };
        if !self.require_admin(&cmdlet, stderr) {
            return ExitStatus::FAILURE;
        }
        let mut status = ExitStatus::SUCCESS;
        for name in bound.values("Name") {
            let Some(user) = self.user_named(&cmdlet, &name, stderr) else {
                status = ExitStatus::FAILURE;
                continue;
            };
            match cmdlet.to_ascii_lowercase().as_str() {
                "remove-localuser" => {
                    self.os.users().delete(user.name());
                    for group in self.os.groups() {
                        let _ = self.os.set_group_member(&group.name, user.name(), false);
                    }
                }
                "enable-localuser" => {
                    self.os.users().set_enabled(user.name(), true);
                }
                _ => {
                    self.os.users().set_enabled(user.name(), false);
                }
            }
        }
        let _ = self.os.render_sam();
        status
    }

    /// `Set-LocalUser -Name N [-Password P] [-PasswordNeverExpires $b]`.
    pub(super) fn builtin_set_localuser(
        &self,
        argv: &[String],
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(
            argv,
            &[
                "Name",
                "Password",
                "PasswordNeverExpires",
                "Description",
                "FullName",
            ],
            &[],
            stderr,
        ) else {
            return ExitStatus::FAILURE;
        };
        if !self.require_admin("Set-LocalUser", stderr) {
            return ExitStatus::FAILURE;
        }
        let Some(user) = bound
            .value("Name")
            .and_then(|name| self.user_named("Set-LocalUser", &name, stderr))
        else {
            return ExitStatus::FAILURE;
        };
        if let Some(password) = bound.value("Password") {
            self.os.users().set_password(user.name(), &password);
        }
        if let Some(never) = bound.value("PasswordNeverExpires") {
            let never = matches!(never.to_ascii_lowercase().as_str(), "$true" | "true" | "1");
            self.os.users().set_password_expires(user.name(), !never);
        }
        let _ = self.os.render_sam();
        ExitStatus::SUCCESS
    }

    pub(super) fn group_named(
        &self,
        cmdlet: &str,
        name: &str,
        stderr: &mut dyn Output,
    ) -> Option<os::windows::WindowsGroup> {
        let group = self
            .os
            .groups()
            .into_iter()
            .find(|group| group.name.eq_ignore_ascii_case(name));
        if group.is_none() {
            let _ = stderr.write(format!("{cmdlet} : Group {name} was not found.\n").as_bytes());
        }
        group
    }

    /// `Get-LocalGroup` (`glg`).
    pub(super) fn builtin_get_localgroup(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(argv, &["Name*"], &[], stderr) else {
            return ExitStatus::FAILURE;
        };
        let mut groups = self.os.groups();
        groups.sort_by_key(|group| group.name.to_ascii_lowercase());
        let names = bound.values("Name");
        let mut status = ExitStatus::SUCCESS;
        if !names.is_empty() {
            let mut selected = Vec::new();
            for name in &names {
                match self.group_named("Get-LocalGroup", name, stderr) {
                    Some(group) => selected.push(group),
                    None => status = ExitStatus::FAILURE,
                }
            }
            groups = selected;
        }
        if !groups.is_empty() {
            let rows: Vec<Vec<String>> = groups
                .iter()
                .map(|group| {
                    vec![
                        group.name.clone(),
                        group_description(&group.name).to_owned(),
                    ]
                })
                .collect();
            let _ = stdout.write(format_table(&["Name", "Description"], &rows).as_bytes());
        }
        status
    }

    /// `Get-LocalGroupMember -Group G` (`glgm`).
    pub(super) fn builtin_get_localgroupmember(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(bound) = self.params(argv, &["Group", "Member"], &[], stderr) else {
            return ExitStatus::FAILURE;
        };
        let Some(group) = bound
            .value("Group")
            .and_then(|name| self.group_named("Get-LocalGroupMember", &name, stderr))
        else {
            return ExitStatus::FAILURE;
        };
        let computer = self
            .environment
            .get("COMPUTERNAME")
            .unwrap_or("VCE")
            .to_ascii_uppercase();
        let mut members = group.members.clone();
        members.sort_by_key(|member| member.to_ascii_lowercase());
        let rows: Vec<Vec<String>> = members
            .iter()
            .map(|member| {
                vec![
                    "User".to_owned(),
                    format!("{computer}\\{member}"),
                    "Local".to_owned(),
                ]
            })
            .collect();
        if !rows.is_empty() {
            let _ = stdout
                .write(format_table(&["ObjectClass", "Name", "PrincipalSource"], &rows).as_bytes());
        }
        ExitStatus::SUCCESS
    }

    /// `Add-LocalGroupMember` and `Remove-LocalGroupMember`
    /// (`-Group G -Member a,b`).
    pub(super) fn builtin_edit_localgroupmember(
        &self,
        argv: &[String],
        add: bool,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let cmdlet = if add {
            "Add-LocalGroupMember"
        } else {
            "Remove-LocalGroupMember"
        };
        let Some(bound) = self.params(argv, &["Group", "Member*"], &[], stderr) else {
            return ExitStatus::FAILURE;
        };
        if !self.require_admin(cmdlet, stderr) {
            return ExitStatus::FAILURE;
        }
        let Some(group) = bound
            .value("Group")
            .and_then(|name| self.group_named(cmdlet, &name, stderr))
        else {
            return ExitStatus::FAILURE;
        };
        let mut status = ExitStatus::SUCCESS;
        for member in bound.values("Member") {
            // `COMPUTER\name` and `name` both name the local account.
            let account = member.rsplit('\\').next().unwrap_or(&member).to_owned();
            let Some(user) = self.user_named(cmdlet, &account, stderr) else {
                status = ExitStatus::FAILURE;
                continue;
            };
            let present = group
                .members
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(user.name()));
            if add == present {
                let message = if add {
                    format!(
                        "{cmdlet} : {} is already a member of group {}.\n",
                        user.name(),
                        group.name
                    )
                } else {
                    format!(
                        "{cmdlet} : User {} is not a member of group {}.\n",
                        user.name(),
                        group.name
                    )
                };
                let _ = stderr.write(message.as_bytes());
                status = ExitStatus::FAILURE;
                continue;
            }
            if let Err(error) = self.os.set_group_member(&group.name, user.name(), add) {
                let _ = stderr.write(format!("{cmdlet} : {error}\n").as_bytes());
                status = ExitStatus::FAILURE;
            }
        }
        let _ = self.os.render_sam();
        status
    }
}
