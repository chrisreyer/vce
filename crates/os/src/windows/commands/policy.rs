//! Windows security-policy tools: `secedit` and `auditpol`.
//!
//! Both operate on the OS's authoritative policy state: `secedit` exports
//! and imports the whole policy as a real INF-format file, and `auditpol`
//! reads and sets the audit categories. The exported file is a genuine
//! machine file — the same state a player can inspect with `type` or edit
//! and re-import.

use crate::OsError;
use crate::runtime::ExitStatus;
use crate::windows::AuditPolicy;
use crate::windows::command::{WindowsCommand, WindowsCommandContext};

/// The `secedit` command: export and configure the security policy.
pub struct Secedit;

impl WindowsCommand for Secedit {
    fn name(&self) -> &'static str {
        "secedit"
    }

    fn execute(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        match context.argv.get(1).map(String::as_str) {
            Some("/export") => self.export(context),
            Some("/configure") => self.configure(context),
            _ => {
                let _ = context.stderr.write(
                    b"Usage: secedit /export /cfg <file>\n       secedit /configure /db <file> /cfg <file>\n",
                );
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}

impl Secedit {
    /// The real "success" footer of both operations.
    fn success_footer(context: &mut WindowsCommandContext<'_>) {
        let _ = context.stdout.write(
            b"The task has completed successfully.\nSee log file C:\\Windows\\security\\logs\\scesrv.log for details.\n",
        );
    }

    /// `secedit /export /cfg <file>`: the whole policy as an INF file.
    fn export(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let Some(cfg) = context.argv.iter().position(|arg| arg == "/cfg") else {
            let _ = context.stderr.write(b"secedit: missing /cfg <file>\n");
            return Ok(ExitStatus::FAILURE);
        };
        let Some(path) = context.argv.get(cfg + 1) else {
            let _ = context.stderr.write(b"secedit: missing /cfg <file>\n");
            return Ok(ExitStatus::FAILURE);
        };
        let policy = context.os.policy();
        let audit = context.os.audit_policy();
        let text = render_policy(&policy, &audit);
        crate::windows::commands::policy::write_policy_file(context, path, text.as_bytes())?;
        Self::success_footer(context);
        Ok(ExitStatus::SUCCESS)
    }

    /// `secedit /configure /db <file> /cfg <file>`: apply a policy file.
    fn configure(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        // Rewriting security policy requires administrative rights.
        context.require_administrator()?;
        let Some(cfg) = context.argv.iter().position(|arg| arg == "/cfg") else {
            let _ = context.stderr.write(b"secedit: missing /cfg <file>\n");
            return Ok(ExitStatus::FAILURE);
        };
        let Some(path) = context.argv.get(cfg + 1) else {
            let _ = context.stderr.write(b"secedit: missing /cfg <file>\n");
            return Ok(ExitStatus::FAILURE);
        };
        let Some(text) = crate::windows::commands::policy::read_policy_file(context, path)? else {
            let _ = context
                .stderr
                .write(b"secedit: The system was unable to open the configuration file.\n");
            return Ok(ExitStatus::FAILURE);
        };
        let Ok((policy, audit)) = parse_policy(&text, context.os.policy()) else {
            let _ = context
                .stderr
                .write(b"secedit: The configuration file is not valid.\n");
            return Ok(ExitStatus::FAILURE);
        };
        context.os.set_policy(policy);
        context.os.set_audit_policy(audit);
        Self::success_footer(context);
        Ok(ExitStatus::SUCCESS)
    }
}

/// Renders the policy in the real `secedit` INF format.
pub(crate) fn render_policy(
    policy: &crate::windows::PasswordPolicy,
    audit: &AuditPolicy,
) -> String {
    let mut text = String::new();
    text.push_str("[Unicode]\nUnicode=yes\n[Version]\nsignature=\"$CHICAGO$\"\nRevision=1\n");
    text.push_str("[System Access]\n");
    let yes_no = |value: bool| if value { 1 } else { 0 };
    text.push_str(&format!("MinimumPasswordAge = {}\n", policy.min_age_days));
    text.push_str(&format!("MaximumPasswordAge = {}\n", policy.max_age_days));
    text.push_str(&format!("MinimumPasswordLength = {}\n", policy.min_length));
    text.push_str(&format!(
        "PasswordComplexity = {}\n",
        yes_no(policy.complexity)
    ));
    text.push_str(&format!("PasswordHistorySize = {}\n", policy.history));
    text.push_str(&format!("LockoutBadCount = {}\n", policy.lockout_threshold));
    text.push_str(&format!("ResetLockoutCount = {}\n", policy.lockout_window));
    text.push_str(&format!("LockoutDuration = {}\n", policy.lockout_duration));
    text.push_str(&format!(
        "ClearTextPassword = {}\n",
        yes_no(policy.reversible_encryption)
    ));
    text.push_str("[Event Audit]\n");
    for (name, (success, failure)) in [
        ("AuditSystemEvents", audit.system),
        ("AuditLogonEvents", audit.logon),
        ("AuditObjectAccess", audit.object_access),
        ("AuditPrivilegeUse", audit.privilege_use),
        ("AuditPolicyChange", audit.policy_change),
        ("AuditAccountManage", audit.account_management),
        ("AuditAccountLogon", audit.account_logon),
    ] {
        text.push_str(&format!("{name} = {}\n", setting_text(success, failure)));
    }
    text
}

/// The setting text for a `(success, failure)` pair.
fn setting_text(success: bool, failure: bool) -> &'static str {
    match (success, failure) {
        (true, true) => "Success and Failure",
        (true, false) => "Success",
        (false, true) => "Failure",
        (false, false) => "NoAuditing",
    }
}

/// Parses a `secedit` INF file back into the policy. Unknown lines are
/// ignored; malformed numeric values fail.
fn parse_policy(
    text: &str,
    base: crate::windows::PasswordPolicy,
) -> Result<(crate::windows::PasswordPolicy, AuditPolicy), ()> {
    let mut policy = base;
    let mut audit = AuditPolicy::default();
    let mut section = "";
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            section = &line[1..line.len() - 1];
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match (section, key) {
            ("System Access", "MinimumPasswordAge") => policy.min_age_days = number(value)?,
            ("System Access", "MaximumPasswordAge") => policy.max_age_days = number(value)?,
            ("System Access", "MinimumPasswordLength") => policy.min_length = number(value)?,
            ("System Access", "PasswordComplexity") => policy.complexity = number(value)? != 0,
            ("System Access", "PasswordHistorySize") => policy.history = number(value)?,
            ("System Access", "LockoutBadCount") => policy.lockout_threshold = number(value)?,
            ("System Access", "ResetLockoutCount") => policy.lockout_window = number(value)?,
            ("System Access", "LockoutDuration") => policy.lockout_duration = number(value)?,
            ("System Access", "ClearTextPassword") => {
                policy.reversible_encryption = number(value)? != 0
            }
            ("Event Audit", key) => {
                let setting = setting_pair(value).ok_or(())?;
                match key {
                    "AuditSystemEvents" => audit.system = setting,
                    "AuditLogonEvents" => audit.logon = setting,
                    "AuditObjectAccess" => audit.object_access = setting,
                    "AuditPrivilegeUse" => audit.privilege_use = setting,
                    "AuditPolicyChange" => audit.policy_change = setting,
                    "AuditAccountManage" => audit.account_management = setting,
                    "AuditAccountLogon" => audit.account_logon = setting,
                    _ => {}
                }
            }
            _ => {}
        }
    }
    Ok((policy, audit))
}

/// Parses an unsigned number from a setting value.
fn number(value: &str) -> Result<u32, ()> {
    value.parse::<u32>().map_err(|_| ())
}

/// Parses a `(success, failure)` pair from a setting text.
fn setting_pair(value: &str) -> Option<(bool, bool)> {
    Some(match value {
        "NoAuditing" => (false, false),
        "Success" => (true, false),
        "Failure" => (false, true),
        "Success and Failure" => (true, true),
        _ => return None,
    })
}

/// The `auditpol` command: read and set the audit policy.
pub struct Auditpol;

impl WindowsCommand for Auditpol {
    fn name(&self) -> &'static str {
        "auditpol"
    }

    fn execute(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        match context.argv.get(1).map(String::as_str) {
            Some("/get") => self.get(context),
            Some("/set") => self.set(context),
            _ => {
                let _ = context.stderr.write(
                    b"Usage: auditpol /get /category:*\n       auditpol /get /category:<name>\n       auditpol /set /category:<name> /success:enable|disable /failure:enable|disable\n",
                );
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}

impl Auditpol {
    /// The category rows, in the real display order.
    fn rows(audit: &AuditPolicy) -> [(&'static str, (bool, bool)); 7] {
        [
            ("System", audit.system),
            ("Logon/Logoff", audit.logon),
            ("Account Management", audit.account_management),
            ("Account Logon", audit.account_logon),
            ("Policy Change", audit.policy_change),
            ("Privilege Use", audit.privilege_use),
            ("Object Access", audit.object_access),
        ]
    }

    fn category(audit: &AuditPolicy, name: &str) -> Option<(bool, bool)> {
        Self::rows(audit)
            .into_iter()
            .find(|(category, _)| category.eq_ignore_ascii_case(name))
            .map(|(_, setting)| setting)
    }

    /// `auditpol /get /category:...`.
    fn get(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let audit = context.os.audit_policy();
        let category = context
            .argv
            .iter()
            .skip(2)
            .find_map(|arg| arg.strip_prefix("/category:"))
            .map(|value| value.trim_matches('"').to_owned());
        match category {
            None => {
                let _ = context.stderr.write(b"auditpol: missing /category:\n");
                Ok(ExitStatus::FAILURE)
            }
            Some(category) if category == "*" => {
                let _ = context.stdout.write(
                    b"System audit policy\nCategory                                 Setting\n",
                );
                for (name, setting) in Self::rows(&audit) {
                    let _ = context.stdout.write(
                        format!("{:<40} {}\n", name, setting_text(setting.0, setting.1)).as_bytes(),
                    );
                }
                Ok(ExitStatus::SUCCESS)
            }
            Some(category) => {
                let Some(setting) = Self::category(&audit, &category) else {
                    let _ = context
                        .stderr
                        .write(format!("auditpol: invalid category '{category}'.\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                };
                let _ = context.stdout.write(
                    format!("System audit policy\nCategory                                 Setting\n{:<40} {}\n", category, setting_text(setting.0, setting.1))
                        .as_bytes(),
                );
                Ok(ExitStatus::SUCCESS)
            }
        }
    }

    /// `auditpol /set /category:<name> /success:... /failure:...`.
    fn set(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        // Changing the audit policy requires administrative rights.
        context.require_administrator()?;
        let mut audit = context.os.audit_policy();
        let Some(category) = context
            .argv
            .iter()
            .skip(2)
            .find_map(|arg| arg.strip_prefix("/category:"))
            .map(|value| value.trim_matches('"').to_owned())
        else {
            let _ = context.stderr.write(b"auditpol: missing /category:\n");
            return Ok(ExitStatus::FAILURE);
        };
        let parse_flag = |flag: &str| -> Option<Option<bool>> {
            context
                .argv
                .iter()
                .skip(2)
                .find_map(|arg| arg.strip_prefix(flag))
                .map(|value| match value.to_ascii_lowercase().as_str() {
                    "enable" => Some(true),
                    "disable" => Some(false),
                    _ => None,
                })
        };
        let success = parse_flag("/success:").flatten();
        let failure = parse_flag("/failure:").flatten();
        if success.is_none() && failure.is_none() {
            let _ = context
                .stderr
                .write(b"auditpol: missing /success: or /failure: setting.\n");
            return Ok(ExitStatus::FAILURE);
        }
        let rows = &mut audit;
        let row = match category.to_ascii_lowercase().as_str() {
            "system" => &mut rows.system,
            "logon/logoff" => &mut rows.logon,
            "account management" => &mut rows.account_management,
            "account logon" => &mut rows.account_logon,
            "policy change" => &mut rows.policy_change,
            "privilege use" => &mut rows.privilege_use,
            "object access" => &mut rows.object_access,
            _ => {
                let _ = context
                    .stderr
                    .write(format!("auditpol: invalid category '{category}'.\n").as_bytes());
                return Ok(ExitStatus::FAILURE);
            }
        };
        if let Some(success) = success {
            row.0 = success;
        }
        if let Some(failure) = failure {
            row.1 = failure;
        }
        context.os.set_audit_policy(audit);
        let _ = context
            .stdout
            .write(b"The command was successfully executed.\n");
        Ok(ExitStatus::SUCCESS)
    }
}

/// Reads a policy file from the machine (shared with the policy module).
pub(crate) fn read_policy_file(
    context: &WindowsCommandContext<'_>,
    path: &str,
) -> Result<Option<String>, OsError> {
    use crate::OperatingSystem as _;
    let actor = Some(context.actor);
    let normalized = crate::windows::path::normalize(path);
    let virtual_path: engine::VirtualPath = normalized
        .parse()
        .map_err(|_| crate::error::OsError::InvalidPathArgument(path.to_owned()))?;
    let Ok(object) = context.os.engine().lookup(actor, &virtual_path) else {
        return Ok(None);
    };
    Ok(context
        .os
        .engine()
        .read(actor, object)?
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()))
}

/// Writes a policy file into the machine (shared with the policy module).
pub(crate) fn write_policy_file(
    context: &mut WindowsCommandContext<'_>,
    path: &str,
    content: &[u8],
) -> Result<(), OsError> {
    use crate::OperatingSystem as _;
    let actor = Some(context.actor);
    let normalized = crate::windows::path::normalize(path);
    let virtual_path: engine::VirtualPath = normalized
        .parse()
        .map_err(|_| crate::error::OsError::InvalidPathArgument(path.to_owned()))?;
    match context.os.engine().lookup(actor, &virtual_path) {
        Ok(object) => {
            context.os.engine().write(actor, object, content.to_vec())?;
        }
        Err(_) => {
            let parent_path = virtual_path.parent().expect("file has parent").clone();
            let parent = context.os.engine().lookup(actor, &parent_path)?;
            let name = engine::Name::new(virtual_path.name().expect("file has name"))?;
            context.os.engine().create_file_with_options(
                actor,
                parent,
                name,
                Some(content.to_vec()),
                engine::CreateOptions {
                    owner: Some(engine::ActorId::new(u64::from(
                        crate::windows::ADMINISTRATOR_RID,
                    ))),
                    ..engine::CreateOptions::default()
                },
            )?;
        }
    }
    Ok(())
}
