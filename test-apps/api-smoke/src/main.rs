//! A deliberately small external-style application that exercises the public
//! `vce` crate boundary across every OS profile.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use vce::{
    AccessClass, AuditCategory, Capability, FileMode, Machine, MachineError, OsKind, Permission,
    PreferenceValue, ShellChoice, Timestamp,
};

fn main() -> Result<(), MachineError> {
    run_all()
}

fn run_all() -> Result<(), MachineError> {
    exercise_linux()?;
    exercise_macos()?;
    exercise_windows()?;
    Ok(())
}

fn exercise_linux() -> Result<(), MachineError> {
    let machine = Machine::builder(OsKind::Linux)
        .username("API User")
        .hostname("API Host")
        .boot_time(Timestamp::from_nanos(10))
        .build()?;
    assert_eq!(machine.default_user(), "apiuser");
    assert_eq!(machine.hostname(), "APIHost");
    assert_eq!(machine.os_kind(), OsKind::Linux);
    assert!(machine.supports(Capability::Identity));
    assert!(machine.supports(Capability::Services));
    assert!(machine.supports(Capability::FirewallRules));
    assert!(!machine.supports(Capability::Registry));
    assert_eq!(machine.read_file("/not-present")?, None);

    let writes = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&writes);
    let subscription = machine.subscribe(None, move |_| {
        observed.fetch_add(1, Ordering::Relaxed);
    });

    let configuration = machine.configuration();
    configuration.write_file("/opt/api-smoke/state", b"one\n", FileMode::new(0o640))?;
    configuration.append_file("/opt/api-smoke/state", b"two\n")?;
    let metadata = machine.file_metadata("/opt/api-smoke/state")?;
    assert_eq!(metadata.owner, "root");
    assert_eq!(metadata.mode, FileMode::new(0o640));
    assert!(metadata.mode.allows(AccessClass::Owner, Permission::Write));
    assert!(!metadata.mode.allows(AccessClass::Other, Permission::Read));
    assert_eq!(metadata.size, 8);
    assert_eq!(
        machine.read_file("/opt/api-smoke/state")?,
        Some(b"one\ntwo\n".to_vec())
    );
    assert!(writes.load(Ordering::Relaxed) > 0);
    machine.unsubscribe(subscription);

    machine.add_group("reviewers", 2200)?;
    machine.add_user(
        "reviewer",
        2200,
        2200,
        "API Reviewer",
        "/home/reviewer",
        "/bin/bash",
        "reviewer",
    )?;
    machine.add_user_to_group("reviewer", "staff")?;
    assert!(machine.user_exists("reviewer"));
    assert!(machine.user_in_group("reviewer", "reviewers"));
    assert!(machine.user_in_group("reviewer", "staff"));
    assert!(
        machine
            .accounts()?
            .iter()
            .any(|account| account.name == "reviewer")
    );

    configuration.run_checked("ufw enable")?;
    configuration.run_checked("ufw allow 443/tcp")?;
    assert!(machine.firewall_enabled()?);
    assert!(
        machine
            .firewall_rules()?
            .iter()
            .any(|rule| { rule.port == 443 && rule.protocol == "tcp" && rule.action == "allow" })
    );

    machine.install_service("api-smoke.service", "API smoke service", "active", true)?;
    assert!(machine.services()?.iter().any(|service| {
        service.name == "api-smoke.service"
            && service.state == "active"
            && service.start_type == "enabled"
    }));

    let start = machine.time();
    machine.advance_time(Duration::from_secs(2));
    assert_eq!(machine.time().as_nanos(), start.as_nanos() + 2_000_000_000);

    let mut session = machine.session(Some(ShellChoice::Bash))?;
    session.execute("cd /opt/api-smoke")?;
    assert_eq!(session.execute("pwd")?.stdout_text(), "/opt/api-smoke\n");
    assert_eq!(
        session
            .execute_with_input("cat", b"input-through-api\n")?
            .stdout_text(),
        "input-through-api\n"
    );
    assert!(machine.login("apiuser", "wrong", None).is_err());
    Ok(())
}

fn exercise_macos() -> Result<(), MachineError> {
    let machine = Machine::builder(OsKind::MacOS)
        .username("designer")
        .hostname("studio")
        .build()?;
    assert_eq!(machine.display_name(), "macOS");
    assert!(machine.supports(Capability::Preferences));
    assert!(!machine.supports(Capability::Services));
    assert!(matches!(
        machine.require(Capability::Registry),
        Err(MachineError::UnsupportedCapability {
            capability: Capability::Registry,
            os: OsKind::MacOS,
        })
    ));

    let configuration = machine.configuration();
    configuration.set_preference(
        "com.example.api-smoke",
        "Name",
        PreferenceValue::String("VCE & API <smoke>".to_owned()),
    )?;
    configuration.set_preference(
        "com.example.api-smoke",
        "Retries",
        PreferenceValue::Integer(3),
    )?;
    configuration.set_preference(
        "com.example.api-smoke",
        "Enabled",
        PreferenceValue::Boolean(true),
    )?;
    let preferences = machine.preferences("com.example.api-smoke")?;
    assert_eq!(
        preferences.get("Name"),
        Some(&PreferenceValue::String("VCE & API <smoke>".to_owned()))
    );
    assert_eq!(
        preferences.get("Retries"),
        Some(&PreferenceValue::Integer(3))
    );

    let mut session = machine.session(None)?;
    assert_eq!(session.shell_name(), "zsh");
    assert_eq!(
        session
            .execute("defaults read com.example.api-smoke Name")?
            .stdout_text(),
        "VCE & API <smoke>\n"
    );
    Ok(())
}

fn exercise_windows() -> Result<(), MachineError> {
    let machine = Machine::builder(OsKind::Windows)
        .username("operator")
        .hostname("workstation")
        .build()?;
    assert_eq!(machine.display_name(), "Windows 10 Pro");
    assert!(machine.supports(Capability::Registry));
    assert!(machine.supports(Capability::AuthenticationPolicy));
    assert!(!machine.supports(Capability::FileMetadata));

    let configuration = machine.configuration();
    configuration.set_registry_value(
        "HKLM",
        "SOFTWARE/VCE/ApiSmoke",
        "Enabled",
        "REG_DWORD",
        "1",
    )?;
    assert!(
        machine
            .registry_values("HKLM", "SOFTWARE/VCE/ApiSmoke")?
            .iter()
            .any(|value| value.name == "Enabled" && value.data == "1")
    );

    let mut policy = machine.password_policy()?;
    policy.min_length = 15;
    configuration.set_password_policy(&policy)?;
    assert_eq!(machine.password_policy()?.min_length, 15);
    configuration.set_audit_policy(&[AuditCategory {
        name: "System".to_owned(),
        success: true,
        failure: false,
    }])?;
    assert!(
        machine
            .audit_policy()?
            .iter()
            .any(|category| category.name == "System" && category.success && !category.failure)
    );

    let mut powershell = machine.session(None)?;
    assert_eq!(powershell.shell_name(), "powershell");
    powershell.execute("cd C:\\Windows")?;
    assert_eq!(
        powershell.execute("pwd")?.stdout_text(),
        "\nPath\n----\nC:\\Windows\n\n"
    );

    let mut cmd = machine.session(Some(ShellChoice::Cmd))?;
    assert_eq!(cmd.shell_name(), "cmd");
    assert!(
        cmd.execute("ver")?
            .stdout_text()
            .contains("Microsoft Windows")
    );
    assert!(
        configuration
            .write_file("C:/temp/file", b"x", FileMode::FILE_644)
            .is_err()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn public_api_smoke_app_runs() {
        super::run_all().unwrap();
    }
}
