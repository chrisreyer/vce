//! Black-box coverage for the API an external VCE application consumes.

use std::sync::{Arc, Mutex};

use vce::{
    AuditCategory, Capability, EventType, FileMode, Machine, MachineError, OsKind, PreferenceValue,
    SessionError, SessionOutcome, ShellChoice, Timestamp,
};

#[test]
fn external_application_can_configure_observe_and_drive_a_machine() {
    let machine = Machine::builder(OsKind::Linux)
        .username("admin")
        .hostname("example-host")
        .boot_time(Timestamp::from_nanos(1_700_000_000_000_000_000))
        .build()
        .unwrap();

    let writes = Arc::new(Mutex::new(0usize));
    let observed = Arc::clone(&writes);
    let subscription = machine.subscribe(None::<EventType>, move |_event| {
        *observed.lock().unwrap() += 1;
    });

    let configuration = machine.configuration();
    configuration
        .write_file("/etc/example.conf", b"secure=no\n", FileMode::FILE_644)
        .unwrap();
    let result = configuration.run("ufw enable").unwrap();
    assert!(result.success());

    let mut session = machine.session(Some(ShellChoice::Bash)).unwrap();
    assert_eq!(session.shell_name(), "bash");
    assert_eq!(
        session.execute("hostname").unwrap().stdout_text().trim(),
        "example-host"
    );
    session.execute("cd /etc").unwrap();
    assert_eq!(
        session.execute("cat example.conf").unwrap().stdout_text(),
        "secure=no\n"
    );
    assert_eq!(
        session.execute("ufw status").unwrap().stdout_text(),
        "Status: active\nTo                         Action      From\n--                         ------      ----\n"
    );

    assert_eq!(
        machine.read_file("/etc/example.conf").unwrap().unwrap(),
        b"secure=no\n"
    );
    assert!(*writes.lock().unwrap() >= 2);
    machine.unsubscribe(subscription);
}

#[test]
fn builder_identity_matches_the_account_that_sessions_authenticate() {
    let machine = Machine::builder(OsKind::Linux)
        .username("API User")
        .hostname("API Host")
        .build()
        .unwrap();

    assert_eq!(machine.default_user(), "apiuser");
    assert_eq!(machine.hostname(), "apihost");
    assert_eq!(
        machine
            .session(None)
            .unwrap()
            .execute("whoami")
            .unwrap()
            .stdout_text(),
        "apiuser\n"
    );

    assert!(matches!(
        Machine::builder(OsKind::Linux).username("root").build(),
        Err(MachineError::InvalidConfiguration(_))
    ));
    assert!(matches!(
        Machine::builder(OsKind::Linux).username("operator").build(),
        Err(MachineError::InvalidConfiguration(_))
    ));
}

#[test]
fn optional_file_read_distinguishes_absence_from_invalid_paths() {
    let machine = Machine::builder(OsKind::Linux).build().unwrap();

    assert_eq!(machine.read_file("/missing").unwrap(), None);
    assert!(machine.read_file("relative/path").is_err());
}

#[test]
fn command_output_preserves_bytes_status_stderr_and_exit() {
    let machine = Machine::builder(OsKind::Linux).build().unwrap();
    let mut session = machine.session(None).unwrap();

    let missing = session.execute("cat /does-not-exist").unwrap();
    assert!(!missing.success());
    assert!(!missing.stderr().is_empty());

    let exited = session.execute("exit 7").unwrap();
    assert_eq!(exited.status(), 7);
    assert!(exited.session_exited());
    assert!(session.execute("pwd").is_err());
}

#[test]
fn configuration_uses_the_windows_administrator_shell() {
    let machine = Machine::builder(OsKind::Windows).build().unwrap();
    let changed = machine
        .configuration()
        .run("netsh advfirewall set allprofiles state off")
        .unwrap();
    assert!(changed.success(), "{}", changed.stderr_text());

    let mut user = machine.session(Some(ShellChoice::PowerShell)).unwrap();
    let shown = user
        .execute("netsh advfirewall show allprofiles state")
        .unwrap();
    assert!(
        shown
            .stdout_text()
            .contains("State                                 OFF")
    );
}

#[test]
fn linux_account_and_file_queries_share_authoritative_state() {
    let machine = Machine::builder(OsKind::Linux).build().unwrap();
    let configuration = machine.configuration();
    let added = configuration
        .run("useradd -m -u 2002 -g staff jdoe")
        .unwrap();
    assert!(added.success(), "{}", added.stderr_text());

    let mut session = machine.session(Some(ShellChoice::Bash)).unwrap();
    assert_eq!(
        session.execute("getent passwd jdoe").unwrap().stdout_text(),
        "jdoe:x:2002:50::/home/jdoe:/bin/sh\n"
    );
    assert_eq!(
        session
            .execute("stat -c %a /etc/shadow")
            .unwrap()
            .stdout_text(),
        "640\n"
    );
    assert_eq!(
        session
            .execute("stat -c '%U %G %n' /etc/passwd")
            .unwrap()
            .stdout_text(),
        "root root /etc/passwd\n"
    );
    assert!(
        machine
            .accounts()
            .unwrap()
            .iter()
            .any(|user| user.name == "jdoe" && user.id == 2002)
    );
    assert!(machine.supports(Capability::Identity));
    assert!(machine.supports(Capability::FirewallRules));
}

#[test]
fn configuration_checked_commands_and_atomic_metadata_are_structured() {
    let machine = Machine::builder(OsKind::Linux).build().unwrap();
    let configuration = machine.configuration();
    configuration
        .write_file_with_metadata(
            "/opt/example/private.txt",
            b"secret\n",
            "demo",
            "demo",
            FileMode::FILE_600,
        )
        .unwrap();
    let metadata = machine.file_metadata("/opt/example/private.txt").unwrap();
    assert_eq!(metadata.owner, "demo");
    assert_eq!(metadata.group, "demo");
    assert_eq!(metadata.mode, FileMode::FILE_600);
    assert_eq!(metadata.size, 7);
    configuration
        .set_mode("/opt/example/private.txt", FileMode::FILE_644)
        .unwrap();
    let changed = machine.file_metadata("/opt/example/private.txt").unwrap();
    assert_eq!(changed.owner, "demo");
    assert_eq!(changed.group, "demo");
    assert_eq!(changed.mode, FileMode::FILE_644);

    let error = configuration.run_checked("cat /missing").unwrap_err();
    let MachineError::CommandFailed(output) = error else {
        panic!("expected checked command failure");
    };
    assert_ne!(output.status(), 0);
    assert!(!output.stderr().is_empty());
}

#[test]
fn session_control_reports_cancellation_and_deadlines_distinctly() {
    let machine = Machine::builder(OsKind::Linux).build().unwrap();
    let mut cancelled = machine.session(None).unwrap();
    let cancel = cancelled.control();
    cancel.cancel();
    assert!(matches!(
        cancelled.execute("pwd"),
        Err(SessionError::Cancelled)
    ));

    let mut expired = machine.session(None).unwrap();
    expired.control().set_timeout(std::time::Duration::ZERO);
    assert!(matches!(
        expired.execute("pwd"),
        Err(SessionError::DeadlineExceeded)
    ));

    let line = machine.session(None).unwrap();
    line.control().cancel();
    assert_eq!(
        line.run_line_controlled(&mut std::io::Cursor::new(b"pwd\n")),
        SessionOutcome::Cancelled
    );
    assert!(machine.supports(Capability::SessionCancellation));
}

#[test]
fn structured_processes_are_views_of_os_owned_process_state() {
    let machine = Machine::builder(OsKind::Linux).build().unwrap();
    let mut session = machine.session(None).unwrap();
    session.execute("ls /tmp").unwrap();
    let processes = machine.processes().unwrap();
    assert!(processes.iter().any(|process| {
        process.executable == "ls" && process.arguments == "/tmp" && process.state == "completed"
    }));
    assert!(machine.supports(Capability::Processes));
}

#[test]
fn windows_structured_policy_and_registry_share_native_command_state() {
    let machine = Machine::builder(OsKind::Windows).build().unwrap();
    let configuration = machine.configuration();

    let mut policy = machine.password_policy().unwrap();
    policy.min_length = 14;
    configuration.set_password_policy(&policy).unwrap();
    assert_eq!(machine.password_policy().unwrap().min_length, 14);
    let accounts = configuration.run_checked("net accounts").unwrap();
    assert!(accounts.stdout_text().lines().any(|line| {
        line.starts_with("Minimum password length:") && line.trim_end().ends_with("14")
    }));

    configuration
        .set_registry_value(
            "HKLM",
            "SOFTWARE/VCE/PublicApi",
            "Enabled",
            "REG_DWORD",
            "1",
        )
        .unwrap();
    let values = machine
        .registry_values("HKLM", "SOFTWARE/VCE/PublicApi")
        .unwrap();
    assert!(
        values
            .iter()
            .any(|value| value.name == "Enabled" && value.data == "1")
    );

    configuration
        .set_audit_policy(&[AuditCategory {
            name: "Logon/Logoff".to_owned(),
            success: true,
            failure: true,
        }])
        .unwrap();
    assert!(machine.audit_policy().unwrap().iter().any(|category| {
        category.name == "Logon/Logoff" && category.success && category.failure
    }));
    assert!(machine.supports(Capability::Registry));
}

#[test]
fn macos_structured_preferences_share_defaults_plist_state() {
    let machine = Machine::builder(OsKind::MacOS).build().unwrap();
    machine
        .configuration()
        .set_preference(
            "com.example.application",
            "Enabled",
            PreferenceValue::Boolean(true),
        )
        .unwrap();
    assert_eq!(
        machine
            .preferences("com.example.application")
            .unwrap()
            .get("Enabled"),
        Some(&PreferenceValue::Boolean(true))
    );
    let mut user = machine.session(Some(ShellChoice::Zsh)).unwrap();
    let shown = user
        .execute("defaults read com.example.application Enabled")
        .unwrap();
    assert!(shown.success(), "{}", shown.stderr_text());
    assert_eq!(shown.stdout_text(), "1\n");
    assert!(machine.supports(Capability::Preferences));
}

#[test]
fn endless_loops_end_instead_of_hanging_the_simulator() {
    let machine = Machine::builder(OsKind::Linux).build().unwrap();
    let configuration = machine.configuration();
    configuration
        .write_file(
            "/usr/local/bin/agent",
            "#!/bin/sh\nwhile true; do echo beat >> /tmp/beats; sleep 300; done\n",
            vce::FileMode::new(0o755),
        )
        .unwrap();
    let mut session = configuration.session().unwrap();
    // A backgrounded endless job returns at once, having run one pass.
    assert!(session.execute("/usr/local/bin/agent &").unwrap().success());
    assert_eq!(machine.read_file("/tmp/beats").unwrap().unwrap(), b"beat\n");
    // A foreground one stops as if interrupted.
    assert_eq!(
        session.execute("while true; do :; done").unwrap().status(),
        130
    );
}
