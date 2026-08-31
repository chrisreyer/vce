//! Black-box coverage for the API an external VCE application consumes.

use std::sync::{Arc, Mutex};

use vce::{EventType, FileMode, Machine, OsKind, ShellChoice, Timestamp};

#[test]
fn external_application_can_configure_observe_and_drive_a_machine() {
    let machine = Machine::builder(OsKind::Linux)
        .username("admin")
        .hostname("training-host")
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
        .write_file("/etc/training.conf", b"secure=no\n", FileMode::FILE_644)
        .unwrap();
    let result = configuration.run("ufw enable").unwrap();
    assert!(result.success());

    let mut session = machine.session(Some(ShellChoice::Bash)).unwrap();
    assert_eq!(session.shell_name(), "bash");
    assert_eq!(
        session.execute("hostname").unwrap().stdout_text().trim(),
        "training-host"
    );
    session.execute("cd /etc").unwrap();
    assert_eq!(
        session.execute("cat training.conf").unwrap().stdout_text(),
        "secure=no\n"
    );
    assert_eq!(
        session.execute("ufw status").unwrap().stdout_text(),
        "Status: active\nTo                         Action      From\n--                         ------      ----\n"
    );

    assert_eq!(
        machine.read_file("/etc/training.conf").unwrap().unwrap(),
        b"secure=no\n"
    );
    assert!(*writes.lock().unwrap() >= 2);
    machine.unsubscribe(subscription);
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
