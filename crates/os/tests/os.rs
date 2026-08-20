//! Integration tests for the OS layer (spec §15, §10, §10.1, §52).

use engine::Error;
use os::linux::Linux;
use os::macos::MacOS;
use os::unix::UnixAttrs;
use os::unix::group::GroupId;
use os::unix::password::hash_password;
use os::unix::user::UserId;
use os::windows::Windows;
use os::{Credentials, FileMode, HostIdentity, OperatingSystem, OsError};

/// A realistic boot time: 2026-03-01T00:00:00Z in virtual nanoseconds.
const BOOT_TIME: engine::Timestamp = engine::Timestamp::from_nanos(1_772_323_200 * 1_000_000_000);

/// The fixed identity used by every test, so results are deterministic
/// regardless of the machine running the suite.
fn test_identity() -> HostIdentity {
    HostIdentity::new("demo", "demo-host")
}

fn linux() -> Linux {
    Linux::with_identity(&test_identity(), BOOT_TIME).expect("Linux boots")
}

fn macos() -> MacOS {
    MacOS::with_identity(&test_identity(), BOOT_TIME).expect("macOS boots")
}

fn demo_credentials(linux: &Linux) -> Credentials {
    linux
        .unix()
        .users()
        .authenticate("demo", "demo", linux.unix().groups())
        .expect("demo logs in")
}

fn demo_credentials_macos(macos: &MacOS) -> Credentials {
    macos
        .unix()
        .users()
        .authenticate("demo", "demo", macos.unix().groups())
        .expect("demo logs in")
}

/// Root credentials obtained through elevation (the root account itself is
/// locked; `su`/`sudo` is the only way to root).
fn root_credentials(linux: &Linux) -> Credentials {
    demo_credentials(linux)
        .elevate(UserId::ROOT, GroupId::ROOT)
        .expect("elevation to root succeeds")
}

fn read_as_root(linux: &Linux, path: &str) -> String {
    let unix = linux.unix();
    let root = root_credentials(linux);
    let file = unix
        .resolve(&root, &path.parse().expect("valid path"))
        .unwrap();
    String::from_utf8(
        unix.read_file(&root, file)
            .unwrap()
            .expect("file has content"),
    )
    .expect("utf8")
}

// ----------------------------------------------------------------------
// Identity (spec §15, §48 exemption)
// ----------------------------------------------------------------------

#[test]
fn with_identity_wires_user_and_hostname_throughout() {
    let linux = linux();
    let unix = linux.unix();
    let creds = demo_credentials(&linux);

    assert_eq!(creds.username(), "demo");
    assert_eq!(unix.environment_for(&creds).get("HOME"), Some("/home/demo"));
    assert_eq!(unix.environment_for(&creds).get("USER"), Some("demo"));
    assert_eq!(
        unix.resolve(&creds, &"/etc/hostname".parse().unwrap())
            .and_then(|file| unix.read_file(&creds, file))
            .unwrap()
            .unwrap(),
        b"demo-host".to_vec()
    );

    let macos = macos();
    macos
        .unix()
        .engine()
        .lookup(
            Some(demo_credentials_macos(&macos).actor()),
            &"/Users/demo".parse().unwrap(),
        )
        .expect("macOS uses the same identity");
}

#[test]
fn reserved_identities_skip_the_standard_user() {
    let reserved = HostIdentity::new("root", "root-host");
    let linux = Linux::with_identity(&reserved, BOOT_TIME).expect("Linux boots");
    assert_eq!(linux.unix().users().users().len(), 1, "only root exists");

    let windows = Windows::with_identity(&reserved, BOOT_TIME).expect("Windows boots");
    assert_eq!(
        windows.users().users().len(),
        1,
        "only Administrator exists"
    );
}

// ----------------------------------------------------------------------
// Boot and layout (spec §15)
// ----------------------------------------------------------------------

#[test]
fn linux_boots_with_expected_layout() {
    let linux = linux();
    let unix = linux.unix();
    let creds = demo_credentials(&linux);

    for path in [
        "/etc",
        "/etc/passwd",
        "/home",
        "/home/demo",
        "/tmp",
        "/proc",
        "/usr/bin",
        "/var/log",
    ] {
        unix.resolve(&creds, &path.parse().unwrap()).expect(path);
    }
    let os_release = unix
        .resolve(&creds, &"/etc/os-release".parse().unwrap())
        .and_then(|file| unix.read_file(&creds, file))
        .unwrap()
        .unwrap();
    let os_release = String::from_utf8(os_release).unwrap();
    assert!(os_release.contains("PRETTY_NAME=\"Ubuntu 24.04 LTS\""));
    assert!(os_release.contains("ID=ubuntu"));
}

#[test]
fn macos_boots_with_expected_layout() {
    let macos = macos();
    let unix = macos.unix();
    let creds = demo_credentials_macos(&macos);

    for path in [
        "/Applications",
        "/System/Library",
        "/Library",
        "/Users/demo",
        "/Volumes",
        "/usr/bin",
        "/private/etc",
    ] {
        unix.resolve(&creds, &path.parse().unwrap()).expect(path);
    }
    let plist = unix
        .resolve(
            &creds,
            &"/System/Library/CoreServices/SystemVersion.plist"
                .parse()
                .unwrap(),
        )
        .and_then(|file| unix.read_file(&creds, file))
        .unwrap()
        .unwrap();
    let plist = String::from_utf8(plist).unwrap();
    assert!(plist.contains("<key>ProductName</key>"));
    assert!(plist.contains("<string>macOS</string>"));
    assert!(plist.contains("<string>15.3.1</string>"));
}

#[test]
fn etc_files_are_real_views_of_the_databases() {
    let linux = linux();
    let passwd = read_as_root(&linux, "/etc/passwd");
    assert!(passwd.starts_with("root:x:0:0:root:/root:/bin/bash\n"));
    assert!(passwd.contains("demo:x:1000:1000:demo:/home/demo:/bin/bash\n"));

    let group_file = read_as_root(&linux, "/etc/group");
    assert!(group_file.contains("sudo:x:27:demo\n"));

    let shadow = read_as_root(&linux, "/etc/shadow");
    let root_line = shadow
        .lines()
        .find(|line| line.starts_with("root:"))
        .expect("root shadow line");
    assert!(root_line.starts_with("root:!:"), "root must be locked");
    let demo_line = shadow
        .lines()
        .find(|line| line.starts_with("demo:"))
        .expect("demo shadow line");
    assert!(
        demo_line.contains(&hash_password("demo")),
        "shadow stores the password hash"
    );
    assert!(!demo_line.contains(":demo:"), "no plaintext in shadow");
}

// ----------------------------------------------------------------------
// Authentication (spec §10.1)
// ----------------------------------------------------------------------

#[test]
fn authentication_validates_passwords() {
    let linux = linux();
    let unix = linux.unix();

    let creds = unix
        .users()
        .authenticate("demo", "demo", unix.groups())
        .unwrap();
    assert_eq!(creds.username(), "demo");
    assert_eq!(creds.effective_uid(), UserId::new(1000));

    assert!(matches!(
        unix.users().authenticate("demo", "wrong", unix.groups()),
        Err(OsError::AuthenticationFailed(_))
    ));
    assert!(matches!(
        unix.users().authenticate("ghost", "demo", unix.groups()),
        Err(OsError::AuthenticationFailed(_))
    ));
    assert!(matches!(
        unix.users().authenticate("root", "anything", unix.groups()),
        Err(OsError::LockedAccount(_))
    ));
}

#[test]
fn macos_authentication_uses_its_own_accounts() {
    let macos = macos();
    let unix = macos.unix();
    let creds = unix
        .users()
        .authenticate("demo", "demo", unix.groups())
        .unwrap();
    assert_eq!(creds.username(), "demo");
    assert_eq!(creds.effective_uid(), UserId::new(501));
    assert!(matches!(
        unix.users().authenticate("ubuntu", "ubuntu", unix.groups()),
        Err(OsError::AuthenticationFailed(_))
    ));
}

// ----------------------------------------------------------------------
// Policy enforcement (spec §10)
// ----------------------------------------------------------------------

#[test]
fn permissions_are_enforced() {
    let linux = linux();
    let unix = linux.unix();
    let creds = demo_credentials(&linux);

    unix.resolve(&creds, &"/etc/passwd".parse().unwrap())
        .expect("demo can read world-readable /etc/passwd");

    let shadow = unix
        .resolve(&root_credentials(&linux), &"/etc/shadow".parse().unwrap())
        .unwrap();
    assert!(matches!(
        unix.read_file(&creds, shadow),
        Err(OsError::Engine(Error::NotAuthorized { .. }))
    ));

    let etc = unix.resolve(&creds, &"/etc".parse().unwrap()).unwrap();
    assert!(matches!(
        unix.create_file(
            &creds,
            etc,
            engine::Name::new("x").unwrap(),
            None,
            os::FileMode::new(0o644)
        ),
        Err(OsError::Engine(Error::NotAuthorized { .. }))
    ));

    let home = unix
        .resolve(&creds, &"/home/demo".parse().unwrap())
        .unwrap();
    let file = unix
        .create_file(
            &creds,
            home,
            engine::Name::new("notes.txt").unwrap(),
            Some(b"hi".to_vec()),
            os::FileMode::new(0o644),
        )
        .expect("demo can write in its own home");
    assert_eq!(unix.read_file(&creds, file).unwrap(), Some(b"hi".to_vec()));
    let attrs = unix.attrs(file).unwrap();
    assert_eq!(
        attrs,
        UnixAttrs {
            mode: FileMode::new(0o644),
            gid: GroupId::new(1000),
        }
    );
}

#[test]
fn move_and_delete_require_ownership() {
    let linux = linux();
    let unix = linux.unix();
    let root = root_credentials(&linux);
    let tmp = unix.resolve(&root, &"/tmp".parse().unwrap()).unwrap();

    let root_file = unix
        .create_file(
            &root,
            tmp,
            engine::Name::new("root.txt").unwrap(),
            None,
            FileMode::new(0o600),
        )
        .expect("root can create in /tmp");

    let creds = demo_credentials(&linux);
    assert!(
        matches!(
            unix.engine().delete(Some(creds.actor()), root_file),
            Err(Error::NotAuthorized { .. })
        ),
        "a user cannot delete another user's file"
    );

    let demo_file = unix
        .create_file(
            &creds,
            tmp,
            engine::Name::new("mine.txt").unwrap(),
            None,
            FileMode::new(0o600),
        )
        .expect("demo can create in /tmp");
    unix.engine()
        .delete(Some(creds.actor()), demo_file)
        .expect("demo can delete its own file");
}

#[test]
fn elevated_credentials_gain_root_access() {
    let linux = linux();
    let unix = linux.unix();
    let creds = demo_credentials(&linux);
    assert!(!creds.is_root());

    let root = creds.elevate(UserId::ROOT, GroupId::ROOT).unwrap();
    assert!(root.is_root());
    assert_eq!(root.username(), "demo", "elevation keeps the real identity");

    let shadow = unix
        .resolve(&root, &"/etc/shadow".parse().unwrap())
        .unwrap();
    unix.read_file(&root, shadow)
        .expect("elevated credentials can read /etc/shadow");
}

#[test]
fn chmod_and_chown_follow_unix_semantics() {
    let linux = linux();
    let unix = linux.unix();
    let creds = demo_credentials(&linux);
    let root = root_credentials(&linux);

    let home = unix
        .resolve(&creds, &"/home/demo".parse().unwrap())
        .unwrap();
    let secret = unix
        .create_file(
            &creds,
            home,
            engine::Name::new("secret.txt").unwrap(),
            Some(b"top".to_vec()),
            FileMode::new(0o600),
        )
        .expect("demo creates a private file");

    unix.read_file(&root, secret)
        .expect("root bypasses permission bits");

    unix.chmod(&creds, secret, FileMode::new(0o644))
        .expect("owner can chmod");
    assert_eq!(unix.attrs(secret).unwrap().mode, FileMode::new(0o644));

    assert!(
        matches!(
            unix.chown(&creds, secret, Some(UserId::new(0)), None),
            Err(OsError::Engine(Error::NotAuthorized { .. }))
        ),
        "only root may chown"
    );

    unix.chown(&root, secret, Some(UserId::new(0)), None)
        .expect("root can chown");
    unix.chmod(&root, secret, FileMode::new(0o600))
        .expect("root can chmod");
    assert!(
        matches!(
            unix.read_file(&creds, secret),
            Err(OsError::Engine(Error::NotAuthorized { .. }))
        ),
        "after chown+chmod to root, demo loses access"
    );
}

// ----------------------------------------------------------------------
// Environment and PATH (spec §15)
// ----------------------------------------------------------------------

#[test]
fn linux_path_entries_resolve_to_directories() {
    let linux = linux();
    let unix = linux.unix();
    let creds = demo_credentials(&linux);
    let environment = unix.environment_for(&creds);
    assert_eq!(environment.get("HOME"), Some("/home/demo"));
    assert_eq!(environment.get("USER"), Some("demo"));

    let entries = environment.path_entries();
    assert!(!entries.is_empty());
    for entry in &entries {
        unix.resolve(&creds, entry)
            .unwrap_or_else(|_| panic!("PATH entry {entry} resolves"));
    }
}

// ----------------------------------------------------------------------
// Windows foundation
// ----------------------------------------------------------------------

#[test]
fn windows_boots_with_layout_users_and_policy() {
    let windows = Windows::with_identity(&test_identity(), BOOT_TIME).expect("Windows boots");
    let engine = windows.engine();

    let admin = windows.session("Administrator").unwrap();
    for path in [
        "/Windows",
        "/Windows/System32",
        "/Program Files",
        "/Users/Administrator",
        "/Users/demo",
    ] {
        let path: engine::VirtualPath = path.parse().unwrap();
        engine
            .lookup(Some(admin), &path)
            .unwrap_or_else(|_| panic!("path {path} resolves"));
    }

    let demo = windows
        .session("demo")
        .expect("the host user has an account");
    assert_eq!(demo, engine::ActorId::new(1001));

    assert!(matches!(
        windows.session("ghost"),
        Err(OsError::UnknownUser(_))
    ));

    let environment = windows.environment();
    assert!(
        environment
            .get(os::environment::PATH_KEY)
            .is_some_and(|value| value.contains("C:/Windows"))
    );
    assert_eq!(environment.get("COMPUTERNAME"), Some("demo-host"));

    let root = engine.root();
    let unknown_actor = Some(engine::ActorId::new(999));
    assert!(
        matches!(
            engine.create_directory(unknown_actor, root, engine::Name::new("x").unwrap()),
            Err(Error::NotAuthorized { .. })
        ),
        "unknown accounts are denied"
    );
    engine
        .create_directory(Some(admin), root, engine::Name::new("x").unwrap())
        .expect("the administrator can act");
}
