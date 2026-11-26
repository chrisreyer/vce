//! Integration tests for the OS layer.

use engine::{self, Error};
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

/// Reads a file as root on macOS (root is reached by elevation, like the
/// Linux helper).
fn read_root_macos(macos: &MacOS, path: &str) -> String {
    let unix = macos.unix();
    let root = demo_credentials_macos(macos)
        .elevate(UserId::ROOT, GroupId::ROOT)
        .expect("elevation to root succeeds");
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
// Identity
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
    assert!(
        linux.unix().users().by_name("demo").is_none(),
        "the standard user is skipped for a reserved identity"
    );
    assert!(linux.unix().users().by_name("root").is_some());
    assert!(
        linux.unix().users().by_name("daemon").is_some(),
        "system accounts ship with the OS regardless of identity"
    );

    let windows = Windows::with_identity(&reserved, BOOT_TIME).expect("Windows boots");
    assert!(
        windows.users().by_name("demo").is_none(),
        "the standard user is skipped for a reserved identity"
    );
    // Built-in service accounts ship with the OS on every install.
    assert!(windows.users().by_name("Guest").is_some());
    assert!(windows.users().by_name("DefaultAccount").is_some());
    assert!(windows.users().by_name("WDAGUtilityAccount").is_some());
}

// ----------------------------------------------------------------------
// Boot and layout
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
    assert!(plist.contains("<string>26.5.1</string>"));
}

#[test]
fn macos_fresh_state_matches_a_real_machine() {
    let macos = macos();
    let unix = macos.unix();

    // `/etc/passwd` is the static system-account file: the Open Directory
    // note header and `*` hashes, no interactive user. There is no
    // `/etc/shadow` on macOS.
    let passwd = read_root_macos(&macos, "/etc/passwd");
    assert!(passwd.starts_with("##\n# User Database\n"));
    assert!(passwd.contains("nobody:*:-2:-2"), "system accounts present");
    assert!(passwd.contains("_sshd:*:75:75"), "service accounts present");
    assert!(
        !passwd.contains("demo:"),
        "users live in Open Directory, not passwd"
    );
    let shadow = unix.engine().lookup(
        Some(os::unix::user::UserId::ROOT.actor_id()),
        &"/etc/shadow".parse().unwrap(),
    );
    assert!(shadow.is_err(), "macOS has no /etc/shadow");

    // The host-name state is the SystemConfiguration preferences, not
    // `/etc/hostname`, and `hostname` reads it.
    let hostname_file = read_root_macos(
        &macos,
        "/Library/Preferences/SystemConfiguration/preferences.plist",
    );
    assert!(hostname_file.contains("<key>HostName</key>"));
    assert!(
        unix.engine()
            .lookup(
                Some(os::unix::user::UserId::ROOT.actor_id()),
                &"/etc/hostname".parse().unwrap(),
            )
            .is_err()
    );
    assert_eq!(os::unix::unix_os::hostname(unix), "demo-host");

    // A fresh install has the user library and the launchd/preference
    // homes, all empty of third-party state.
    for path in [
        "/Users/demo/Library",
        "/Users/demo/Library/Preferences",
        "/Users/demo/Library/LaunchAgents",
        "/Library/LaunchDaemons",
        "/Library/Preferences",
        "/System/Library/LaunchDaemons",
    ] {
        unix.resolve(&demo_credentials_macos(&macos), &path.parse().unwrap())
            .expect(path);
    }
    // The firewall and FileVault are off on a fresh install: no alf plist,
    // no recovery-key record.
    assert!(
        unix.engine()
            .lookup(
                Some(os::unix::user::UserId::ROOT.actor_id()),
                &"/Library/Preferences/com.apple.alf.plist".parse().unwrap(),
            )
            .is_err()
    );
    assert!(
        unix.engine()
            .lookup(
                Some(os::unix::user::UserId::ROOT.actor_id()),
                &"/var/db/FileVaultPRK.plist".parse().unwrap(),
            )
            .is_err()
    );
}

#[test]
fn macos_top_level_links_point_into_private() {
    // A real macOS: /etc, /tmp, and /var are symbolic links into
    // /private, and everything through them resolves.
    let macos = macos();
    let unix = macos.unix();
    let engine = unix.engine();
    let actor = Some(os::unix::user::UserId::ROOT.actor_id());

    for (link, target) in [
        ("/etc", "/private/etc"),
        ("/tmp", "/private/tmp"),
        ("/var", "/private/var"),
    ] {
        let link_path: engine::VirtualPath = link.parse().unwrap();
        let target_path: engine::VirtualPath = target.parse().unwrap();
        let linked = engine.lookup(actor, &link_path).unwrap();
        let target_object = engine.lookup(actor, &target_path).unwrap();
        assert_eq!(linked, target_object, "{link} resolves to {target}");
        let no_follow = engine.lookup_no_follow(actor, &link_path).unwrap();
        assert!(
            engine.is_link(actor, no_follow).unwrap(),
            "{link} is a symbolic link"
        );
        assert_eq!(
            engine.read_link(actor, no_follow).unwrap(),
            Some(target.to_owned())
        );
    }

    // Files through the links read like the real machine.
    let hosts = read_root_macos(&macos, "/etc/hosts");
    assert!(hosts.contains("127.0.0.1\tlocalhost"));
    assert!(
        unix.engine()
            .lookup(actor, &"/var/log/audit.log".parse().unwrap())
            .is_ok(),
        "the audit log resolves through /var"
    );
}

#[test]
fn systemd_wants_entries_are_symlinks_to_the_unit_definitions() {
    let linux = linux();
    let unix = linux.unix();
    let engine = unix.engine();
    let actor = Some(os::unix::user::UserId::ROOT.actor_id());

    let services = unix.service_state().unwrap();
    services
        .install_unit(actor, "testlink", "A test unit", "inactive", true)
        .unwrap();

    let wants: engine::VirtualPath = "/etc/systemd/system/multi-user.target.wants/testlink.service"
        .parse()
        .unwrap();
    let entry = engine.lookup_no_follow(actor, &wants).unwrap();
    assert!(
        engine.is_link(actor, entry).unwrap(),
        "systemctl enable creates a symlink, like real systemd"
    );
    assert_eq!(
        engine.read_link(actor, entry).unwrap(),
        Some("/lib/systemd/system/testlink.service".to_owned())
    );
    let definition = engine
        .lookup(
            actor,
            &"/lib/systemd/system/testlink.service".parse().unwrap(),
        )
        .unwrap();
    assert!(engine.read(actor, definition).unwrap().is_some());
    // Disabling removes the link, not the definition.
    services
        .set_start_type(actor, "testlink", "disabled")
        .unwrap();
    assert!(engine.lookup(actor, &wants).is_err());
    assert!(
        engine
            .lookup(
                actor,
                &"/lib/systemd/system/testlink.service".parse().unwrap()
            )
            .is_ok()
    );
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
// Authentication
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
// Policy enforcement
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

#[test]
fn directory_traversal_requires_search_permission() {
    let linux = linux();
    let unix = linux.unix();
    let creds = demo_credentials(&linux);
    let root = root_credentials(&linux);

    // Ubuntu ships /root as 0700 root-owned; a file inside is unreachable
    // even when the file itself is world-readable, because resolution needs
    // search permission on every directory component.
    let root_dir = unix.resolve(&root, &"/root".parse().unwrap()).unwrap();
    let secret = unix
        .create_file(
            &root,
            root_dir,
            engine::Name::new("secret.txt").unwrap(),
            Some(b"top".to_vec()),
            FileMode::new(0o644),
        )
        .expect("root creates a file in /root");

    assert!(
        matches!(
            unix.resolve(&creds, &"/root/secret.txt".parse().unwrap()),
            Err(OsError::Engine(Error::NotAuthorized { .. }))
        ),
        "a 0700 directory blocks read-through regardless of the file's own mode"
    );

    // Opening the search bit restores reachability (real Unix semantics).
    unix.chmod(&root, root_dir, FileMode::DIR_755)
        .expect("root can chmod");
    unix.resolve(&creds, &"/root/secret.txt".parse().unwrap())
        .expect("a searchable directory permits traversal");
    unix.read_file(&root, secret)
        .expect("root reads through any directory mode");
}

// ----------------------------------------------------------------------
// Environment and PATH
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

    // The built-in Administrator is disabled (it cannot log on); the
    // filesystem operations here run as that account's identity directly.
    let admin = engine::ActorId::new(500);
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
        .authenticate("demo", "demo")
        .expect("the host user has an account");
    assert_eq!(demo, engine::ActorId::new(1001));

    assert!(matches!(
        windows.authenticate("ghost", ""),
        Err(OsError::AuthenticationFailed(_))
    ));

    let environment = windows.environment();
    assert!(
        environment
            .get(os::environment::PATH_KEY)
            .is_some_and(|value| value.contains("/Windows/System32"))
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

#[test]
fn windows_groups_and_policy_are_registry_state() {
    // The local groups, password policy, and audit policy must be
    // observable through the registry — the same state `reg query` and
    // `secedit` read — never hidden in memory.
    let windows = Windows::with_identity(&test_identity(), BOOT_TIME).expect("Windows boots");
    let admin = engine::ActorId::new(500);
    let registry = windows.registry().expect("registry access");

    // Boot seeds the standard groups; `net localgroup` and the registry
    // agree.
    let names = registry
        .key(Some(admin), "HKLM", "SAM/SAM/Domains/Account/Groups/Names")
        .unwrap()
        .expect("groups key exists");
    let mut group_names = registry.subkeys(Some(admin), names).unwrap();
    group_names.sort();
    assert_eq!(group_names, ["Administrators", "Guests", "Users"]);

    // A membership change made through the API is visible in the
    // registry, and a registry edit is visible through the API.
    assert!(
        windows
            .set_group_member("Administrators", "demo", true)
            .unwrap()
    );
    let administrators = registry
        .key(
            Some(admin),
            "HKLM",
            "SAM/SAM/Domains/Account/Groups/Names/Administrators",
        )
        .unwrap()
        .expect("Administrators key exists");
    let members = registry
        .value(Some(admin), administrators, "Members")
        .unwrap()
        .expect("Members value exists");
    assert!(members.data.lines().any(|line| line == "demo"));

    // The policy is registry DWORDs: `secedit /export` writes the same
    // names the registry carries.
    let policy_key = registry
        .key(Some(admin), "HKLM", "SAM/SAM/Domains/Account")
        .unwrap()
        .expect("policy key exists");
    let max_age = registry
        .value(Some(admin), policy_key, "MaximumPasswordAge")
        .unwrap()
        .expect("MaximumPasswordAge exists");
    assert_eq!(max_age.data, "42");
    windows.set_policy(os::windows::PasswordPolicy {
        min_length: 8,
        ..os::windows::PasswordPolicy::default()
    });
    let min_length = registry
        .value(Some(admin), policy_key, "MinimumPasswordLength")
        .unwrap()
        .expect("MinimumPasswordLength exists");
    assert_eq!(min_length.data, "8");

    // The audit policy is a bitmask per category under SECURITY.
    let audit_key = registry
        .key(Some(admin), "HKLM", "SECURITY/Policy/PolAdtEv")
        .unwrap()
        .expect("audit key exists");
    let system = registry
        .value(Some(admin), audit_key, "AuditSystemEvents")
        .unwrap()
        .expect("AuditSystemEvents exists");
    assert_eq!(system.data, "0");
    let mut audit = windows.audit_policy();
    audit.logon = (true, true);
    windows.set_audit_policy(audit);
    let logon = registry
        .value(Some(admin), audit_key, "AuditLogonEvents")
        .unwrap()
        .expect("AuditLogonEvents exists");
    assert_eq!(logon.data, "3");
}

#[test]
fn windows_services_shares_users_and_firewall_are_registry_state() {
    // Everything an IT professional inspects on Windows lives in the
    // registry: services, shares, accounts, and the firewall policy.
    let windows = Windows::with_identity(&test_identity(), BOOT_TIME).expect("Windows boots");
    let admin = Some(engine::ActorId::new(500));
    let registry = windows.registry().expect("registry access");

    // Services: the SCM database is the registry service keys.
    let term = registry
        .key(
            admin,
            "HKLM",
            "SYSTEM/CurrentControlSet/Services/TermService",
        )
        .unwrap()
        .expect("TermService key exists");
    let display = registry
        .value(admin, term, "DisplayName")
        .unwrap()
        .expect("DisplayName exists");
    assert_eq!(display.data, "Remote Desktop Services");
    let start = registry
        .value(admin, term, "Start")
        .unwrap()
        .expect("Start exists");
    assert_eq!(start.data, "3", "TermService is demand start");
    let services = windows.service_state().expect("service state");
    let term_object = services
        .find("termService")
        .unwrap()
        .expect("case-insensitive find");
    assert_eq!(
        services.display_name(term_object),
        "Remote Desktop Services"
    );
    assert_eq!(services.start_type(term_object), "demand");
    services.set_start_type(term_object, "disabled").unwrap();
    let start = registry
        .value(admin, term, "Start")
        .unwrap()
        .expect("Start exists");
    assert_eq!(start.data, "4", "sc config writes the registry Start value");

    // Shares: the share table is the registry share values.
    let shares = registry
        .key(
            admin,
            "HKLM",
            "SYSTEM/CurrentControlSet/Services/LanmanServer/Shares",
        )
        .unwrap()
        .expect("shares key exists");
    let c_share = registry
        .value(admin, shares, "C$")
        .unwrap()
        .expect("C$ share exists");
    assert!(
        c_share.data.lines().any(|line| line == "Path=C:\\"),
        "share value carries the real Path line: {}",
        c_share.data
    );

    // Users: the account cache is persisted in the SAM hive, in the main
    // tree where the state lives on a real machine.
    let demo = registry
        .key(admin, "HKLM", "SAM/SAM/Domains/Account/Users/Names/demo")
        .unwrap()
        .expect("demo SAM key exists");
    let rid = registry
        .value(admin, demo, "RID")
        .unwrap()
        .expect("RID exists");
    assert_eq!(rid.data, "1001");
    let sam_hive = windows
        .engine()
        .lookup(admin, &"/Windows/System32/Config/SAM".parse().unwrap())
        .expect("the SAM hive is a real directory in the main tree");
    let _ = sam_hive;

    // Firewall: the policy is the registry EnableFirewall value.
    let profile = registry
        .key(
            admin,
            "HKLM",
            "SYSTEM/CurrentControlSet/Services/SharedAccess/Parameters/FirewallPolicy/StandardProfile",
        )
        .unwrap()
        .expect("firewall profile key exists");
    let enabled = registry
        .value(admin, profile, "EnableFirewall")
        .unwrap()
        .expect("EnableFirewall exists");
    assert_eq!(enabled.data, "1");
    windows.firewall().unwrap().set_enabled(false).unwrap();
    let enabled = registry
        .value(admin, profile, "EnableFirewall")
        .unwrap()
        .expect("EnableFirewall exists");
    assert_eq!(enabled.data, "0", "netsh writes the registry policy");
}

// ----------------------------------------------------------------------
// Commands against real state
// ----------------------------------------------------------------------

use os::runtime::{CommandRuntime, ExitStatus};
use os::{Command, CommandContext};

fn demo_launch(
    linux: &Linux,
    command: impl Fn(&mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError>,
    argv: Vec<String>,
    stdin_bytes: &[u8],
) -> (String, String) {
    let demo = demo_credentials(linux);
    let mut stdout = engine::BytesOutput::new();
    let mut stderr = engine::BytesOutput::new();
    let mut stdin = engine::BytesInput::new(stdin_bytes.to_vec());
    let mut argv = argv;
    argv.insert(0, "cmd".to_owned());
    let mut context = CommandContext {
        os: linux.unix(),
        credentials: &demo,
        cwd: &"/home/demo".parse().unwrap(),
        argv: &argv,
        environment: &linux.unix().environment_for(&demo),
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
        terminal: None,
        launcher: None,
    };
    let _ = command(&mut context).unwrap();
    (
        String::from_utf8(stdout.into_bytes()).unwrap(),
        String::from_utf8(stderr.into_bytes()).unwrap(),
    )
}

/// Runs a command on macOS as the given credentials, capturing output.
fn macos_launch(
    macos: &MacOS,
    credentials: &Credentials,
    command: impl Fn(&mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError>,
    argv: Vec<String>,
) -> (String, String) {
    let unix = macos.unix();
    let mut stdout = engine::BytesOutput::new();
    let mut stderr = engine::BytesOutput::new();
    let mut stdin = engine::BytesInput::new(Vec::new());
    let mut argv = argv;
    argv.insert(0, "cmd".to_owned());
    let mut context = CommandContext {
        os: unix,
        credentials,
        cwd: &"/Users/demo".parse().unwrap(),
        argv: &argv,
        environment: &unix.environment_for(credentials),
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
        terminal: None,
        launcher: None,
    };
    let _ = command(&mut context).unwrap();
    (
        String::from_utf8(stdout.into_bytes()).unwrap(),
        String::from_utf8(stderr.into_bytes()).unwrap(),
    )
}

/// The macOS credential pair used by the command tests: demo and root.
fn macos_credentials(macos: &MacOS) -> (Credentials, Credentials) {
    let demo = demo_credentials_macos(macos);
    let root = demo
        .elevate(UserId::ROOT, GroupId::ROOT)
        .expect("elevation to root succeeds");
    (demo, root)
}

#[test]
fn macos_directory_service_holds_the_system_accounts() {
    // The `_` system accounts live in the directory service (the database
    // `dscl` reads), exactly as on a real macOS — not only in the static
    // `/etc/passwd` file.
    let macos = macos();
    let unix = macos.unix();

    for name in [
        "_sshd",
        "_www",
        "_mysql",
        "_windowserver",
        "_spotlight",
        "_oahd",
        "daemon",
        "nobody",
    ] {
        assert!(
            unix.users().by_name(name).is_some(),
            "dscl must list {name}: the account is in the directory service"
        );
    }
    // The seeded service accounts are locked: they exist, they cannot
    // authenticate.
    let sshd = unix.users().by_name("_sshd").unwrap();
    assert!(
        !unix
            .users()
            .authenticate("_sshd", "anything", unix.groups())
            .is_ok(),
        "system accounts cannot log in"
    );
    let _ = sshd;

    // The groups carry their real memberships, and the standard user
    // joined the seeded `staff` and `admin` groups (root stays a member).
    let admin = unix.groups().by_name("admin").unwrap();
    assert!(admin.members().contains(&UserId::new(501)));
    assert!(admin.members().contains(&UserId::ROOT));
    let staff = unix.groups().by_name("staff").unwrap();
    assert!(staff.members().contains(&UserId::new(501)));

    // `dscl . -list /Users` and the static passwd agree on the account
    // set, like the real machine.
    let passwd = read_root_macos(&macos, "/etc/passwd");
    for name in ["_sshd", "_www", "_oahd"] {
        assert!(
            passwd
                .lines()
                .any(|line| line.starts_with(&format!("{name}:")))
        );
    }
    assert!(passwd.contains("_sshd:*:75:75"), "system hashes are *");
}

#[test]
fn macos_defaults_reads_and_writes_the_preference_plists() {
    let macos = macos();
    let (demo, _root) = macos_credentials(&macos);

    let (out, _) = macos_launch(
        &macos,
        &demo,
        |context| os::macos::commands::defaults::Defaults.execute(context),
        vec![
            "write".to_owned(),
            "com.example.corp".to_owned(),
            "BlockAllIncoming".to_owned(),
            "-int".to_owned(),
            "1".to_owned(),
        ],
    );
    let _ = out;
    let (out, _) = macos_launch(
        &macos,
        &demo,
        |context| os::macos::commands::defaults::Defaults.execute(context),
        vec![
            "read".to_owned(),
            "com.example.corp".to_owned(),
            "BlockAllIncoming".to_owned(),
        ],
    );
    assert_eq!(out.trim(), "1", "defaults write/read round-trip");
    // The state is the plist file in the user's preferences.
    let plist = read_root_macos(
        &macos,
        "/Users/demo/Library/Preferences/com.example.corp.plist",
    );
    assert!(plist.contains("<key>BlockAllIncoming</key>"), "{plist}");
    assert!(plist.contains("<integer>1</integer>"), "{plist}");

    let (_, err) = macos_launch(
        &macos,
        &demo,
        |context| os::macos::commands::defaults::Defaults.execute(context),
        vec![
            "read".to_owned(),
            "com.example.corp".to_owned(),
            "MissingKey".to_owned(),
        ],
    );
    assert!(
        err.contains("does not exist"),
        "missing keys fail like real defaults"
    );
}

#[test]
fn macos_firewall_and_filevault_follow_their_state_files() {
    let macos = macos();
    let (demo, root) = macos_credentials(&macos);

    // A fresh install: firewall off, FileVault off.
    let (out, _) = macos_launch(
        &macos,
        &demo,
        |context| os::macos::commands::socketfilterfw::Socketfilterfw.execute(context),
        vec!["--getglobalstate".to_owned()],
    );
    assert_eq!(out.trim(), "Firewall is disabled. (State = 0)");
    let (out, _) = macos_launch(
        &macos,
        &demo,
        |context| os::macos::commands::fdesetup::Fdesetup.execute(context),
        vec!["status".to_owned()],
    );
    assert_eq!(out.trim(), "FileVault is Off.");

    // Enabling the firewall writes the alf preference plist (root, as the
    // real command requires).
    let (out, _) = macos_launch(
        &macos,
        &root,
        |context| os::macos::commands::socketfilterfw::Socketfilterfw.execute(context),
        vec!["--setglobalstate".to_owned(), "on".to_owned()],
    );
    assert_eq!(out.trim(), "Firewall is enabled. (State = 1)");
    let (out, _) = macos_launch(
        &macos,
        &demo,
        |context| os::macos::commands::socketfilterfw::Socketfilterfw.execute(context),
        vec!["--getglobalstate".to_owned()],
    );
    assert_eq!(out.trim(), "Firewall is enabled. (State = 1)");
    let plist = read_root_macos(&macos, "/Library/Preferences/com.apple.alf.plist");
    assert!(plist.contains("<key>globalstate</key>"), "{plist}");
    assert!(plist.contains("<integer>1</integer>"), "{plist}");

    // Enabling FileVault writes the recovery-key record.
    macos_launch(
        &macos,
        &root,
        |context| os::macos::commands::fdesetup::Fdesetup.execute(context),
        vec!["enable".to_owned()],
    );
    let (out, _) = macos_launch(
        &macos,
        &demo,
        |context| os::macos::commands::fdesetup::Fdesetup.execute(context),
        vec!["status".to_owned()],
    );
    assert_eq!(out.trim(), "FileVault is On.");
    assert!(
        macos
            .unix()
            .engine()
            .lookup(
                Some(os::unix::user::UserId::ROOT.actor_id()),
                &"/var/db/FileVaultPRK.plist".parse().unwrap(),
            )
            .is_ok(),
        "the recovery-key record is the FileVault state"
    );
    macos_launch(
        &macos,
        &root,
        |context| os::macos::commands::fdesetup::Fdesetup.execute(context),
        vec!["disable".to_owned()],
    );
    let (out, _) = macos_launch(
        &macos,
        &demo,
        |context| os::macos::commands::fdesetup::Fdesetup.execute(context),
        vec!["status".to_owned()],
    );
    assert_eq!(out.trim(), "FileVault is Off.");
}

#[test]
fn macos_sw_vers_reads_the_system_version_plist() {
    let macos = macos();
    let (demo, _root) = macos_credentials(&macos);
    let (out, _) = macos_launch(
        &macos,
        &demo,
        |context| os::macos::commands::sw_vers::SwVers.execute(context),
        vec![],
    );
    assert_eq!(
        out,
        "ProductName:\tmacOS\nProductVersion:\t26.5.1\nBuildVersion:\t25F80\n"
    );
    let (out, _) = macos_launch(
        &macos,
        &demo,
        |context| os::macos::commands::sw_vers::SwVers.execute(context),
        vec!["-productVersion".to_owned()],
    );
    assert_eq!(out, "26.5.1\n");
}

#[test]
fn usermod_appends_group_memberships() {
    let linux = linux();
    let unix = linux.unix();
    let root = root_credentials(&linux);
    let root_group = unix.groups().by_name("root").unwrap();
    let _ = root_group;

    // Create a new group for the test.
    let gid = crate_group_id(&linux);
    unix.groups()
        .add(os::unix::UnixGroup::new("testgroup", gid, []))
        .unwrap();

    // usermod -a -G testgroup demo (as root).
    let mut stdout = engine::BytesOutput::new();
    let mut stderr = engine::BytesOutput::new();
    let mut stdin = engine::BytesInput::new(b"");
    let argv = [
        "usermod".to_owned(),
        "-a".to_owned(),
        "-G".to_owned(),
        "testgroup".to_owned(),
        "demo".to_owned(),
    ];
    let mut context = CommandContext {
        os: unix,
        credentials: &root,
        cwd: &"/home/demo".parse().unwrap(),
        argv: &argv,
        environment: &unix.environment_for(&root),
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
        terminal: None,
        launcher: None,
    };
    os::linux::commands::usermod::UserMod
        .execute(&mut context)
        .unwrap();

    let group = unix.groups().by_name("testgroup").unwrap();
    assert!(group.members().contains(&UserId::new(1000)));

    // /etc/group reflects the new membership.
    let group_file = read_as_root(&linux, "/etc/group");
    assert!(group_file.contains("testgroup:x:".to_string().as_str()));
    assert!(
        group_file
            .lines()
            .any(|line| line.starts_with("testgroup:x:") && line.ends_with(":demo"))
    );
}

fn crate_group_id(linux: &Linux) -> os::unix::group::GroupId {
    let unix = linux.unix();
    let max = unix
        .groups()
        .groups()
        .into_iter()
        .map(|group| group.gid().get())
        .max()
        .unwrap_or(0)
        + 1;
    os::unix::group::GroupId::new(max)
}

#[test]
fn apt_install_and_remove_are_stateful() {
    let linux = linux();
    let unix = linux.unix();
    let root = root_credentials(&linux);
    let mut runtime = CommandRuntime::new(unix).unwrap();
    let mut stdout = engine::BytesOutput::new();
    let mut stderr = engine::BytesOutput::new();
    let mut stdin = engine::BytesInput::new(b"");
    let argv = ["apt".to_owned(), "install".to_owned(), "curl".to_owned()];
    let mut context = CommandContext {
        os: unix,
        credentials: &root,
        cwd: &"/home/demo".parse().unwrap(),
        argv: &argv,
        environment: &unix.environment_for(&root),
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
        terminal: None,
        launcher: Some(&mut runtime),
    };
    os::linux::commands::apt::Apt::APT
        .execute(&mut context)
        .unwrap();
    let curl = unix
        .engine()
        .lookup(Some(root.actor()), &"/usr/bin/curl".parse().unwrap())
        .expect("curl file exists after install");

    // apt list reports it installed (state-driven).
    let mut list_stdout = engine::BytesOutput::new();
    let mut list_stderr = engine::BytesOutput::new();
    let mut list_stdin = engine::BytesInput::new(b"");
    let list_argv = ["apt".to_owned(), "list".to_owned()];
    let mut list_context = CommandContext {
        os: unix,
        credentials: &root,
        cwd: &"/home/demo".parse().unwrap(),
        argv: &list_argv,
        environment: &unix.environment_for(&root),
        stdin: &mut list_stdin,
        stdout: &mut list_stdout,
        stderr: &mut list_stderr,
        terminal: None,
        launcher: None,
    };
    os::linux::commands::apt::Apt::APT
        .execute(&mut list_context)
        .unwrap();
    assert!(
        String::from_utf8(list_stdout.into_bytes())
            .unwrap()
            .contains("curl/noble 8.5.0-2ubuntu10.6 amd64 [installed]")
    );
    let status_path: engine::VirtualPath = "/var/lib/dpkg/status".parse().unwrap();
    let status_file = unix
        .engine()
        .lookup(Some(root.actor()), &status_path)
        .expect("apt writes dpkg's status database");
    let status_text = unix
        .engine()
        .read(Some(root.actor()), status_file)
        .unwrap()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&status_text)
            .contains("Package: curl\nStatus: install ok installed")
    );
    unix.engine()
        .lookup(
            Some(root.actor()),
            &"/var/lib/dpkg/info/curl.list".parse().unwrap(),
        )
        .expect("apt writes dpkg's package file manifest");

    // Non-root cannot install or remove.
    let mut demo_stdout = engine::BytesOutput::new();
    let mut demo_stderr = engine::BytesOutput::new();
    let mut demo_stdin = engine::BytesInput::new(b"");
    let demo = demo_credentials(&linux);
    let demo_argv = ["apt".to_owned(), "remove".to_owned(), "curl".to_owned()];
    let mut demo_context = CommandContext {
        os: unix,
        credentials: &demo,
        cwd: &"/home/demo".parse().unwrap(),
        argv: &demo_argv,
        environment: &unix.environment_for(&demo),
        stdin: &mut demo_stdin,
        stdout: &mut demo_stdout,
        stderr: &mut demo_stderr,
        terminal: None,
        launcher: None,
    };
    os::linux::commands::apt::Apt::APT
        .execute(&mut demo_context)
        .unwrap();
    assert!(
        unix.engine().exists(curl),
        "non-root apt remove must not remove files"
    );

    // Directly changing dpkg's database changes apt's view: there is no
    // detached installed-package marker behind the file.
    let saved_status = unix
        .engine()
        .read(Some(root.actor()), status_file)
        .unwrap()
        .unwrap();
    unix.engine()
        .write(Some(root.actor()), status_file, Vec::new())
        .unwrap();
    let mut direct_stdout = engine::BytesOutput::new();
    let mut direct_stderr = engine::BytesOutput::new();
    let mut direct_stdin = engine::BytesInput::new(b"");
    let direct_argv = ["apt".to_owned(), "list".to_owned()];
    let mut direct_context = CommandContext {
        os: unix,
        credentials: &root,
        cwd: &"/home/demo".parse().unwrap(),
        argv: &direct_argv,
        environment: &unix.environment_for(&root),
        stdin: &mut direct_stdin,
        stdout: &mut direct_stdout,
        stderr: &mut direct_stderr,
        terminal: None,
        launcher: None,
    };
    os::linux::commands::apt::Apt::APT
        .execute(&mut direct_context)
        .unwrap();
    assert!(
        String::from_utf8_lossy(direct_stdout.bytes())
            .contains("curl/noble 8.5.0-2ubuntu10.6 amd64\n"),
        "the status file is the installed-state authority"
    );
    unix.engine()
        .write(Some(root.actor()), status_file, saved_status)
        .unwrap();

    // Root removal deletes the file and the package record.
    let mut rm_stdout = engine::BytesOutput::new();
    let mut rm_stderr = engine::BytesOutput::new();
    let mut rm_stdin = engine::BytesInput::new(b"");
    let rm_argv = ["apt".to_owned(), "remove".to_owned(), "curl".to_owned()];
    let mut rm_context = CommandContext {
        os: unix,
        credentials: &root,
        cwd: &"/home/demo".parse().unwrap(),
        argv: &rm_argv,
        environment: &unix.environment_for(&root),
        stdin: &mut rm_stdin,
        stdout: &mut rm_stdout,
        stderr: &mut rm_stderr,
        terminal: None,
        launcher: None,
    };
    os::linux::commands::apt::Apt::APT
        .execute(&mut rm_context)
        .unwrap();
    assert!(
        !unix.engine().exists(curl),
        "apt remove deletes package files"
    );
    assert!(
        unix.engine()
            .lookup(
                Some(root.actor()),
                &"/var/lib/dpkg/info/curl.list".parse().unwrap(),
            )
            .is_err(),
        "apt remove deletes dpkg's package file manifest"
    );
}

#[test]
fn network_and_firewall_state_is_observable_and_modifiable() {
    let linux = linux();
    let unix = linux.unix();
    let root = root_credentials(&linux);

    // Network state exists at boot with loopback.
    let network = unix.network().unwrap();
    let lo = network
        .interface(Some(root.actor()), "lo")
        .unwrap()
        .unwrap();
    assert_eq!(lo.address, "127.0.0.1");

    // ifconfig lists it.
    let (out, _) = demo_launch(
        &linux,
        |context| os::linux::commands::ifconfig::Ifconfig.execute(context),
        vec![],
        b"",
    );
    assert!(out.contains("lo"));
    assert!(out.contains("127.0.0.1"));

    // Root can configure a new interface.
    let mut stdout = engine::BytesOutput::new();
    let mut stderr = engine::BytesOutput::new();
    let mut stdin = engine::BytesInput::new(b"");
    let argv = [
        "ifconfig".to_owned(),
        "eth0".to_owned(),
        "192.168.1.5".to_owned(),
        "netmask".to_owned(),
        "255.255.255.0".to_owned(),
    ];
    let mut context = CommandContext {
        os: unix,
        credentials: &root,
        cwd: &"/home/demo".parse().unwrap(),
        argv: &argv,
        environment: &unix.environment_for(&root),
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
        terminal: None,
        launcher: None,
    };
    os::linux::commands::ifconfig::Ifconfig
        .execute(&mut context)
        .unwrap();
    let eth0 = network
        .interface(Some(root.actor()), "eth0")
        .unwrap()
        .unwrap();
    assert_eq!(eth0.address, "192.168.1.5");

    // ip addr shows it.
    let (out, _) = demo_launch(
        &linux,
        |context| os::linux::commands::ip::Ip.execute(context),
        vec!["addr".to_owned()],
        b"",
    );
    assert!(out.contains("eth0"));

    // ufw status is state-driven and root can add rules.
    let (out, _) = demo_launch(
        &linux,
        |context| os::linux::commands::ufw::Ufw.execute(context),
        vec!["status".to_owned()],
        b"",
    );
    assert!(out.contains("Status: inactive"));
    assert!(read_as_root(&linux, "/etc/ufw/ufw.conf").contains("LOGLEVEL=low"));
    assert!(read_as_root(&linux, "/etc/ufw/user.rules").contains("*filter\n"));
    assert!(read_as_root(&linux, "/etc/ufw/user6.rules").contains(":ufw6-user-input"));

    let mut stdout = engine::BytesOutput::new();
    let mut stderr = engine::BytesOutput::new();
    let mut stdin = engine::BytesInput::new(b"");
    let argv = ["ufw".to_owned(), "allow".to_owned(), "80/tcp".to_owned()];
    let mut context = CommandContext {
        os: unix,
        credentials: &root,
        cwd: &"/home/demo".parse().unwrap(),
        argv: &argv,
        environment: &unix.environment_for(&root),
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
        terminal: None,
        launcher: None,
    };
    os::linux::commands::ufw::Ufw.execute(&mut context).unwrap();
    assert_eq!(
        String::from_utf8_lossy(stdout.bytes()),
        "Rule added\nRule added (v6)\n"
    );
    let rules = unix.firewall().unwrap().rules(Some(root.actor())).unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].port, 80);
    assert_eq!(rules[0].action, "allow");
    let ipv4 = read_as_root(&linux, "/etc/ufw/user.rules");
    assert!(ipv4.contains("### tuple ### allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in"));
    assert!(ipv4.contains("-A ufw-user-input -p tcp --dport 80 -j ACCEPT"));
    let ipv6 = read_as_root(&linux, "/etc/ufw/user6.rules");
    assert!(ipv6.contains("### tuple ### allow tcp 80 ::/0 any ::/0 in"));
    assert!(ipv6.contains("-A ufw6-user-input -p tcp --dport 80 -j ACCEPT"));

    let mut stdout = engine::BytesOutput::new();
    let mut stderr = engine::BytesOutput::new();
    let mut stdin = engine::BytesInput::new(b"");
    let argv = ["ufw".to_owned(), "enable".to_owned()];
    let mut context = CommandContext {
        os: unix,
        credentials: &root,
        cwd: &"/home/demo".parse().unwrap(),
        argv: &argv,
        environment: &unix.environment_for(&root),
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
        terminal: None,
        launcher: None,
    };
    os::linux::commands::ufw::Ufw.execute(&mut context).unwrap();
    assert_eq!(
        String::from_utf8_lossy(stdout.bytes()),
        "Firewall is active and enabled on system startup\n"
    );
    assert!(read_as_root(&linux, "/etc/ufw/ufw.conf").contains("ENABLED=yes"));
    let (status, _) = demo_launch(
        &linux,
        |context| os::linux::commands::ufw::Ufw.execute(context),
        vec!["status".to_owned()],
        b"",
    );
    assert!(status.contains("80/tcp"));
    assert!(status.contains("ALLOW IN"));
}

#[test]
fn sudo_requires_password_and_elevates() {
    let linux = linux();
    let unix = linux.unix();
    let demo = demo_credentials(&linux);
    let mut runtime = CommandRuntime::new(unix).unwrap();

    // Wrong password fails.
    let mut stdout = engine::BytesOutput::new();
    let mut stderr = engine::BytesOutput::new();
    let mut stdin = engine::BytesInput::new(b"wrong\n");
    let argv = ["sudo".to_owned(), "ls".to_owned(), "/".to_owned()];
    let mut context = CommandContext {
        os: unix,
        credentials: &demo,
        cwd: &"/home/demo".parse().unwrap(),
        argv: &argv,
        environment: &unix.environment_for(&demo),
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
        terminal: None,
        launcher: Some(&mut runtime),
    };
    let status = os::unix::commands::sudo::Sudo
        .execute(&mut context)
        .unwrap();
    assert_eq!(status, ExitStatus::FAILURE);
    assert!(
        String::from_utf8(stderr.into_bytes())
            .unwrap()
            .contains("incorrect password")
    );

    // Correct password + sudo group membership succeeds and runs as root.
    let mut stdout = engine::BytesOutput::new();
    let mut stderr = engine::BytesOutput::new();
    let mut stdin = engine::BytesInput::new(b"demo\n");
    let mut context = CommandContext {
        os: unix,
        credentials: &demo,
        cwd: &"/home/demo".parse().unwrap(),
        argv: &argv,
        environment: &unix.environment_for(&demo),
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
        terminal: None,
        launcher: Some(&mut runtime),
    };
    let status = os::unix::commands::sudo::Sudo
        .execute(&mut context)
        .unwrap();
    assert_eq!(status, ExitStatus::SUCCESS);
    assert!(
        String::from_utf8(stdout.into_bytes())
            .unwrap()
            .contains("bin")
    );
}

#[test]
fn which_requires_the_execute_bit() {
    let linux = linux();
    let unix = linux.unix();
    let demo = demo_credentials(&linux);
    let home = unix.resolve(&demo, &"/home/demo".parse().unwrap()).unwrap();
    unix.create_file(
        &demo,
        home,
        engine::Name::new("tool").unwrap(),
        None,
        os::FileMode::new(0o644),
    )
    .unwrap();

    let mut stdout = engine::BytesOutput::new();
    let mut stderr = engine::BytesOutput::new();
    let mut stdin = engine::BytesInput::new(b"");
    let argv = ["which".to_owned(), "./tool".to_owned()];
    let mut context = CommandContext {
        os: unix,
        credentials: &demo,
        cwd: &"/home/demo".parse().unwrap(),
        argv: &argv,
        environment: &unix.environment_for(&demo),
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
        terminal: None,
        launcher: None,
    };
    let status = os::unix::commands::which::Which
        .execute(&mut context)
        .unwrap();
    assert_eq!(
        status,
        ExitStatus::FAILURE,
        "non-executable file is not found"
    );

    // Resolver also skips non-executable PATH candidates.
    let runtime = CommandRuntime::new(unix).unwrap();
    let resolution = runtime
        .resolve(
            "tool",
            &demo,
            &"/home/demo".parse().unwrap(),
            &unix.environment_for(&demo),
        )
        .unwrap();
    assert!(matches!(
        resolution,
        os::runtime::CommandResolution::NotFound
    ));
}

#[test]
fn macos_application_bundle_is_filesystem_state() {
    let macos = macos();
    let unix = macos.unix();
    let root = demo_credentials_macos(&macos)
        .elevate(os::unix::user::UserId::ROOT, os::unix::group::GroupId::ROOT)
        .unwrap();
    let registry = os::macos::applications::ApplicationRegistry::new();
    let apps = registry.list(unix.engine(), Some(root.actor())).unwrap();
    assert!(
        apps.is_empty(),
        "a fresh macOS install has no third-party application bundles"
    );
}
