//! The Linux operating system (spec §18).
//!
//! The default flavor is Ubuntu 24.04 LTS: the filesystem layout, default
//! accounts, PATH, and `/etc` files match that system. OS flavors (Ubuntu,
//! Debian, Arch) will specialize this type later.
//!
//! By default the standard user account and the host name mirror the machine
//! running the simulation ([`HostIdentity`]); scenarios that need determinism
//! pass an explicit identity via [`Linux::with_identity`].

use engine::Timestamp;

use super::host::HostIdentity;
use super::unix::bootstrap::{Entry, render_group, render_passwd, render_shadow};
use super::unix::group::{GroupId, UnixGroup};
use super::unix::mode::FileMode;
use super::unix::password::PasswordState;
use super::unix::unix_os::UnixOs;
use super::unix::user::{UnixUser, UserId};
use super::unix::{UnixGroupDatabase, UnixUserDatabase};
use super::{Environment, OperatingSystem, OsError};

/// The login shell of all default accounts.
const SHELL: &str = "/bin/bash";

/// The uid and gid of the standard user account.
const STANDARD_USER_UID: u32 = 1000;

/// The gid of the `sudo` group.
const SUDO_GROUP_GID: u32 = 27;

/// The gid of the `adm` group.
const ADM_GROUP_GID: u32 = 4;

/// The `/etc/os-release` content for the default flavor.
const OS_RELEASE: &str = "PRETTY_NAME=\"Ubuntu 24.04 LTS\"\n\
NAME=\"Ubuntu\"\n\
VERSION_ID=\"24.04\"\n\
VERSION=\"24.04 LTS (Noble Numbat)\"\n\
VERSION_CODENAME=noble\n\
ID=ubuntu\n\
ID_LIKE=debian\n\
HOME_URL=\"https://www.ubuntu.com/\"\n\
SUPPORT_URL=\"https://help.ubuntu.com/\"\n\
BUG_REPORT_URL=\"https://bugs.launchpad.net/ubuntu/\"\n";

/// The `/etc/sudoers` content for the default accounts.
const SUDOERS: &str = "root ALL=(ALL) ALL\n%sudo ALL=(ALL) ALL\n";

/// The executable search path.
const PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// The Linux operating system (Ubuntu-flavored).
pub struct Linux {
    unix: UnixOs,
}

impl Linux {
    /// Boots a Linux system at the given virtual time, mirroring the host
    /// machine's user and host name.
    pub fn new(boot_time: Timestamp) -> Result<Self, OsError> {
        Self::with_identity(&HostIdentity::from_host(), boot_time)
    }

    /// Boots a Linux system with an explicit identity, at the given virtual
    /// time.
    ///
    /// If the identity's username is reserved (a system account such as
    /// `root`), the standard user account is omitted and root serves as the
    /// only account, as on a real host running as root.
    pub fn with_identity(identity: &HostIdentity, boot_time: Timestamp) -> Result<Self, OsError> {
        let users = UnixUserDatabase::new();
        users.add(UnixUser::new(
            "root",
            UserId::ROOT,
            GroupId::ROOT,
            "root",
            "/root",
            SHELL,
            PasswordState::Locked,
        ))?;

        let groups = UnixGroupDatabase::new();
        groups.add(UnixGroup::new("root", GroupId::ROOT, []))?;

        let standard_user = if identity.is_reserved_username() {
            None
        } else {
            let name = identity.username().to_owned();
            users.add(UnixUser::new(
                &name,
                UserId::new(STANDARD_USER_UID),
                GroupId::new(STANDARD_USER_UID),
                &name,
                format!("/home/{name}"),
                SHELL,
                PasswordState::hashed(&name),
            ))?;
            groups.add(UnixGroup::new(&name, GroupId::new(STANDARD_USER_UID), []))?;
            groups.add(UnixGroup::new(
                "sudo",
                GroupId::new(SUDO_GROUP_GID),
                [UserId::new(STANDARD_USER_UID)],
            ))?;
            groups.add(UnixGroup::new(
                "adm",
                GroupId::new(ADM_GROUP_GID),
                [UserId::new(STANDARD_USER_UID)],
            ))?;
            Some(name)
        };

        let mut environment = Environment::new();
        environment.set("PATH", PATH);
        environment.set("TERM", "xterm-256color");
        environment.set("LANG", "C.UTF-8");

        let unix = UnixOs::new("Linux", users, groups, environment, boot_time)?;

        let passwd = render_passwd(unix.users());
        let group_file = render_group(unix.groups(), unix.users());
        let shadow = render_shadow(unix.users(), boot_time);

        unix.bootstrap_filesystem(&linux_layout(
            passwd,
            group_file,
            shadow,
            identity.hostname(),
            standard_user.as_deref(),
        ))?;
        Ok(Self { unix })
    }

    /// The underlying Unix OS.
    pub fn unix(&self) -> &UnixOs {
        &self.unix
    }
}

impl OperatingSystem for Linux {
    fn name(&self) -> &'static str {
        "Linux"
    }

    fn engine(&self) -> &engine::Engine {
        self.unix.engine()
    }
}

/// The boot filesystem layout of the default Linux flavor.
fn linux_layout(
    passwd: String,
    group_file: String,
    shadow: String,
    hostname: &str,
    standard_user: Option<&str>,
) -> Vec<Entry> {
    let mut entries = vec![
        Entry::directory("/", FileMode::new(0o755), "root", "root"),
        Entry::directory("/bin", FileMode::new(0o755), "root", "root"),
        Entry::directory("/sbin", FileMode::new(0o755), "root", "root"),
        Entry::directory("/lib", FileMode::new(0o755), "root", "root"),
        Entry::directory("/lib64", FileMode::new(0o755), "root", "root"),
        Entry::directory("/usr", FileMode::new(0o755), "root", "root"),
        Entry::directory("/usr/bin", FileMode::new(0o755), "root", "root"),
        Entry::directory("/usr/sbin", FileMode::new(0o755), "root", "root"),
        Entry::directory("/usr/lib", FileMode::new(0o755), "root", "root"),
        Entry::directory("/usr/local", FileMode::new(0o755), "root", "root"),
        Entry::directory("/usr/local/bin", FileMode::new(0o755), "root", "root"),
        Entry::directory("/usr/local/sbin", FileMode::new(0o755), "root", "root"),
        Entry::directory("/usr/share", FileMode::new(0o755), "root", "root"),
        Entry::directory("/etc", FileMode::new(0o755), "root", "root"),
        Entry::generated_file("/etc/passwd", FileMode::new(0o644), "root", "root", passwd),
        Entry::generated_file(
            "/etc/group",
            FileMode::new(0o644),
            "root",
            "root",
            group_file,
        ),
        Entry::generated_file("/etc/shadow", FileMode::new(0o600), "root", "root", shadow),
        Entry::file(
            "/etc/sudoers",
            FileMode::new(0o440),
            "root",
            "root",
            SUDOERS,
        ),
        Entry::generated_file(
            "/etc/hostname",
            FileMode::new(0o644),
            "root",
            "root",
            hostname.to_owned(),
        ),
        Entry::file(
            "/etc/os-release",
            FileMode::new(0o644),
            "root",
            "root",
            OS_RELEASE,
        ),
        Entry::directory("/home", FileMode::new(0o755), "root", "root"),
        Entry::directory("/root", FileMode::new(0o700), "root", "root"),
        Entry::directory("/tmp", FileMode::new(0o1777), "root", "root"),
        Entry::directory("/var", FileMode::new(0o755), "root", "root"),
        Entry::directory("/var/log", FileMode::new(0o755), "root", "root"),
        Entry::directory("/var/tmp", FileMode::new(0o1777), "root", "root"),
        Entry::directory("/var/lib", FileMode::new(0o755), "root", "root"),
        Entry::directory("/dev", FileMode::new(0o755), "root", "root"),
        Entry::directory("/proc", FileMode::new(0o555), "root", "root"),
    ];
    if let Some(user) = standard_user {
        entries.push(Entry::directory(
            &format!("/home/{user}"),
            FileMode::new(0o755),
            user,
            user,
        ));
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    entries
}
