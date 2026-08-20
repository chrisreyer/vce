//! The macOS operating system (spec §18).
//!
//! The default layout matches a modern macOS: `/Applications`, `/System`,
//! `/Library`, `/Users`, and the Unix hierarchy beneath `/usr`. The standard
//! user belongs to `staff` and `admin`.
//!
//! By default the standard user account and the host name mirror the machine
//! running the simulation ([`HostIdentity`]); scenarios that need determinism
//! pass an explicit identity via [`MacOS::with_identity`].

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
const SHELL: &str = "/bin/zsh";

/// The uid of the standard user account.
const STANDARD_USER_UID: u32 = 501;

/// The gid of the `staff` group.
const STAFF_GROUP_GID: u32 = 20;

/// The gid of the `admin` group.
const ADMIN_GROUP_GID: u32 = 80;

/// The `/System/Library/CoreServices/SystemVersion.plist` content.
const SYSTEM_VERSION_PLIST: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
\t<key>ProductBuildVersion</key>\n\
\t<string>24D70</string>\n\
\t<key>ProductName</key>\n\
\t<string>macOS</string>\n\
\t<key>ProductVersion</key>\n\
\t<string>15.3.1</string>\n\
</dict>\n\
</plist>\n";

/// The executable search path.
const PATH: &str = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

/// The macOS operating system.
pub struct MacOS {
    unix: UnixOs,
}

impl MacOS {
    /// Boots a macOS system at the given virtual time, mirroring the host
    /// machine's user and host name.
    pub fn new(boot_time: Timestamp) -> Result<Self, OsError> {
        Self::with_identity(&HostIdentity::from_host(), boot_time)
    }

    /// Boots a macOS system with an explicit identity, at the given virtual
    /// time.
    ///
    /// If the identity's username is reserved (a system account such as
    /// `root`), the standard user account is omitted and root serves as the
    /// only account.
    pub fn with_identity(identity: &HostIdentity, boot_time: Timestamp) -> Result<Self, OsError> {
        let users = UnixUserDatabase::new();
        users.add(UnixUser::new(
            "root",
            UserId::ROOT,
            GroupId::ROOT,
            "System Administrator",
            "/var/root",
            SHELL,
            PasswordState::Locked,
        ))?;

        let groups = UnixGroupDatabase::new();
        groups.add(UnixGroup::new("wheel", GroupId::ROOT, []))?;

        let standard_user = if identity.is_reserved_username() {
            None
        } else {
            let name = identity.username().to_owned();
            users.add(UnixUser::new(
                &name,
                UserId::new(STANDARD_USER_UID),
                GroupId::new(STAFF_GROUP_GID),
                &name,
                format!("/Users/{name}"),
                SHELL,
                PasswordState::hashed(&name),
            ))?;
            groups.add(UnixGroup::new(
                "staff",
                GroupId::new(STAFF_GROUP_GID),
                [UserId::new(STANDARD_USER_UID)],
            ))?;
            groups.add(UnixGroup::new(
                "admin",
                GroupId::new(ADMIN_GROUP_GID),
                [UserId::new(STANDARD_USER_UID)],
            ))?;
            Some(name)
        };

        let mut environment = Environment::new();
        environment.set("PATH", PATH);
        environment.set("TERM", "xterm-256color");
        environment.set("LANG", "C.UTF-8");

        let unix = UnixOs::new("macOS", users, groups, environment, boot_time)?;

        let passwd = render_passwd(unix.users());
        let group_file = render_group(unix.groups(), unix.users());
        let shadow = render_shadow(unix.users(), boot_time);

        unix.bootstrap_filesystem(&macos_layout(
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

impl OperatingSystem for MacOS {
    fn name(&self) -> &'static str {
        "macOS"
    }

    fn engine(&self) -> &engine::Engine {
        self.unix.engine()
    }
}

/// The boot filesystem layout of macOS.
fn macos_layout(
    passwd: String,
    group_file: String,
    shadow: String,
    hostname: &str,
    standard_user: Option<&str>,
) -> Vec<Entry> {
    let mut entries = vec![
        Entry::directory("/", FileMode::new(0o755), "root", "wheel"),
        Entry::directory("/Applications", FileMode::new(0o755), "root", "admin"),
        Entry::directory("/System", FileMode::new(0o755), "root", "wheel"),
        Entry::directory("/System/Library", FileMode::new(0o755), "root", "wheel"),
        Entry::directory(
            "/System/Library/CoreServices",
            FileMode::new(0o755),
            "root",
            "wheel",
        ),
        Entry::file(
            "/System/Library/CoreServices/SystemVersion.plist",
            FileMode::new(0o644),
            "root",
            "wheel",
            SYSTEM_VERSION_PLIST,
        ),
        Entry::directory("/Library", FileMode::new(0o755), "root", "admin"),
        Entry::directory("/Users", FileMode::new(0o755), "root", "admin"),
        Entry::directory("/Users/Shared", FileMode::new(0o1777), "root", "wheel"),
        Entry::directory("/Volumes", FileMode::new(0o755), "root", "wheel"),
        Entry::directory("/bin", FileMode::new(0o755), "root", "wheel"),
        Entry::directory("/sbin", FileMode::new(0o755), "root", "wheel"),
        Entry::directory("/usr", FileMode::new(0o755), "root", "wheel"),
        Entry::directory("/usr/bin", FileMode::new(0o755), "root", "wheel"),
        Entry::directory("/usr/sbin", FileMode::new(0o755), "root", "wheel"),
        Entry::directory("/usr/lib", FileMode::new(0o755), "root", "wheel"),
        Entry::directory("/usr/local", FileMode::new(0o755), "root", "wheel"),
        Entry::directory("/usr/local/bin", FileMode::new(0o755), "root", "wheel"),
        Entry::directory("/etc", FileMode::new(0o755), "root", "wheel"),
        Entry::generated_file("/etc/passwd", FileMode::new(0o644), "root", "wheel", passwd),
        Entry::generated_file(
            "/etc/group",
            FileMode::new(0o644),
            "root",
            "wheel",
            group_file,
        ),
        Entry::generated_file("/etc/shadow", FileMode::new(0o600), "root", "wheel", shadow),
        Entry::generated_file(
            "/etc/hostname",
            FileMode::new(0o644),
            "root",
            "wheel",
            hostname.to_owned(),
        ),
        Entry::directory("/tmp", FileMode::new(0o1777), "root", "wheel"),
        Entry::directory("/var", FileMode::new(0o755), "root", "wheel"),
        Entry::directory("/var/log", FileMode::new(0o755), "root", "wheel"),
        Entry::directory("/var/tmp", FileMode::new(0o1777), "root", "wheel"),
        Entry::directory("/private", FileMode::new(0o755), "root", "wheel"),
        Entry::directory("/private/etc", FileMode::new(0o755), "root", "wheel"),
    ];
    if let Some(user) = standard_user {
        entries.push(Entry::directory(
            &format!("/Users/{user}"),
            FileMode::new(0o755),
            user,
            "staff",
        ));
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    entries
}
