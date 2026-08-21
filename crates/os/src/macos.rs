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

pub mod commands;

/// The login shell of all default accounts.
const SHELL: &str = "/bin/zsh";

/// The group whose members may elevate via `sudo`.
const PRIVILEGED_GROUP: &str = "admin";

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

        let unix = UnixOs::new(
            "macOS",
            users,
            groups,
            environment,
            boot_time,
            PRIVILEGED_GROUP,
            "arm64",
            "26.5",
        )?;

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
        unix.network()?
            .init_loopback(Some(crate::unix::user::UserId::ROOT.actor_id()))?;
        // Audit logging over the Engine event stream (spec §44): every
        // mutation lands in the virtual log file, observable by commands.
        crate::audit::attach(unix.engine(), crate::audit::AUDIT_LOG_PATH, None);
        // A real bundle in `/Applications` with realistic metadata (spec §9,
        // §37): observable installation state without modeling the GUI.
        let firefox_main = crate::applications::ApplicationRegistry::new().install(
            unix.engine(),
            Some(crate::unix::user::UserId::ROOT.actor_id()),
            "Firefox",
            "17.2",
        )?;
        // The application's launch behavior (spec §37).
        unix.commands_handle()
            .lock()
            .expect("command map lock poisoned")
            .insert(
                firefox_main,
                std::sync::Arc::new(crate::applications::ApplicationCommand::new(
                    "Firefox", "17.2",
                )),
            );
        unix.install_default_commands()?;
        let macos_bindings =
            crate::macos::commands::install(&unix, crate::unix::user::UserId::ROOT)?;
        unix.extend_commands(macos_bindings);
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
        Entry::directory("/", FileMode::DIR_755, "root", "wheel"),
        Entry::directory("/Applications", FileMode::DIR_755, "root", "admin"),
        Entry::directory("/System", FileMode::DIR_755, "root", "wheel"),
        Entry::directory("/System/Library", FileMode::DIR_755, "root", "wheel"),
        Entry::directory(
            "/System/Library/CoreServices",
            FileMode::DIR_755,
            "root",
            "wheel",
        ),
        Entry::file(
            "/System/Library/CoreServices/SystemVersion.plist",
            FileMode::FILE_644,
            "root",
            "wheel",
            SYSTEM_VERSION_PLIST,
        ),
        Entry::directory("/Library", FileMode::DIR_755, "root", "admin"),
        Entry::directory("/Users", FileMode::DIR_755, "root", "admin"),
        Entry::directory("/Users/Shared", FileMode::DIR_1777, "root", "wheel"),
        Entry::directory("/Volumes", FileMode::DIR_755, "root", "wheel"),
        Entry::directory("/bin", FileMode::DIR_755, "root", "wheel"),
        Entry::directory("/sbin", FileMode::DIR_755, "root", "wheel"),
        Entry::directory("/usr", FileMode::DIR_755, "root", "wheel"),
        Entry::directory("/usr/bin", FileMode::DIR_755, "root", "wheel"),
        Entry::directory("/usr/sbin", FileMode::DIR_755, "root", "wheel"),
        Entry::directory("/usr/lib", FileMode::DIR_755, "root", "wheel"),
        Entry::directory("/usr/local", FileMode::DIR_755, "root", "wheel"),
        Entry::directory("/usr/local/bin", FileMode::DIR_755, "root", "wheel"),
        Entry::directory("/etc", FileMode::DIR_755, "root", "wheel"),
        Entry::generated_file("/etc/passwd", FileMode::FILE_644, "root", "wheel", passwd),
        Entry::generated_file(
            "/etc/group",
            FileMode::FILE_644,
            "root",
            "wheel",
            group_file,
        ),
        Entry::generated_file("/etc/shadow", FileMode::FILE_600, "root", "wheel", shadow),
        Entry::generated_file(
            "/etc/hostname",
            FileMode::FILE_644,
            "root",
            "wheel",
            hostname.to_owned(),
        ),
        Entry::file(
            "/etc/hosts",
            FileMode::FILE_644,
            "root",
            "wheel",
            "127.0.0.1\tlocalhost\n255.255.255.255\tbroadcasthost\n::1\tlocalhost\n",
        ),
        Entry::file(
            "/etc/resolv.conf",
            FileMode::FILE_644,
            "root",
            "wheel",
            "nameserver 127.0.0.1\n",
        ),
        Entry::directory("/tmp", FileMode::DIR_1777, "root", "wheel"),
        Entry::file("/dev/null", FileMode::new(0o666), "root", "wheel", ""),
        Entry::directory("/var", FileMode::DIR_755, "root", "wheel"),
        Entry::directory("/var/log", FileMode::DIR_755, "root", "wheel"),
        Entry::directory("/var/tmp", FileMode::DIR_1777, "root", "wheel"),
        Entry::directory("/private", FileMode::DIR_755, "root", "wheel"),
        Entry::directory("/private/etc", FileMode::DIR_755, "root", "wheel"),
        Entry::directory("/usr/share", FileMode::DIR_755, "root", "wheel"),
        Entry::directory(
            "/Library/Application Support",
            FileMode::DIR_755,
            "root",
            "admin",
        ),
        Entry::directory("/System/Applications", FileMode::DIR_755, "root", "wheel"),
        Entry::directory("/cores", FileMode::DIR_755, "root", "wheel"),
        // System-wide shell startup files, like a real macOS (spec §24):
        // every interactive session sources these before the prompt.
        Entry::file(
            "/etc/zshrc",
            FileMode::FILE_644,
            "root",
            "wheel",
            "# System-wide profile for interactive zsh(1) shells (virtual).\n             # Keep command history in the home directory, like macOS.\n             HISTFILE=$HOME/.zsh_history\n             HISTSIZE=2000\n             SAVEHIST=1000\n",
        ),
        Entry::file(
            "/etc/bashrc",
            FileMode::FILE_644,
            "root",
            "wheel",
            "# System-wide .bashrc file for interactive bash(1) shells (virtual).\n             PS1='\\h:\\W \\u\\$ '\n",
        ),
    ];
    if let Some(user) = standard_user {
        entries.push(Entry::directory(
            &format!("/Users/{user}"),
            FileMode::DIR_755,
            user,
            "staff",
        ));
        // The standard macOS user home: the well-known folder set, so `ls`
        // in the home shows what a real macOS home shows.
        for folder in [
            "Desktop",
            "Documents",
            "Downloads",
            "Movies",
            "Music",
            "Pictures",
            "Public",
        ] {
            entries.push(Entry::directory(
                &format!("/Users/{user}/{folder}"),
                FileMode::DIR_755,
                user,
                "staff",
            ));
        }
        // The user's shell profile: the mac-idiomatic aliases (a typical
        // macOS zsh setup aliases ls this way).
        entries.push(Entry::file(
            &format!("/Users/{user}/.zshrc"),
            FileMode::FILE_644,
            user,
            "staff",
            "# Default user profile (virtual).\n             alias ls='ls -G'\n             alias ll='ls -lG'\n             alias la='ls -aG'\n             alias l='ls -G'\n",
        ));
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    entries
}
