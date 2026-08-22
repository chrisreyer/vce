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

pub mod commands;

/// The login shell of all default accounts.
const SHELL: &str = "/bin/bash";

/// The group whose members may elevate via `sudo`.
const PRIVILEGED_GROUP: &str = "sudo";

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

/// The `/etc/hosts` content of a clean install.
const HOSTS: &str = "127.0.0.1\tlocalhost\n127.0.1.1\tdemo\n\n\
# The following lines are desirable for IPv6 capable hosts\n\
::1     ip6-localhost ip6-loopback\n\
fe00::0 ip6-localnet\n\
ff00::0 ip6-mcastprefix\n\
ff02::1 ip6-allnodes\n\
ff02::2 ip6-allrouters\n";

/// The `/etc/resolv.conf` content of a clean install.
const RESOLV_CONF: &str = "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n";

/// The `/etc/fstab` content of a clean install.
const FSTAB: &str = "# <file system> <mount point>   <type>  <options>       <dump>  <pass>\n\
/dev/root / ext4 errors=remount-ro 0 1\n\
/dev/sda1 swap swap defaults 0 0\n";

/// The `/etc/apt/sources.list` content of the default flavor.
const APT_SOURCES: &str = "# See man sources.list(5) for more information.\n\
deb http://archive.ubuntu.com/ubuntu/ noble main restricted universe multiverse\n\
deb http://archive.ubuntu.com/ubuntu/ noble-updates main restricted universe multiverse\n\
deb http://security.ubuntu.com/ubuntu/ noble-security main restricted universe multiverse\n";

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

        let unix = UnixOs::new(
            "Linux",
            users,
            groups,
            environment,
            boot_time,
            PRIVILEGED_GROUP,
            "x86_64",
            "24.04",
        )?;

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
        unix.network()?
            .init_loopback(Some(crate::unix::user::UserId::ROOT.actor_id()))?;
        // The systemd unit state (spec §46): one object per unit, content
        // `active` or `inactive`, with the start type and description as
        // metadata. `systemctl` reads and mutates this.
        if let Ok(services) = unix.namespace("services") {
            let actor = Some(crate::unix::user::UserId::ROOT.actor_id());
            for (name, state, start_type, description) in [
                ("ssh", "inactive", "disabled", "OpenBSD Secure Shell server"),
                (
                    "cron",
                    "active",
                    "enabled",
                    "Regular background program processing daemon",
                ),
                ("rsyslog", "active", "enabled", "System Logging Service"),
                (
                    "systemd-resolved",
                    "active",
                    "enabled",
                    "Network Name Resolution",
                ),
                ("ufw", "active", "enabled", "Uncomplicated firewall"),
                ("cups", "inactive", "enabled", "CUPS Scheduler"),
                ("bluetooth", "inactive", "disabled", "Bluetooth service"),
                (
                    "avahi-daemon",
                    "inactive",
                    "disabled",
                    "Avahi mDNS/DNS-SD Stack",
                ),
                ("ModemManager", "inactive", "disabled", "Modem Manager"),
            ] {
                let object = unix.engine().create_file_with_options(
                    actor,
                    services,
                    engine::Name::new(name).expect("valid unit name"),
                    Some(state.as_bytes().to_vec()),
                    engine::CreateOptions {
                        owner: actor,
                        authorization: crate::unix::attrs::UnixAttrs {
                            mode: crate::unix::mode::FileMode::FILE_644,
                            gid: crate::unix::group::GroupId::ROOT,
                        }
                        .to_authorization(),
                    },
                );
                let Ok(object) = object else {
                    continue;
                };
                let _ = unix.engine().update_metadata(
                    actor,
                    object,
                    &engine::MetadataPatch {
                        extensions: [
                            (
                                "start_type".to_owned(),
                                Some(engine::MetadataValue::String(start_type.to_owned())),
                            ),
                            (
                                "description".to_owned(),
                                Some(engine::MetadataValue::String(description.to_owned())),
                            ),
                        ]
                        .into(),
                        ..engine::MetadataPatch::default()
                    },
                );
            }
        }
        // Audit logging over the Engine event stream (spec §44): every
        // mutation lands in the virtual log file, observable by commands.
        crate::audit::attach(unix.engine(), crate::audit::AUDIT_LOG_PATH, None);
        // Install shared Unix executables (spec §18, §21). Failures are fatal
        // at boot: a system without `ls` is not a usable Linux.
        unix.install_default_commands()?;
        // Install Linux-specific commands (spec §18: apt, useradd, systemctl, ufw, ...).
        let linux_bindings =
            crate::linux::commands::install(&unix, crate::unix::user::UserId::ROOT)?;
        unix.extend_commands(linux_bindings);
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
        Entry::directory("/", FileMode::DIR_755, "root", "root"),
        Entry::directory("/bin", FileMode::DIR_755, "root", "root"),
        Entry::directory("/sbin", FileMode::DIR_755, "root", "root"),
        Entry::directory("/lib", FileMode::DIR_755, "root", "root"),
        Entry::directory("/lib64", FileMode::DIR_755, "root", "root"),
        Entry::directory("/usr", FileMode::DIR_755, "root", "root"),
        Entry::directory("/usr/bin", FileMode::DIR_755, "root", "root"),
        Entry::directory("/usr/sbin", FileMode::DIR_755, "root", "root"),
        Entry::directory("/usr/lib", FileMode::DIR_755, "root", "root"),
        Entry::directory("/usr/local", FileMode::DIR_755, "root", "root"),
        Entry::directory("/usr/local/bin", FileMode::DIR_755, "root", "root"),
        Entry::directory("/usr/local/sbin", FileMode::DIR_755, "root", "root"),
        Entry::directory("/usr/share", FileMode::DIR_755, "root", "root"),
        Entry::directory("/etc", FileMode::DIR_755, "root", "root"),
        Entry::generated_file("/etc/passwd", FileMode::FILE_644, "root", "root", passwd),
        Entry::generated_file("/etc/group", FileMode::FILE_644, "root", "root", group_file),
        Entry::generated_file("/etc/shadow", FileMode::FILE_600, "root", "root", shadow),
        Entry::file("/etc/sudoers", FileMode::FILE_440, "root", "root", SUDOERS),
        Entry::generated_file(
            "/etc/hostname",
            FileMode::FILE_644,
            "root",
            "root",
            hostname.to_owned(),
        ),
        Entry::file("/etc/hosts", FileMode::FILE_644, "root", "root", HOSTS),
        Entry::file(
            "/etc/resolv.conf",
            FileMode::FILE_644,
            "root",
            "root",
            RESOLV_CONF,
        ),
        Entry::file("/etc/fstab", FileMode::FILE_644, "root", "root", FSTAB),
        Entry::file(
            "/etc/apt/sources.list",
            FileMode::FILE_644,
            "root",
            "root",
            APT_SOURCES,
        ),
        Entry::file(
            "/etc/os-release",
            FileMode::FILE_644,
            "root",
            "root",
            OS_RELEASE,
        ),
        Entry::directory("/home", FileMode::DIR_755, "root", "root"),
        Entry::directory("/root", FileMode::DIR_700, "root", "root"),
        Entry::directory("/tmp", FileMode::DIR_1777, "root", "root"),
        Entry::directory("/var", FileMode::DIR_755, "root", "root"),
        Entry::directory("/var/log", FileMode::DIR_755, "root", "root"),
        // System-wide bash startup file (Ubuntu-style): sourced by every
        // interactive session before the prompt (spec §24).
        Entry::file(
            "/etc/bash.bashrc",
            FileMode::FILE_644,
            "root",
            "root",
            "# System-wide .bashrc file for interactive bash(1) shells (virtual).\n",
        ),
        Entry::directory("/var/tmp", FileMode::DIR_1777, "root", "root"),
        Entry::directory("/var/lib", FileMode::DIR_755, "root", "root"),
        Entry::directory("/var/cache", FileMode::DIR_755, "root", "root"),
        Entry::directory("/var/spool", FileMode::DIR_755, "root", "root"),
        Entry::directory("/dev", FileMode::DIR_755, "root", "root"),
        Entry::file("/dev/null", FileMode::new(0o666), "root", "root", ""),
        Entry::directory("/proc", FileMode::DIR_555, "root", "root"),
        Entry::directory("/sys", FileMode::DIR_555, "root", "root"),
        Entry::directory("/run", FileMode::DIR_755, "root", "root"),
        Entry::directory("/mnt", FileMode::DIR_755, "root", "root"),
        Entry::directory("/media", FileMode::DIR_755, "root", "root"),
        Entry::directory("/opt", FileMode::DIR_755, "root", "root"),
        Entry::directory("/srv", FileMode::DIR_755, "root", "root"),
    ];
    if let Some(user) = standard_user {
        entries.push(Entry::directory(
            &format!("/home/{user}"),
            FileMode::DIR_755,
            user,
            user,
        ));
        // The XDG user folders of a fresh Ubuntu install.
        for folder in [
            "Desktop",
            "Documents",
            "Downloads",
            "Music",
            "Pictures",
            "Public",
            "Templates",
            "Videos",
        ] {
            entries.push(Entry::directory(
                &format!("/home/{user}/{folder}"),
                FileMode::DIR_755,
                user,
                user,
            ));
        }
        // The user's shell profile with the Ubuntu default aliases.
        entries.push(Entry::file(
            &format!("/home/{user}/.bashrc"),
            FileMode::FILE_644,
            user,
            user,
            "# ~/.bashrc: executed by bash(1) for interactive shells (virtual).\n\
             if [ -x /usr/bin/dircolors ]; then\n\
                 alias ls='ls --color=auto'\n\
             fi\n\
             alias ll='ls -alF'\n\
             alias la='ls -A'\n\
             alias l='ls -CF'\n",
        ));
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    entries
}
