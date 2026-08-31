//! The Linux operating system.
//!
//! The default flavor is Ubuntu 24.04 LTS: the filesystem layout, default
//! accounts, PATH, and `/etc` files match that system. OS flavors (Ubuntu,
//! Debian, Arch) will specialize this type later.
//!
//! By default the standard user account and the host name mirror the machine
//! running the simulation ([`HostIdentity`]); scenarios that need determinism
//! pass an explicit identity via [`Linux::with_identity`].

use engine::Timestamp;

use super::identity::HostIdentity;
use super::unix::bootstrap::{
    Entry, GROUP_FILE, PASSWD_FILE, SHADOW_FILE, SUDOERS_FILE, render_group, render_passwd,
    render_shadow,
};
use super::unix::group::{GroupId, UnixGroup};
use super::unix::mode::FileMode;
use super::unix::password::PasswordState;
use super::unix::unix_os::UnixOs;
use super::unix::user::{UnixUser, UserId};
use super::unix::{UnixGroupDatabase, UnixUserDatabase};
use super::{Environment, OperatingSystem, OsError, UnixFlavor};

pub mod commands;

/// The login shell of all default accounts.
const SHELL: &str = "/bin/bash";

/// The group whose members may elevate via `sudo`.
const PRIVILEGED_GROUP: &str = "sudo";

/// The uid and gid of the standard user account.
const STANDARD_USER_UID: u32 = crate::unix::user::FIRST_SYSTEM_UID;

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
///
/// The `127.0.1.1` line names the machine: `hostname` writes `/etc/hostname`
/// and `/etc/hosts` must agree with it, so the line is rendered from the
/// boot identity at layout time.
fn hosts_file(hostname: &str) -> String {
    format!(
        "127.0.0.1\tlocalhost\n127.0.1.1\t{hostname}\n\n\
# The following lines are desirable for IPv6 capable hosts\n\
::1     localhost ip6-localhost ip6-loopback\n\
ff02::1 ip6-allnodes\n\
ff02::2 ip6-allrouters\n"
    )
}

/// The `/etc/shells` content of a fresh install, as debianutils'
/// update-shells assembles it from the shipped fragments.
const SHELLS: &str = "# /etc/shells: valid login shells\n\
/bin/sh\n\
/usr/bin/dash\n\
/bin/bash\n\
/bin/rbash\n";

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

/// The UFW service configuration shipped by upstream UFW.
const UFW_CONF: &str = "# /etc/ufw/ufw.conf\n#\n\n\
# Set to yes to start on boot. If setting this remotely, be sure to add a rule\n\
# to allow your remote connection before starting ufw. Eg: 'ufw allow 22/tcp'\n\
ENABLED=no\n\n\
# Please use the 'ufw' command to set the loglevel. Eg: 'ufw logging medium'.\n\
# See 'man ufw' for details.\n\
LOGLEVEL=low\n";

/// The empty IPv4 user policy shipped by upstream UFW.
const UFW_USER_RULES: &str = "*filter\n\
:ufw-user-input - [0:0]\n\
:ufw-user-output - [0:0]\n\
:ufw-user-forward - [0:0]\n\
:ufw-user-limit - [0:0]\n\
:ufw-user-limit-accept - [0:0]\n\
### RULES ###\n\
-A ufw-user-limit -m limit --limit 3/minute -j LOG --log-prefix \"[UFW LIMIT BLOCK] \"\n\
-A ufw-user-limit -j REJECT\n\
-A ufw-user-limit-accept -j ACCEPT\n\
COMMIT\n";

/// The empty IPv6 user policy shipped by upstream UFW.
const UFW_USER6_RULES: &str = "*filter\n\
:ufw6-user-input - [0:0]\n\
:ufw6-user-output - [0:0]\n\
:ufw6-user-forward - [0:0]\n\
### RULES ###\n\
COMMIT\n";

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

        // The system accounts and groups of a fresh install, so
        // `/etc/passwd` renders them and `id daemon` resolves.
        seed_system_accounts(&users, &groups)?;

        let standard_user = if identity.is_reserved_username() {
            None
        } else {
            let name = identity.username().to_owned();
            users.add(
                UnixUser::new(
                    &name,
                    UserId::new(STANDARD_USER_UID),
                    GroupId::new(STANDARD_USER_UID),
                    &name,
                    format!("/home/{name}"),
                    SHELL,
                    // The default account convention: the password equals
                    // the user name, and the hint says so.
                    PasswordState::hashed(&name),
                )
                .with_hint(&name),
            )?;
            groups.add(UnixGroup::new(&name, GroupId::new(STANDARD_USER_UID), []))?;
            // The standard user joins the seeded `sudo` and `adm` groups.
            if let Some(sudo) = groups.by_name("sudo") {
                groups.add_member(sudo.gid(), UserId::new(STANDARD_USER_UID))?;
            }
            if let Some(adm) = groups.by_name("adm") {
                groups.add_member(adm.gid(), UserId::new(STANDARD_USER_UID))?;
            }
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
        // The systemd units: each unit is three file facts —
        // its definition (carrying the description), its wants entry when
        // enabled, and its runtime state under /run/systemd. A fresh
        // Ubuntu install ships with these defaults.
        let services = unix.service_state()?;
        let actor = Some(crate::unix::user::UserId::ROOT.actor_id());
        for (name, state, enabled, description) in [
            ("ssh", "inactive", false, "OpenBSD Secure Shell server"),
            (
                "cron",
                "active",
                true,
                "Regular background program processing daemon",
            ),
            ("rsyslog", "active", true, "System Logging Service"),
            (
                "systemd-resolved",
                "active",
                true,
                "Network Name Resolution",
            ),
            ("ufw", "active", true, "Uncomplicated firewall"),
            ("cups", "inactive", true, "CUPS Scheduler"),
            ("bluetooth", "inactive", false, "Bluetooth service"),
            ("avahi-daemon", "inactive", false, "Avahi mDNS/DNS-SD Stack"),
            ("ModemManager", "inactive", false, "Modem Manager"),
        ] {
            services.install_unit(actor, name, description, state, enabled)?;
        }
        // Audit logging over the Engine event stream: every
        // mutation lands in the virtual log file, observable by commands.
        crate::audit::attach(unix.engine(), crate::audit::AUDIT_LOG_PATH, None);
        // Install shared Unix executables. Failures are fatal
        // at boot: a system without `ls` is not a usable Linux.
        unix.install_default_commands()?;
        // Install Linux-specific commands (apt, useradd, systemctl, ufw, ...).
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

/// The system accounts of a fresh Ubuntu install — the base-passwd master
/// set plus the accounts Ubuntu Server's default packages create, with
/// typical uids for the package-created ones (install-order-dependent on
/// a real system). All locked: none of them can authenticate.
const SYSTEM_USERS: &[(&str, u32, u32, &str, &str, &str)] = &[
    ("daemon", 1, 1, "daemon", "/usr/sbin", "/usr/sbin/nologin"),
    ("bin", 2, 2, "bin", "/bin", "/usr/sbin/nologin"),
    ("sys", 3, 3, "sys", "/dev", "/usr/sbin/nologin"),
    ("sync", 4, 65534, "sync", "/bin", "/bin/sync"),
    ("games", 5, 60, "games", "/usr/games", "/usr/sbin/nologin"),
    ("man", 6, 12, "man", "/var/cache/man", "/usr/sbin/nologin"),
    ("lp", 7, 7, "lp", "/var/spool/lpd", "/usr/sbin/nologin"),
    ("mail", 8, 8, "mail", "/var/mail", "/usr/sbin/nologin"),
    ("news", 9, 9, "news", "/var/spool/news", "/usr/sbin/nologin"),
    (
        "uucp",
        10,
        10,
        "uucp",
        "/var/spool/uucp",
        "/usr/sbin/nologin",
    ),
    ("proxy", 13, 13, "proxy", "/bin", "/usr/sbin/nologin"),
    (
        "www-data",
        33,
        33,
        "www-data",
        "/var/www",
        "/usr/sbin/nologin",
    ),
    (
        "backup",
        34,
        34,
        "backup",
        "/var/backups",
        "/usr/sbin/nologin",
    ),
    (
        "list",
        38,
        38,
        "Mailing List Manager",
        "/var/list",
        "/usr/sbin/nologin",
    ),
    ("irc", 39, 39, "ircd", "/run/ircd", "/usr/sbin/nologin"),
    ("_apt", 42, 65534, "", "/nonexistent", "/usr/sbin/nologin"),
    (
        "systemd-network",
        100,
        102,
        "systemd Network Management",
        "/",
        "/usr/sbin/nologin",
    ),
    (
        "systemd-resolve",
        101,
        103,
        "systemd Resolver",
        "/",
        "/usr/sbin/nologin",
    ),
    (
        "systemd-timesync",
        102,
        104,
        "systemd Time Synchronization",
        "/",
        "/usr/sbin/nologin",
    ),
    (
        "messagebus",
        103,
        106,
        "",
        "/nonexistent",
        "/usr/sbin/nologin",
    ),
    ("syslog", 104, 110, "", "/home/syslog", "/usr/sbin/nologin"),
    ("sshd", 111, 65534, "", "/run/sshd", "/usr/sbin/nologin"),
    (
        "nobody",
        65534,
        65534,
        "nobody",
        "/nonexistent",
        "/usr/sbin/nologin",
    ),
];

/// The system groups of a fresh Ubuntu install.
const SYSTEM_GROUPS: &[(&str, u32)] = &[
    ("daemon", 1),
    ("bin", 2),
    ("sys", 3),
    ("adm", 4),
    ("tty", 5),
    ("disk", 6),
    ("lp", 7),
    ("mail", 8),
    ("news", 9),
    ("uucp", 10),
    ("man", 12),
    ("proxy", 13),
    ("kmem", 15),
    ("dialout", 20),
    ("fax", 21),
    ("voice", 22),
    ("cdrom", 24),
    ("floppy", 25),
    ("tape", 26),
    ("sudo", 27),
    ("audio", 29),
    ("dip", 30),
    ("www-data", 33),
    ("backup", 34),
    ("operator", 37),
    ("list", 38),
    ("irc", 39),
    ("src", 40),
    ("shadow", 42),
    ("utmp", 43),
    ("video", 44),
    ("sasl", 45),
    ("plugdev", 46),
    ("staff", 50),
    ("games", 60),
    ("users", 100),
    ("systemd-journal", 101),
    ("systemd-network", 102),
    ("systemd-resolve", 103),
    ("systemd-timesync", 104),
    ("messagebus", 106),
    ("crontab", 108),
    ("syslog", 110),
    ("tss", 111),
    ("uuidd", 112),
    ("tcpdump", 113),
    ("landscape", 115),
    ("nogroup", 65534),
];

/// Seeds the Open Directory equivalent: the system accounts and groups of
/// a fresh Ubuntu, parsed into the databases so `/etc/passwd` renders
/// them and `id daemon` resolves. All locked — none can authenticate.
fn seed_system_accounts(
    users: &UnixUserDatabase,
    groups: &UnixGroupDatabase,
) -> Result<(), OsError> {
    for (name, uid, gid, gecos, home, shell) in SYSTEM_USERS {
        users.add(UnixUser::new(
            *name,
            UserId::new(*uid),
            GroupId::new(*gid),
            *gecos,
            *home,
            *shell,
            PasswordState::Locked,
        ))?;
    }
    for (name, gid) in SYSTEM_GROUPS {
        groups.add(UnixGroup::new(*name, GroupId::new(*gid), []))?;
    }
    // The syslog account is a member of adm, as rsyslog's postinst sets up.
    if let Some(adm) = groups.by_name("adm")
        && let Some(syslog) = users.by_name("syslog")
    {
        groups.add_member(adm.gid(), syslog.uid())?;
    }
    Ok(())
}

impl OperatingSystem for Linux {
    fn name(&self) -> &'static str {
        "Linux"
    }

    /// The flavor's display name, as `/etc/os-release` states it.
    fn display_name(&self) -> String {
        // The value of PRETTY_NAME, the line real tools read.
        OS_RELEASE
            .lines()
            .find(|line| line.starts_with("PRETTY_NAME="))
            .and_then(|line| {
                let value = line.strip_prefix("PRETTY_NAME=\"")?;
                value.strip_suffix('"')
            })
            .unwrap_or(self.name())
            .to_owned()
    }

    fn engine(&self) -> &engine::Engine {
        self.unix.engine()
    }
}

impl UnixFlavor for Linux {
    fn unix(&self) -> &UnixOs {
        &self.unix
    }
}

/// The boot filesystem layout of the default Linux flavor.
///
/// Common entries use [`Entry::standard_dir`] / [`Entry::standard_file`]
/// (root-owned, standard modes); every full-form entry is a deliberate
/// deviation from that default and should read as one.
fn linux_layout(
    passwd: String,
    group_file: String,
    shadow: String,
    hostname: &str,
    standard_user: Option<&str>,
) -> Vec<Entry> {
    let mut entries = vec![
        Entry::standard_dir("/"),
        // The merged-/usr tree: `/bin`, `/sbin`, `/lib`, and `/lib64` are
        // symbolic links into `/usr`, exactly as a fresh noble install
        // ships (usrmerge). Commands installed "at /bin/ls" therefore
        // materialize in `/usr/bin` and resolve through the links.
        Entry::standard_dir("/usr"),
        Entry::standard_dir("/usr/bin"),
        Entry::standard_dir("/usr/sbin"),
        Entry::standard_dir("/usr/lib"),
        Entry::standard_dir("/usr/lib64"),
        Entry::standard_dir("/usr/local"),
        Entry::standard_dir("/usr/local/bin"),
        Entry::standard_dir("/usr/local/sbin"),
        Entry::standard_dir("/usr/share"),
        // The merged-/usr links, exactly as a fresh noble ships.
        Entry::symlink("/bin", "usr/bin", "root", "root"),
        Entry::symlink("/sbin", "usr/bin", "root", "root"),
        Entry::symlink("/lib", "usr/lib", "root", "root"),
        Entry::symlink("/lib64", "usr/lib64", "root", "root"),
        // Identity state: rendered from the user and group
        // databases; `useradd` and friends rewrite these files.
        Entry::standard_dir("/etc"),
        Entry::standard_generated(PASSWD_FILE, passwd),
        Entry::standard_generated(GROUP_FILE, group_file),
        // The password database is readable by root alone.
        Entry::generated_file(SHADOW_FILE, FileMode::new(0o640), "root", "shadow", shadow),
        // The valid login shells, as update-shells assembles it.
        Entry::standard_file("/etc/shells", SHELLS),
        // sudo policy is root-only by design (`visudo` territory).
        Entry::file(SUDOERS_FILE, FileMode::FILE_440, "root", "root", SUDOERS),
        // The ufw configuration: the firewall's entire state.
        // A fresh Ubuntu install ships with ufw installed but inactive.
        Entry::standard_dir("/etc/ufw"),
        Entry::standard_file(crate::firewall::UFW_CONF, UFW_CONF),
        Entry::file(
            crate::firewall::UFW_USER_RULES,
            FileMode::new(0o640),
            "root",
            "root",
            UFW_USER_RULES,
        ),
        Entry::file(
            crate::firewall::UFW_USER6_RULES,
            FileMode::new(0o640),
            "root",
            "root",
            UFW_USER6_RULES,
        ),
        // Host identity and network configuration.
        Entry::standard_generated("/etc/hostname", hostname.to_owned()),
        Entry::standard_generated("/etc/hosts", hosts_file(hostname)),
        Entry::standard_file("/etc/resolv.conf", RESOLV_CONF),
        Entry::standard_file("/etc/fstab", FSTAB),
        Entry::standard_file("/etc/apt/sources.list", APT_SOURCES),
        Entry::standard_file("/etc/os-release", OS_RELEASE),
        // The systemd file facts: unit definitions, the wants
        // directory whose entries mark enabled units. Runtime state lives
        // under /run/systemd below. `systemctl` reads and mutates these
        // files; nothing else stores service truth.
        Entry::standard_dir("/etc/systemd"),
        Entry::standard_dir("/etc/systemd/system"),
        Entry::standard_dir("/etc/systemd/system/multi-user.target.wants"),
        Entry::standard_dir("/lib/systemd"),
        Entry::standard_dir("/lib/systemd/system"),
        Entry::standard_dir("/home"),
        // The superuser's home is private.
        Entry::directory("/root", FileMode::DIR_700, "root", "root"),
        // World-writable scratch space carries the sticky bit, like real
        // /tmp directories.
        Entry::directory("/tmp", FileMode::DIR_1777, "root", "root"),
        Entry::standard_dir("/var"),
        Entry::standard_dir("/var/log"),
        // System-wide bash startup file (Ubuntu-style): sourced by every
        // interactive session before the prompt.
        Entry::standard_file(
            "/etc/bash.bashrc",
            "# System-wide .bashrc file for interactive bash(1) shells (virtual).\n",
        ),
        Entry::directory("/var/tmp", FileMode::DIR_1777, "root", "root"),
        Entry::standard_dir("/var/lib"),
        Entry::standard_dir("/var/cache"),
        Entry::standard_dir("/var/spool"),
        Entry::standard_dir("/dev"),
        // Device nodes are world read/writable, like real ones.
        Entry::file("/dev/null", FileMode::new(0o666), "root", "root", ""),
        // Kernel interfaces expose nothing to file tools here; process and
        // interface truth lives in detached namespaces.
        Entry::directory("/proc", FileMode::DIR_555, "root", "root"),
        Entry::directory("/sys", FileMode::DIR_555, "root", "root"),
        Entry::standard_dir("/run"),
        // Runtime unit state: one file per unit under
        // /run/systemd, exactly where systemd tracks it.
        Entry::standard_dir("/run/systemd"),
        Entry::standard_dir("/mnt"),
        Entry::standard_dir("/media"),
        Entry::standard_dir("/opt"),
        Entry::standard_dir("/srv"),
    ];
    if let Some(user) = standard_user {
        // The home tree belongs to the user, not to root.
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
    // Declaration order is materialization order: `/usr` (the merge
    // target) must exist before the top-level links that point into it.
    entries
}
