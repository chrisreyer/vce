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
const SUDOERS: &str = "#\n\
# This file MUST be edited with the 'visudo' command as root.\n\
#\n\
# Please consider adding local content in /etc/sudoers.d/ instead of\n\
# directly modifying this file.\n\
#\n\
# See the man page for details on how to write a sudoers file.\n\
#\n\
Defaults\tenv_reset\n\
Defaults\tmail_badpass\n\
Defaults\tsecure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin\"\n\
\n\
# This fixes CVE-2005-4890 and possibly breaks some versions of kdesu\n\
# (#1011624, https://bugs.kde.org/show_bug.cgi?id=452532)\n\
Defaults\tuse_pty\n\
\n\
# Host alias specification\n\
\n\
# User alias specification\n\
\n\
# Cmnd alias specification\n\
\n\
# User privilege specification\n\
root\tALL=(ALL:ALL) ALL\n\
\n\
# Members of the admin group may gain root privileges\n\
%admin ALL=(ALL) ALL\n\
\n\
# Allow members of group sudo to execute any command\n\
%sudo\tALL=(ALL:ALL) ALL\n\
\n\
# See sudoers(5) for more information on \"@include\" directives:\n\
\n\
@includedir /etc/sudoers.d\n";

/// `/etc/sudoers.d/README` as sudo ships it.
const SUDOERS_README: &str = "#\n\
# The default /etc/sudoers file created on installation of the\n\
# sudo  package now includes the directive:\n\
# \n\
# \t@includedir /etc/sudoers.d\n\
# \n\
# This will cause sudo to read and parse any files in the /etc/sudoers.d \n\
# directory that do not end in '~' or contain a '.' character.\n\
# \n\
# Note that there must be at least one file in the sudoers.d directory (this\n\
# one will do).\n\
# \n\
# Note also, that because sudoers contents can vary widely, no attempt is \n\
# made to add this directive to existing sudoers files on upgrade.  Feel free\n\
# to add the above directive to the end of your /etc/sudoers file to enable \n\
# this functionality for existing installations if you wish!\n\
#\n\
# Finally, please note that using the visudo command is the recommended way\n\
# to update sudoers content, since it protects against many failure modes.\n\
# See the man page for visudo and sudoers for more information.\n\
#\n";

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
/// `/etc/login.defs` as Ubuntu 24.04 ships it (directives only; the long
/// explanatory comments are abbreviated).
const LOGIN_DEFS: &str = "#\n# /etc/login.defs - Configuration control definitions for the login package.\n#\n\
MAIL_DIR\t\t/var/mail\n\
FAILLOG_ENAB\t\tyes\n\
LOG_UNKFAIL_ENAB\tno\n\
LOG_OK_LOGINS\t\tno\n\
SYSLOG_SU_ENAB\t\tyes\n\
SYSLOG_SG_ENAB\t\tyes\n\
FTMP_FILE\t/var/log/btmp\n\
SU_NAME\t\tsu\n\
HUSHLOGIN_FILE\t.hushlogin\n\
ENV_SUPATH\tPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n\
ENV_PATH\tPATH=/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games\n\
TTYGROUP\ttty\n\
TTYPERM\t\t0600\n\
ERASECHAR\t0177\n\
KILLCHAR\t025\n\
UMASK\t\t022\n\
HOME_MODE\t0750\n\
#\n# Password aging controls:\n#\n\
#\tPASS_MAX_DAYS\tMaximum number of days a password may be used.\n\
#\tPASS_MIN_DAYS\tMinimum number of days allowed between password changes.\n\
#\tPASS_WARN_AGE\tNumber of days warning given before a password expires.\n\
#\n\
PASS_MAX_DAYS\t99999\n\
PASS_MIN_DAYS\t0\n\
PASS_WARN_AGE\t7\n\
UID_MIN\t\t\t 1000\n\
UID_MAX\t\t\t60000\n\
GID_MIN\t\t\t 1000\n\
GID_MAX\t\t\t60000\n\
LOGIN_RETRIES\t\t5\n\
LOGIN_TIMEOUT\t\t60\n\
CHFN_RESTRICT\t\trwh\n\
DEFAULT_HOME\tyes\n\
USERGROUPS_ENAB yes\n\
ENCRYPT_METHOD SHA512\n";

/// `/etc/ssh/sshd_config` as the openssh-server package installs it.
const SSHD_CONFIG: &str = "\n# This is the sshd server system-wide configuration file.  See\n\
# sshd_config(5) for more information.\n\n\
Include /etc/ssh/sshd_config.d/*.conf\n\n\
#Port 22\n#AddressFamily any\n#ListenAddress 0.0.0.0\n#ListenAddress ::\n\n\
# Authentication:\n\n\
#LoginGraceTime 2m\n#PermitRootLogin prohibit-password\n#StrictModes yes\n\
#MaxAuthTries 6\n#MaxSessions 10\n\n\
#PubkeyAuthentication yes\n\n\
# To disable tunneled clear text passwords, change to no here!\n\
#PasswordAuthentication yes\n#PermitEmptyPasswords no\n\n\
KbdInteractiveAuthentication no\n\n\
UsePAM yes\n\n\
#AllowAgentForwarding yes\n#AllowTcpForwarding yes\n#GatewayPorts no\n\
X11Forwarding yes\n\
#PrintMotd yes\n\n\
PrintMotd no\n\n\
# Allow client to pass locale environment variables\n\
AcceptEnv LANG LC_*\n\n\
# override default of no subsystems\n\
Subsystem\tsftp\t/usr/lib/openssh/sftp-server\n";

/// `/etc/pam.d/common-password` as `pam-auth-update` writes it.
const PAM_COMMON_PASSWORD: &str = "#\n# /etc/pam.d/common-password - password-related modules common to all services\n#\n\
# here are the per-package modules (the \"Primary\" block)\n\
password\t[success=1 default=ignore]\tpam_unix.so obscure yescrypt\n\
# here's the fallback if no module succeeds\n\
password\trequisite\t\t\tpam_deny.so\n\
password\trequired\t\t\tpam_permit.so\n\
# and here are more per-package modules (the \"Additional\" block)\n\
password\toptional\tpam_gnome_keyring.so \n\
# end of pam-auth-update config\n";

/// `/etc/pam.d/common-auth` as `pam-auth-update` writes it.
const PAM_COMMON_AUTH: &str = "#\n# /etc/pam.d/common-auth - authentication settings common to all services\n#\n\
# here are the per-package modules (the \"Primary\" block)\n\
auth\t[success=1 default=ignore]\tpam_unix.so nullok\n\
# here's the fallback if no module succeeds\n\
auth\trequisite\t\t\tpam_deny.so\n\
auth\trequired\t\t\tpam_permit.so\n\
# and here are more per-package modules (the \"Additional\" block)\n\
auth\toptional\t\t\tpam_cap.so \n\
# end of pam-auth-update config\n";

/// `/etc/crontab` as the cron package installs it.
const CRONTAB: &str = "# /etc/crontab: system-wide crontab\n\
# Unlike any other crontab you don't have to run the `crontab'\n\
# command to install the new version when you edit this file\n\
# and files in /etc/cron.d. These files also have username fields,\n\
# that none of the other crontabs do.\n\n\
SHELL=/bin/sh\n\
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n\
# Example of job definition:\n\
# .---------------- minute (0 - 59)\n\
# |  .------------- hour (0 - 23)\n\
# |  |  .---------- day of month (1 - 31)\n\
# |  |  |  .------- month (1 - 12) OR jan,feb,mar,apr ...\n\
# |  |  |  |  .---- day of week (0 - 6) (Sunday=0 or 7) OR sun,mon,tue,wed,thu,fri,sat\n\
# |  |  |  |  |\n\
# *  *  *  *  * user-name command to be executed\n\
17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n\
25 6\t* * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }\n\
47 6\t* * 7\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.weekly; }\n\
52 6\t1 * *\troot\ttest -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.monthly; }\n\
#\n";

/// The root account's shell profile from `/etc/skel`.
const ROOT_BASHRC: &str = "# ~/.bashrc: executed by bash(1) for non-login shells.\n\n\
# If not running interactively, don't do anything\n\
[ -z \"$PS1\" ] && return\n\n\
HISTCONTROL=ignoredups:ignorespace\n\
HISTSIZE=1000\n\
HISTFILESIZE=2000\n";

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
            PasswordState::locked(),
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
                groups.add_member(sudo.gid(), &name)?;
            }
            if let Some(adm) = groups.by_name("adm") {
                groups.add_member(adm.gid(), &name)?;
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
        let group_file = render_group(unix.groups());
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
            PasswordState::locked(),
        ))?;
    }
    for (name, gid) in SYSTEM_GROUPS {
        groups.add(UnixGroup::new(*name, GroupId::new(*gid), []))?;
    }
    // The syslog account is a member of adm, as rsyslog's postinst sets up.
    if let Some(adm) = groups.by_name("adm")
        && let Some(syslog) = users.by_name("syslog")
    {
        groups.add_member(adm.gid(), syslog.name())?;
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
        Entry::directory("/etc/sudoers.d", FileMode::new(0o750), "root", "root"),
        Entry::file(
            "/etc/sudoers.d/README",
            FileMode::FILE_440,
            "root",
            "root",
            SUDOERS_README,
        ),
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
        // Account policy, SSH, PAM, and cron as their packages install them.
        Entry::standard_file("/etc/login.defs", LOGIN_DEFS),
        Entry::standard_dir("/etc/ssh"),
        Entry::standard_dir("/etc/ssh/sshd_config.d"),
        Entry::standard_file("/etc/ssh/sshd_config", SSHD_CONFIG),
        Entry::standard_dir("/etc/pam.d"),
        Entry::standard_file("/etc/pam.d/common-password", PAM_COMMON_PASSWORD),
        Entry::standard_file("/etc/pam.d/common-auth", PAM_COMMON_AUTH),
        Entry::standard_file("/etc/crontab", CRONTAB),
        Entry::standard_dir("/etc/cron.d"),
        Entry::standard_dir("/etc/cron.hourly"),
        Entry::standard_dir("/etc/cron.daily"),
        Entry::standard_dir("/etc/cron.weekly"),
        Entry::standard_dir("/etc/cron.monthly"),
        Entry::standard_dir("/etc/profile.d"),
        Entry::standard_dir("/etc/update-motd.d"),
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
        Entry::standard_file("/root/.bashrc", ROOT_BASHRC),
        // World-writable scratch space carries the sticky bit, like real
        // /tmp directories.
        Entry::directory("/tmp", FileMode::DIR_1777, "root", "root"),
        Entry::standard_dir("/var"),
        Entry::directory("/var/log", FileMode::new(0o775), "root", "syslog"),
        // rsyslog's logs: readable by the adm group, not by everyone.
        Entry::file(
            "/var/log/auth.log",
            FileMode::new(0o640),
            "syslog",
            "adm",
            "",
        ),
        Entry::file("/var/log/syslog", FileMode::new(0o640), "syslog", "adm", ""),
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
        Entry::standard_dir("/var/spool/cron"),
        Entry::directory(
            "/var/spool/cron/crontabs",
            FileMode::new(0o1730),
            "root",
            "crontab",
        ),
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
