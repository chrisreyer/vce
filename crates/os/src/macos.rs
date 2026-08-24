//! The macOS operating system.
//!
//! The default layout matches a modern macOS: `/Applications`, `/System`,
//! `/Library`, `/Users`, and the Unix hierarchy beneath `/usr`. The standard
//! user belongs to `staff` and `admin`.
//!
//! By default the standard user account and the host name mirror the machine
//! running the simulation ([`HostIdentity`]); scenarios that need determinism
//! pass an explicit identity via [`MacOS::with_identity`].

use engine::Timestamp;

use super::identity::HostIdentity;
use super::unix::bootstrap::{Entry, render_group};
use super::unix::group::{GroupId, UnixGroup};
use super::unix::mode::FileMode;
use super::unix::password::PasswordState;
use super::unix::unix_os::UnixOs;
use super::unix::user::{UnixUser, UserId};
use super::unix::{UnixGroupDatabase, UnixUserDatabase};
use super::{Environment, OperatingSystem, OsError, UnixFlavor};

pub mod applications;
pub mod commands;
pub mod plist;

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

/// The `/System/Library/CoreServices/SystemVersion.plist` content,
/// matching the OS version this flavor declares.
const SYSTEM_VERSION_PLIST: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
\t<key>ProductBuildVersion</key>\n\
\t<string>25F80</string>\n\
\t<key>ProductName</key>\n\
\t<string>macOS</string>\n\
\t<key>ProductVersion</key>\n\
\t<string>26.5.1</string>\n\
</dict>\n\
</plist>\n";

/// The `/etc/passwd` content of a fresh macOS: the Open Directory note
/// and the system accounts (passwords are `*` — authentication goes
/// through Open Directory, never this file). The interactive user does
/// not appear here; accounts live in the directory service, which `dscl`
/// reads.
const PASSWD_FILE: &str = "##\n\
# User Database\n\
# \n\
# Note that this file is consulted directly only when the system is running\n\
# in single-user mode.  At other times this information is provided by\n\
# Open Directory.\n\
#\n\
# See the opendirectoryd(8) man page for additional information about\n\
# Open Directory.\n\
##\n\
nobody:*:-2:-2:Unprivileged User:/var/empty:/usr/bin/false\n\
root:*:0:0:System Administrator:/var/root:/bin/sh\n\
daemon:*:1:1:System Services:/var/root:/usr/bin/false\n\
_uucp:*:4:4:Unix to Unix Copy Protocol:/var/spool/uucp:/usr/sbin/uucico\n\
_taskgated:*:13:13:Task Gate Daemon:/var/empty:/usr/bin/false\n\
_networkd:*:24:24:Network Services:/var/networkd:/usr/bin/false\n\
_installassistant:*:25:25:Install Assistant:/var/empty:/usr/bin/false\n\
_lp:*:26:26:Printing Services:/var/spool/cups:/usr/bin/false\n\
_postfix:*:27:27:Postfix Mail Server:/var/spool/postfix:/usr/bin/false\n\
_appstore:*:33:33:Mac App Store Service:/var/db/appstore:/usr/bin/false\n\
_appleevents:*:55:55:AppleEvents Daemon:/var/empty:/usr/bin/false\n\
_geod:*:56:56:Geo Services Daemon:/var/db/geod:/usr/bin/false\n\
_devdocs:*:59:59:Developer Documentation:/var/empty:/usr/bin/false\n\
_sandbox:*:60:60:Seatbelt:/var/empty:/usr/bin/false\n\
_mdnsresponder:*:65:65:mDNSResponder:/var/empty:/usr/bin/false\n\
_ard:*:67:67:Apple Remote Desktop:/var/empty:/usr/bin/false\n\
_www:*:70:70:World Wide Web Server:/Library/WebServer:/usr/bin/false\n\
_eppc:*:71:71:Apple Events User:/var/empty:/usr/bin/false\n\
_cvs:*:72:72:CVS Server:/var/empty:/usr/bin/false\n\
_svn:*:73:73:SVN Server:/var/empty:/usr/bin/false\n\
_mysql:*:74:74:MySQL Server:/var/empty:/usr/bin/false\n\
_sshd:*:75:75:sshd Privilege separation:/var/empty:/usr/bin/false\n\
_qtss:*:76:76:QuickTime Streaming Server:/var/empty:/usr/bin/false\n\
_cyrus:*:77:6:Cyrus Administrator:/var/imap:/usr/bin/false\n\
_mailman:*:78:78:Mailman List Server:/var/empty:/usr/bin/false\n\
_appserver:*:79:79:Application Server:/var/empty:/usr/bin/false\n\
_clamav:*:82:82:ClamAV Daemon:/var/virusmails:/usr/bin/false\n\
_amavisd:*:83:83:AMaViS Daemon:/var/virusmails:/usr/bin/false\n\
_jabber:*:84:84:Jabber XMPP Server:/var/empty:/usr/bin/false\n\
_appowner:*:87:87:Application Owner:/var/empty:/usr/bin/false\n\
_windowserver:*:88:88:WindowServer:/var/empty:/usr/bin/false\n\
_spotlight:*:89:89:Spotlight:/var/empty:/usr/bin/false\n\
_tokend:*:91:91:Token Daemon:/var/empty:/usr/bin/false\n\
_securityagent:*:92:92:SecurityAgent:/var/db/securityagent:/usr/bin/false\n\
_calendar:*:93:93:Calendar:/var/empty:/usr/bin/false\n\
_teamsserver:*:94:94:TeamsServer:/var/teamsserver:/usr/bin/false\n\
_update_sharing:*:95:-2:Update Sharing:/var/empty:/usr/bin/false\n\
_installer:*:96:-2:Installer:/var/empty:/usr/bin/false\n\
_atsserver:*:97:97:ATS Server:/var/empty:/usr/bin/false\n\
_ftp:*:98:-2:FTP Daemon:/var/empty:/usr/bin/false\n\
_unknown:*:99:99:Unknown User:/var/empty:/usr/bin/false\n\
_softwareupdate:*:200:200:Software Update Service:/var/db/softwareupdate:/usr/bin/false\n\
_coreaudiod:*:202:202:Core Audio Daemon:/var/empty:/usr/bin/false\n\
_screensaver:*:203:203:Screensaver:/var/empty:/usr/bin/false\n\
_locationd:*:205:205:Location Daemon:/var/db/locationd:/usr/bin/false\n\
_trustevaluationagent:*:208:208:Trust Evaluation Agent:/var/empty:/usr/bin/false\n\
_timezone:*:210:210:AutoTimeZoneDaemon:/var/empty:/usr/bin/false\n\
_lda:*:211:211:Local Delivery Agent:/var/empty:/usr/bin/false\n\
_cvmsroot:*:212:212:CVMS Root:/var/empty:/usr/bin/false\n\
_usbmuxd:*:213:213:iPhone OS Device Helper:/var/db/lockdown:/usr/bin/false\n\
_dovecot:*:214:6:Dovecot Administrator:/var/empty:/usr/bin/false\n\
_dpaudio:*:215:215:DP Audio:/var/empty:/usr/bin/false\n\
_postgres:*:216:216:PostgreSQL Server:/var/empty:/usr/bin/false\n\
_krbtgt:*:217:-2:Kerberos Ticket Granting Ticket:/var/empty:/usr/bin/false\n\
_kadmin_admin:*:218:-2:Kerberos Admin Service:/var/empty:/usr/bin/false\n\
_kadmin_changepw:*:219:-2:Kerberos Change Password Service:/var/empty:/usr/bin/false\n\
_devicemgr:*:220:220:Device Management Server:/var/empty:/usr/bin/false\n\
_webauthserver:*:221:221:Web Auth Server:/var/empty:/usr/bin/false\n\
_netbios:*:222:222:NetBIOS:/var/empty:/usr/bin/false\n\
_warmd:*:224:224:Warm Daemon:/var/empty:/usr/bin/false\n\
_dovenull:*:227:227:Dovecot Authentication:/var/empty:/usr/bin/false\n\
_netstatistics:*:228:228:Network Statistics Daemon:/var/empty:/usr/bin/false\n\
_avbdeviced:*:229:-2:Ethernet AVB Device Daemon:/var/empty:/usr/bin/false\n\
_krb_krbtgt:*:230:-2:Open Directory Kerberos Ticket Granting Ticket:/var/empty:/usr/bin/false\n\
_krb_kadmin:*:231:-2:Open Directory Kerberos Admin Service:/var/empty:/usr/bin/false\n\
_krb_changepw:*:232:-2:Open Directory Kerberos Change Password Service:/var/empty:/usr/bin/false\n\
_krb_kerberos:*:233:-2:Open Directory Kerberos:/var/empty:/usr/bin/false\n\
_krb_anonymous:*:234:-2:Open Directory Kerberos Anonymous:/var/empty:/usr/bin/false\n\
_assetcache:*:235:235:Asset Cache Service:/var/empty:/usr/bin/false\n\
_coremediaiod:*:236:236:Core Media IO Daemon:/var/empty:/usr/bin/false\n\
_launchservicesd:*:239:239:_launchservicesd:/var/empty:/usr/bin/false\n\
_iconservices:*:240:240:IconServices:/var/empty:/usr/bin/false\n\
_distnote:*:241:241:DistNote:/var/empty:/usr/bin/false\n\
_nsurlsessiond:*:242:242:NSURLSession Daemon:/var/db/nsurlsessiond:/usr/bin/false\n\
_displaypolicyd:*:244:244:Display Policy Daemon:/var/empty:/usr/bin/false\n\
_astris:*:245:245:Astris Services:/var/db/astris:/usr/bin/false\n\
_krbfast:*:246:-2:Kerberos FAST Account:/var/empty:/usr/bin/false\n\
_gamecontrollerd:*:247:247:Game Controller Daemon:/var/empty:/usr/bin/false\n\
_mbsetupuser:*:248:248:Setup User:/var/setup:/bin/bash\n\
_ondemand:*:249:249:On Demand Resource Daemon:/var/db/ondemand:/usr/bin/false\n\
_xserverdocs:*:251:251:macOS Server Documents Service:/var/empty:/usr/bin/false\n\
_wwwproxy:*:252:252:WWW Proxy:/var/empty:/usr/bin/false\n\
_mobileasset:*:253:253:MobileAsset User:/var/ma:/usr/bin/false\n\
_findmydevice:*:254:254:Find My Device Daemon:/var/db/findmydevice:/usr/bin/false\n\
_datadetectors:*:257:257:DataDetectors:/var/db/datadetectors:/usr/bin/false\n\
_captiveagent:*:258:258:captiveagent:/var/empty:/usr/bin/false\n\
_ctkd:*:259:259:ctkd Account:/var/db/ctkd:/usr/bin/false\n\
_applepay:*:260:260:applepay Account:/var/db/applepay:/usr/bin/false\n\
_hidd:*:261:261:HID Service User:/var/db/hidd:/usr/bin/false\n\
_cmiodalassistants:*:262:262:CoreMedia IO Assistants User:/var/db/cmiodalassistants:/usr/bin/false\n\
_analyticsd:*:263:263:Analytics Daemon:/var/db/analyticsd:/usr/bin/false\n\
_fpsd:*:265:265:FPS Daemon:/var/db/fpsd:/usr/bin/false\n\
_timed:*:266:266:Time Sync Daemon:/var/db/timed:/usr/bin/false\n\
_nearbyd:*:268:268:Proximity and Ranging Daemon:/var/db/nearbyd:/usr/bin/false\n\
_reportmemoryexception:*:269:269:ReportMemoryException:/var/db/reportmemoryexception:/usr/bin/false\n\
_driverkit:*:270:270:DriverKit:/var/empty:/usr/bin/false\n\
_diskimagesiod:*:271:271:DiskImages IO Daemon:/var/db/diskimagesiod:/usr/bin/false\n\
_logd:*:272:272:Log Daemon:/var/db/diagnostics:/usr/bin/false\n\
_appinstalld:*:273:273:App Install Daemon:/var/db/appinstalld:/usr/bin/false\n\
_installcoordinationd:*:274:274:Install Coordination Daemon:/var/db/installcoordinationd:/usr/bin/false\n\
_demod:*:275:275:Demo Daemon:/var/empty:/usr/bin/false\n\
_rmd:*:277:277:Remote Management Daemon:/var/db/rmd:/usr/bin/false\n\
_accessoryupdater:*:278:278:Accessory Update Daemon:/var/db/accessoryupdater:/usr/bin/false\n\
_knowledgegraphd:*:279:279:Knowledge Graph Daemon:/var/db/knowledgegraphd:/usr/bin/false\n\
_coreml:*:280:280:CoreML Services:/var/db/coreml:/usr/bin/false\n\
_sntpd:*:281:281:SNTP Server Daemon:/var/empty:/usr/bin/false\n\
_trustd:*:282:282:trustd:/var/empty:/usr/bin/false\n\
_mmaintenanced:*:283:283:mmaintenanced:/var/db/mmaintenanced:/usr/bin/false\n\
_darwindaemon:*:284:284:Darwin Daemon:/var/db/darwindaemon:/usr/bin/false\n\
_notification_proxy:*:285:285:Notification Proxy:/var/empty:/usr/bin/false\n\
_avphidbridge:*:288:288:Apple Virtual Platform HID Bridge:/var/empty:/usr/bin/false\n\
_biome:*:289:289:Biome:/var/db/biome:/usr/bin/false\n\
_backgroundassets:*:291:291:Background Assets Service:/var/empty:/usr/bin/false\n\
_mobilegestalthelper:*:293:293:MobileGestaltHelper:/var/empty:/usr/bin/false\n\
_audiomxd:*:294:294:Audio and MediaExperience Daemon:/var/db/audiomxd:/usr/bin/false\n\
_terminusd:*:295:295:Terminus:/var/db/terminus:/usr/bin/false\n\
_neuralengine:*:296:296:AppleNeuralEngine:/var/db/neuralengine:/usr/bin/false\n\
_eligibilityd:*:297:297:OS Eligibility Daemon:/var/db/eligibilityd:/usr/bin/false\n\
_systemstatusd:*:298:298:SystemStatus Services:/var/empty:/usr/bin/false\n\
_aonsensed:*:300:300:Always On Sense Daemon:/var/db/aonsensed:/usr/bin/false\n\
_modelmanagerd:*:301:301:Model Manager:/var/db/modelmanagerd:/usr/bin/false\n\
_reportsystemmemory:*:302:302:ReportSystemMemory:/var/empty:/usr/bin/false\n\
_swtransparencyd:*:303:303:Software Transparency Services:/var/db/swtransparencyd:/usr/bin/false\n\
_naturallanguaged:*:304:304:Natural Language Services:/var/db/com.apple.naturallanguaged:/usr/bin/false\n\
_spinandd:*:305:305:SPINAND Daemon:/var/empty:/usr/bin/false\n\
_corespeechd:*:306:306:CoreSpeech Services:/var/empty:/usr/bin/false\n\
_diagnosticservicesd:*:307:307:Diagnostic Services:/var/empty:/usr/bin/false\n\
_mds_stores:*:308:308:Spotlight File Metadata Index Daemon:/var/empty:/usr/bin/false\n\
_oahd:*:441:441:OAH Daemon:/var/empty:/usr/bin/false\n";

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

        let group_file = render_group(unix.groups(), unix.users());

        unix.bootstrap_filesystem(&macos_layout(
            group_file,
            identity.hostname(),
            standard_user.as_deref(),
        ))?;
        unix.network()?
            .init_loopback(Some(crate::unix::user::UserId::ROOT.actor_id()))?;
        // Audit logging over the Engine event stream: every mutation lands
        // in the virtual log file, observable by commands.
        crate::audit::attach(unix.engine(), crate::audit::AUDIT_LOG_PATH, None);
        // A real bundle in `/Applications` with realistic metadata:
        // observable installation state without modeling the GUI.
        let firefox_main = crate::macos::applications::ApplicationRegistry::new().install(
            unix.engine(),
            Some(crate::unix::user::UserId::ROOT.actor_id()),
            "Firefox",
            "17.2",
        )?;
        // The application's launch behavior.
        unix.commands_handle()
            .lock()
            .expect("command map lock poisoned")
            .insert(
                firefox_main,
                std::sync::Arc::new(crate::macos::applications::ApplicationCommand::new(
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

impl UnixFlavor for MacOS {
    fn unix(&self) -> &UnixOs {
        &self.unix
    }
}

/// The standard boot directory of macOS: root-owned, group `wheel`,
/// world-traversable. Full-form [`Entry::directory`] calls left in a layout
/// mark deviations from this default.
fn system_dir(path: &str) -> Entry {
    Entry::directory(path, FileMode::DIR_755, "root", "wheel")
}

/// The standard boot file of macOS: root-owned, group `wheel`,
/// world-readable.
fn system_file(path: &str, content: &'static str) -> Entry {
    Entry::file(path, FileMode::FILE_644, "root", "wheel", content)
}

/// The standard rendered-from-database boot file of macOS.
fn system_generated(path: &str, content: String) -> Entry {
    Entry::generated_file(path, FileMode::FILE_644, "root", "wheel", content)
}

/// The boot filesystem layout of macOS.
///
/// Common entries use [`system_dir`] / [`system_file`]; every full-form
/// entry is a deliberate deviation and should read as one.
fn macos_layout(group_file: String, hostname: &str, standard_user: Option<&str>) -> Vec<Entry> {
    let mut entries = vec![
        system_dir("/"),
        Entry::directory("/Applications", FileMode::DIR_755, "root", "admin"),
        system_dir("/System"),
        system_dir("/System/Library"),
        system_dir("/System/Library/CoreServices"),
        system_file(
            "/System/Library/CoreServices/SystemVersion.plist",
            SYSTEM_VERSION_PLIST,
        ),
        // Apple's launch daemons: the system ships a set of plist job
        // definitions under the System library.
        system_dir("/System/Library/LaunchDaemons"),
        system_file(
            "/System/Library/LaunchDaemons/bootps.plist",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict>\n\t<key>Label</key>\n\t<string>com.apple.bootps</string>\n</dict>\n</plist>\n",
        ),
        system_file(
            "/System/Library/LaunchDaemons/com.apple.ssh.plist",
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict>\n\t<key>Label</key>\n\t<string>com.openssh.sshd</string>\n\t<key>Program</key>\n\t<string>/usr/sbin/sshd</string>\n\t<key>Disabled</key>\n\t<true/>\n</dict>\n</plist>\n",
        ),
        Entry::directory("/Library", FileMode::DIR_755, "root", "admin"),
        // Third-party launch daemons and system preferences: empty on a
        // fresh install, which is where persistence and policy state will
        // appear.
        system_dir("/Library/LaunchDaemons"),
        system_dir("/Library/Preferences"),
        system_dir("/Library/Preferences/SystemConfiguration"),
        // The host-name state: the SystemConfiguration preferences, where
        // `scutil --get ComputerName|HostName|LocalHostName` reads it.
        // There is no `/etc/hostname` on macOS.
        Entry::generated_file(
            "/Library/Preferences/SystemConfiguration/preferences.plist",
            FileMode::FILE_644,
            "root",
            "wheel",
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
\t<key>ComputerName</key>\n\
\t<string>{hostname}</string>\n\
\t<key>HostName</key>\n\
\t<string>{hostname}</string>\n\
\t<key>LocalHostName</key>\n\
\t<string>{hostname}</string>\n\
</dict>\n\
</plist>\n"
            ),
        ),
        Entry::directory("/Users", FileMode::DIR_755, "root", "admin"),
        Entry::directory("/Users/Shared", FileMode::DIR_1777, "root", "wheel"),
        system_dir("/Volumes"),
        system_dir("/bin"),
        system_dir("/sbin"),
        system_dir("/usr"),
        system_dir("/usr/bin"),
        system_dir("/usr/sbin"),
        system_dir("/usr/lib"),
        system_dir("/usr/libexec"),
        system_dir("/usr/libexec/ApplicationFirewall"),
        system_dir("/usr/local"),
        system_dir("/usr/local/bin"),
        system_dir("/etc"),
        // The account file is static on macOS: the note header and the
        // system accounts, consulted only in single-user mode. Interactive
        // accounts live in Open Directory (`dscl`), never here. There is
        // no `/etc/shadow` on macOS — authentication is the directory
        // service's.
        system_file("/etc/passwd", PASSWD_FILE),
        system_generated("/etc/group", group_file),
        system_file(
            "/etc/hosts",
            "##\n# Host Database\n#\n# localhost is used to configure the loopback interface\n# when the system is booting.  Do not change this entry.\n##\n127.0.0.1\tlocalhost\n255.255.255.255\tbroadcasthost\n::1\tlocalhost\n",
        ),
        system_file("/etc/resolv.conf", "nameserver 127.0.0.1\n"),
        Entry::directory("/tmp", FileMode::DIR_1777, "root", "wheel"),
        Entry::file("/dev/null", FileMode::new(0o666), "root", "wheel", ""),
        system_dir("/var"),
        system_dir("/var/db"),
        system_dir("/var/log"),
        Entry::directory("/var/tmp", FileMode::DIR_1777, "root", "wheel"),
        system_dir("/private"),
        system_dir("/private/etc"),
        system_dir("/usr/share"),
        Entry::directory(
            "/Library/Application Support",
            FileMode::DIR_755,
            "root",
            "admin",
        ),
        system_dir("/System/Applications"),
        system_dir("/cores"),
        // System-wide shell startup files, like a real macOS:
        // every interactive session sources these before the prompt.
        system_file(
            "/etc/zshrc",
            "# System-wide profile for interactive zsh(1) shells (virtual).\n             # Keep command history in the home directory, like macOS.\n             HISTFILE=$HOME/.zsh_history\n             HISTSIZE=2000\n             SAVEHIST=1000\n",
        ),
        system_file(
            "/etc/bashrc",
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
            "Library",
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
        // The library subdirectories a fresh home ships with: preferences
        // (the `defaults` plists), launch agents (user persistence),
        // application support, and logs.
        for folder in ["Preferences", "LaunchAgents", "Application Support", "Logs"] {
            entries.push(Entry::directory(
                &format!("/Users/{user}/Library/{folder}"),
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
