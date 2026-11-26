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
use super::unix::bootstrap::Entry;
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
pub mod preferences;

/// The login shell of all default accounts.
const SHELL: &str = "/bin/zsh";

/// The group whose members may elevate via `sudo`.
const PRIVILEGED_GROUP: &str = "admin";

/// The uid of the standard user account.
const STANDARD_USER_UID: u32 = 501;

/// The gid of the `staff` group.
const STAFF_GROUP_GID: u32 = 20;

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

/// The `/etc/group` content of a fresh macOS: the Open Directory note and
/// the system groups with their members (passwords are `*`). Like
/// `/etc/passwd`, this file is consulted only in single-user mode; the
/// directory service is the live store.
const GROUP_FILE: &str = "##\n\
# Group Database\n\
# \n\
# Note that this file is consulted directly only when the system is running\n\
# in single-user mode.  At other times this information is provided by\n\
# Open Directory.\n\
#\n\
# See the opendirectoryd(8) man page for additional information about\n\
# Open Directory.\n\
##\n\
nobody:*:-2:\n\
nogroup:*:-1:\n\
wheel:*:0:root\n\
daemon:*:1:root\n\
kmem:*:2:root\n\
sys:*:3:root\n\
tty:*:4:root\n\
operator:*:5:root\n\
mail:*:6:_teamsserver\n\
bin:*:7:\n\
procview:*:8:root\n\
procmod:*:9:root\n\
owner:*:10:\n\
everyone:*:12:\n\
_taskgated:*:13:_taskgated\n\
group:*:16:\n\
staff:*:20:root\n\
_networkd:*:24:\n\
_installassistant:*:25:\n\
_lp:*:26:\n\
_postfix:*:27:\n\
_postdrop:*:28:\n\
certusers:*:29:root,_jabber,_postfix,_cyrus,_calendar,_dovecot,_ftp\n\
_keytabusers:*:30:_calendar,_jabber,_postfix\n\
_scsd:*:31:\n\
_ces:*:32:\n\
_appstore:*:33:_appstore\n\
utmp:*:45:\n\
authedusers:*:50:\n\
interactusers:*:51:\n\
netusers:*:52:\n\
consoleusers:*:53:\n\
_mcxalr:*:54:\n\
_appleevents:*:55:\n\
_geod:*:56:\n\
_devdocs:*:59:\n\
_sandbox:*:60:\n\
localaccounts:*:61:\n\
netaccounts:*:62:\n\
_mdnsresponder:*:65:\n\
_uucp:*:66:\n\
_ard:*:67:\n\
dialer:*:68:\n\
network:*:69:\n\
_www:*:70:_devicemgr,_teamsserver\n\
_eppc:*:71:_eppc\n\
_cvs:*:72:\n\
_svn:*:73:\n\
_mysql:*:74:\n\
_sshd:*:75:\n\
_qtss:*:76:\n\
_mailman:*:78:\n\
_appserverusr:*:79:\n\
admin:*:80:root\n\
_appserveradm:*:81:\n\
_clamav:*:82:\n\
_amavisd:*:83:\n\
_jabber:*:84:\n\
_appowner:*:87:\n\
_windowserver:*:88:\n\
_spotlight:*:89:\n\
accessibility:*:90:\n\
_tokend:*:91:\n\
_securityagent:*:92:\n\
_calendar:*:93:_teamsserver\n\
_teamsserver:*:94:_devicemgr\n\
_update_sharing:*:95:\n\
_installer:*:96:\n\
_atsserver:*:97:\n\
_lpadmin:*:98:\n\
_unknown:*:99:\n\
_lpoperator:*:100:\n\
_softwareupdate:*:200:_softwareupdate\n\
_guest:*:201:\n\
_coreaudiod:*:202:\n\
_screensaver:*:203:\n\
_developer:*:204:\n\
_locationd:*:205:\n\
_detachedsig:*:207:_locationd\n\
_trustevaluationagent:*:208:\n\
_odchpass:*:209:_teamsserver\n\
_timezone:*:210:\n\
_lda:*:211:\n\
_cvms:*:212:\n\
_usbmuxd:*:213:\n\
_dpaudio:*:215:_dpaudio\n\
_postgres:*:216:_devicemgr,_calendar,_teamsserver,_xserverdocs\n\
_devicemgr:*:220:\n\
_webauthserver:*:221:_teamsserver,_devicemgr\n\
_netbios:*:222:\n\
_warmd:*:224:_warmd\n\
_dovenull:*:227:\n\
_netstatistics:*:228:\n\
_assetcache:*:235:\n\
_coremediaiod:*:236:\n\
_launchservicesd:*:239:\n\
_iconservices:*:240:\n\
_distnote:*:241:\n\
_nsurlsessiond:*:242:\n\
_displaypolicyd:*:244:\n\
_astris:*:245:\n\
_gamecontrollerd:*:247:\n\
_mbsetupuser:*:248:\n\
_ondemand:*:249:\n\
_analyticsusers:*:250:_analyticsd,_networkd,_timed,_reportmemoryexception,_mbsetupuser\n\
_xserverdocs:*:251:\n\
_wwwproxy:*:252:\n\
_mobileasset:*:253:\n\
_findmydevice:*:254:\n\
_datadetectors:*:257:\n\
_captiveagent:*:258:\n\
_ctkd:*:259:\n\
_applepay:*:260:\n\
_hidd:*:261:\n\
_cmiodalassistants:*:262:\n\
_analyticsd:*:263:_analyticsd\n\
_webdeveloper:*:264:\n\
_fpsd:*:265:_fpsd\n\
_timed:*:266:\n\
_nearbyd:*:268:_nearbyd\n\
_reportmemoryexception:*:269:_reportmemoryexception\n\
_driverkit:*:270:_driverkit\n\
_diskimagesiod:*:271:_diskimagesiod\n\
_logd:*:272:_logd\n\
_appinstalld:*:273:_appinstalld\n\
_installcoordinationd:*:274:_installcoordinationd\n\
_demod:*:275:_demod\n\
_rmd:*:277:_rmd\n\
_accessoryupdater:*:278:_accessoryupdater\n\
_knowledgegraphd:*:279:_knowledgegraphd\n\
_coreml:*:280:_coreml\n\
_sntpd:*:281:_sntpd,_timed\n\
_trustd:*:282:_trustd\n\
_mmaintenanced:*:283:_mmaintenanced\n\
_darwindaemon:*:284:_darwindaemon\n\
_notification_proxy:*:285:\n\
_avphidbridge:*:288:_avphidbridge\n\
_biome:*:289:_biome\n\
_backgroundassets:*:291:_backgroundassets\n\
_mobilegestalthelper:*:293:\n\
_audiomxd:*:294:\n\
_terminusd:*:295:\n\
_neuralengine:*:296:_neuralengine\n\
_eligibilityd:*:297:_eligibilityd\n\
_systemstatusd:*:298:_systemstatusd\n\
_aonsensed:*:300:_aonsensed\n\
_modelmanagerd:*:301:_modelmanagerd\n\
_reportsystemmemory:*:302:_reportsystemmemory\n\
_swtransparencyd:*:303:_swtransparencyd\n\
_naturallanguaged:*:304:_naturallanguaged\n\
_spinandd:*:305:_spinandd\n\
_corespeechd:*:306:_corespeechd\n\
_diagnosticservicesd:*:307:_diagnosticservicesd\n\
_mds_stores:*:308:_mds_stores\n\
com.apple.access_ftp:*:395:\n\
com.apple.access_disabled:*:396:\n\
com.apple.access_sessionkey:*:397:\n\
com.apple.access_screensharing:*:398:\n\
com.apple.access_ssh:*:399:\n\
com.apple.access_remote_ae:*:400:\n\
_oahd:*:441:_oahd\n";

/// The executable search path.
const PATH: &str = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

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
            PasswordState::locked(),
        ))?;

        let groups = UnixGroupDatabase::new();
        groups.add(UnixGroup::new("wheel", GroupId::ROOT, []))?;

        // The directory service: the system accounts and groups of a real
        // macOS, parsed from the same static files a fresh machine ships —
        // so `dscl . -list /Users` reports what `cat /etc/passwd` shows,
        // exactly as on the real machine.
        seed_directory_service(&users, &groups)?;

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
            // The standard user joins the seeded `staff` and `admin`
            // groups, like a real macOS account (root stays a member of
            // both, exactly as the group file states).
            if let Some(staff) = groups.by_name("staff") {
                groups.add_member(staff.gid(), &name)?;
            }
            if let Some(admin) = groups.by_name("admin") {
                groups.add_member(admin.gid(), &name)?;
            }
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
        // A default APFS volume: names are case-insensitive, case-preserving.
        unix.engine().set_case_insensitive_names(true);

        unix.bootstrap_filesystem(&macos_layout(identity.hostname(), standard_user.as_deref()))?;
        unix.network()?
            .init_loopback(Some(crate::unix::user::UserId::ROOT.actor_id()))?;
        // Audit logging over the Engine event stream: every mutation lands
        // in the virtual log file, observable by commands.
        crate::audit::attach(unix.engine(), crate::audit::AUDIT_LOG_PATH, None);
        // Homebrew's searchable upstream catalog has no canonical on-machine
        // home, so it is seeded once into detached state. Installations never
        // write there; their authority is Cellar/Caskroom and their artifacts.
        crate::macos::commands::brew::seed_catalog(&unix)?;
        unix.install_default_commands()?;
        let macos_bindings =
            crate::macos::commands::install(&unix, crate::unix::user::UserId::ROOT)?;
        // Homebrew owns its executable and prefix as the installing user on
        // Apple Silicon. The OS bootstraps the command, then leaves it in the
        // same ownership state the Homebrew installer would.
        if standard_user.is_some()
            && let Some((brew_object, _)) = macos_bindings
                .iter()
                .find(|(_, command)| command.name() == "brew")
        {
            let root = Some(crate::unix::user::UserId::ROOT.actor_id());
            unix.engine().set_owner(
                root,
                *brew_object,
                Some(crate::unix::user::UserId::new(STANDARD_USER_UID).actor_id()),
            )?;
            unix.engine().set_permissions(
                root,
                *brew_object,
                crate::unix::attrs::UnixAttrs {
                    mode: FileMode::FILE_755,
                    gid: crate::unix::group::GroupId::new(80),
                }
                .to_authorization(),
            )?;
        }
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

/// Seeds the Open Directory store with the system accounts and groups a
/// fresh macOS ships, parsed from the same static files (`/etc/passwd`,
/// `/etc/group`).
///
/// The accounts are all locked: they exist so `dscl` and the group
/// memberships are real, but none of them can authenticate. The `-1`/`-2`
/// sentinels of `nogroup` and `nobody` are stored as their unsigned forms,
/// as the real directory service stores them.
fn seed_directory_service(
    users: &UnixUserDatabase,
    groups: &UnixGroupDatabase,
) -> Result<(), OsError> {
    for line in PASSWD_FILE.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 {
            continue;
        }
        // The `-1`/`-2` sentinels (`nogroup`, `nobody`) appear in the
        // directory service as their unsigned forms, exactly as the real
        // machine stores them.
        let (Ok(uid), Ok(gid)) = (
            fields[2].parse::<i64>().map(|id| id as u32),
            fields[3].parse::<i64>().map(|id| id as u32),
        ) else {
            continue;
        };
        if users.by_name(fields[0]).is_some() {
            continue;
        }
        users.add(UnixUser::new(
            fields[0],
            UserId::new(uid),
            GroupId::new(gid),
            fields[4],
            fields[5],
            fields[6],
            PasswordState::locked(),
        ))?;
    }
    for line in GROUP_FILE.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 3 {
            continue;
        }
        let Ok(gid) = fields[2].parse::<i64>().map(|id| id as u32) else {
            continue;
        };
        if groups.by_name(fields[0]).is_some() {
            continue;
        }
        let members: Vec<String> = fields
            .get(3)
            .into_iter()
            .flat_map(|list| list.split(','))
            .filter(|name| users.by_name(name).is_some())
            .map(str::to_owned)
            .collect();
        groups.add(UnixGroup::new(fields[0], GroupId::new(gid), members))?;
    }
    Ok(())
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

/// macOS's `/etc/sudoers`, trimmed to its effective lines.
const SUDOERS: &str = "#\n\
# Sample /etc/sudoers file.\n\
#\n\
# This file MUST be edited with the 'visudo' command as root.\n\
#\n\
# See the sudoers man page for the details on how to write a sudoers file.\n\
\n\
##\n\
# Override built-in defaults\n\
##\n\
Defaults\tenv_reset\n\
Defaults\tenv_keep += \"BLOCKSIZE\"\n\
Defaults\tenv_keep += \"HOME MAIL\"\n\
Defaults\tlecture_file = \"/etc/sudo_lecture\"\n\
\n\
##\n\
# User specification\n\
##\n\
\n\
# root and users in group wheel can run anything on any machine as any user\n\
root\t\tALL = (ALL) ALL\n\
%admin\t\tALL = (ALL) ALL\n\
\n\
## Read drop-in files from /private/etc/sudoers.d\n\
## (the '#' here does not indicate a comment)\n\
#includedir /private/etc/sudoers.d\n";

/// The boot filesystem layout of macOS.
///
/// Common entries use [`system_dir`] / [`system_file`]; every full-form
/// entry is a deliberate deviation and should read as one.
fn macos_layout(hostname: &str, standard_user: Option<&str>) -> Vec<Entry> {
    let homebrew_owner = standard_user.unwrap_or("root");
    let mut entries = vec![
        system_dir("/"),
        Entry::directory("/Applications", FileMode::new(0o775), "root", "admin"),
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
        system_dir("/opt"),
        // The supported Apple Silicon Homebrew prefix. Homebrew owns its
        // prefix as the installing user and never needs a detached record
        // of what is installed: formulae live in Cellar, casks in Caskroom,
        // and linked commands in bin.
        Entry::directory(
            "/opt/homebrew",
            FileMode::new(0o775),
            homebrew_owner,
            "admin",
        ),
        Entry::directory(
            "/opt/homebrew/bin",
            FileMode::new(0o775),
            homebrew_owner,
            "admin",
        ),
        Entry::directory(
            "/opt/homebrew/Cellar",
            FileMode::new(0o775),
            homebrew_owner,
            "admin",
        ),
        Entry::directory(
            "/opt/homebrew/Caskroom",
            FileMode::new(0o775),
            homebrew_owner,
            "admin",
        ),
        Entry::directory(
            "/opt/homebrew/opt",
            FileMode::new(0o775),
            homebrew_owner,
            "admin",
        ),
        // The real home of the top-level links: `/private/etc`,
        // `/private/tmp`, and `/private/var` hold what `/etc`, `/tmp`, and
        // `/var` point at — the layout a real macOS ships, where the
        // links are declared after their targets.
        system_dir("/private"),
        system_dir("/private/etc"),
        Entry::directory("/private/tmp", FileMode::DIR_1777, "root", "wheel"),
        system_dir("/private/var"),
        system_dir("/private/var/db"),
        system_dir("/private/var/log"),
        Entry::directory("/private/var/tmp", FileMode::DIR_1777, "root", "wheel"),
        // The account file is static on macOS: the note header and the
        // system accounts, consulted only in single-user mode. Interactive
        // accounts live in Open Directory (`dscl`), never here. There is
        // no `/etc/shadow` on macOS — authentication is the directory
        // service's.
        system_file("/private/etc/passwd", PASSWD_FILE),
        // The group file is static too, like `/etc/passwd`: the note
        // header and the system groups. Memberships live in the directory
        // service (`dscl`).
        system_file("/private/etc/group", GROUP_FILE),
        system_file(
            "/private/etc/hosts",
            "##\n# Host Database\n#\n# localhost is used to configure the loopback interface\n# when the system is booting.  Do not change this entry.\n##\n127.0.0.1\tlocalhost\n255.255.255.255\tbroadcasthost\n::1\tlocalhost\n",
        ),
        system_file("/private/etc/resolv.conf", "nameserver 127.0.0.1\n"),
        Entry::file(
            "/private/etc/sudoers",
            FileMode::FILE_440,
            "root",
            "wheel",
            SUDOERS,
        ),
        Entry::directory("/private/etc/sudoers.d", FileMode::DIR_755, "root", "wheel"),
        // System-wide shell startup files, like a real macOS:
        // every interactive session sources these before the prompt.
        system_file(
            "/private/etc/zshrc",
            "# System-wide profile for interactive zsh(1) shells (virtual).\n             # Keep command history in the home directory, like macOS.\n             HISTFILE=$HOME/.zsh_history\n             HISTSIZE=2000\n             SAVEHIST=1000\n",
        ),
        system_file(
            "/private/etc/bashrc",
            "# System-wide .bashrc file for interactive bash(1) shells (virtual).\n             PS1='\\h:\\W \\u\\$ '\n",
        ),
        // The top-level links, exactly as a real macOS has them.
        Entry::symlink("/etc", "/private/etc", "root", "wheel"),
        Entry::symlink("/tmp", "/private/tmp", "root", "wheel"),
        Entry::symlink("/var", "/private/var", "root", "wheel"),
        Entry::file("/dev/null", FileMode::new(0o666), "root", "wheel", ""),
        system_dir("/usr/share"),
        Entry::directory(
            "/Library/Application Support",
            FileMode::DIR_755,
            "root",
            "admin",
        ),
        system_dir("/System/Applications"),
        system_dir("/cores"),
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
    // Declaration order is materialization order: the `/private` targets
    // and their content precede the top-level links that point at them.
    entries
}
