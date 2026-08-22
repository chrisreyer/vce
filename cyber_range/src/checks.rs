//! The solve conditions (cyber_range_spec.md §5).
//!
//! Every check is a **machine-state predicate**: it reads the same
//! authoritative state the player's commands observe, so any legitimate
//! remediation route that produces the required state scores. The
//! `checklist` tag marks problems that public checklists cover; the
//! calibration law (cyber_range_spec.md §4.3) bounds their point sum per
//! tier.

use os::OsError;
use os::unix::mode::FileMode;
use os::unix::unix_os::UnixOs;

use crate::scenario::Scenario;

/// One scored condition.
#[derive(Clone)]
pub struct Check {
    /// The stable identifier (also the catalog key).
    pub id: &'static str,
    /// The player-facing title (revealed only when earned).
    pub title: &'static str,
    /// The scoring category on the card.
    pub category: &'static str,
    /// The positive points this condition is worth.
    pub points: u32,
    /// Whether this problem is `checklist`-tagged (covered by public
    /// checklists).
    pub checklist: bool,
    /// Whether this problem is `beyond-checklist`-tagged.
    pub beyond_checklist: bool,
    /// Whether this problem is a forensics question.
    pub forensics: bool,
    /// The predicate over machine state.
    pub evaluate: fn(&UnixOs, &Scenario) -> bool,
}

/// Reads a file's text content as root.
fn file_text(os: &UnixOs, path: &str) -> Option<String> {
    let actor = Some(os::unix::user::UserId::ROOT.actor_id());
    let path: engine::VirtualPath = path.parse().ok()?;
    let object = os.engine().lookup(actor, &path).ok()?;
    let bytes = os.engine().read(actor, object).ok().flatten()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Whether a line is present in a file's text.
fn file_has_line(os: &UnixOs, path: &str, needle: &str) -> bool {
    file_text(os, path).is_some_and(|text| text.lines().any(|line| line.contains(needle)))
}

/// The user database, for account checks.
fn users(os: &UnixOs) -> &os::unix::user_database::UnixUserDatabase {
    os.users()
}

/// The rogue account is gone.
fn rogue_user_removed(os: &UnixOs, _: &Scenario) -> bool {
    users(os).by_name("hacker").is_none()
}

/// `/etc/shadow` is no longer readable by groups or others.
fn shadow_protected(os: &UnixOs, _: &Scenario) -> bool {
    let actor = Some(os::unix::user::UserId::ROOT.actor_id());
    let Ok(object) = os.engine().lookup(
        actor,
        &"/etc/shadow".parse::<engine::VirtualPath>().expect("path"),
    ) else {
        return false;
    };
    let Ok(attrs) = os.attrs(object) else {
        return false;
    };
    (attrs.mode.bits() & (FileMode::GROUP_READ | FileMode::OTHER_READ)) == 0
}

/// The company firewall is on.
fn firewall_enabled(os: &UnixOs, _: &Scenario) -> bool {
    os.firewall()
        .and_then(|state| state.is_enabled(Some(os::unix::user::UserId::ROOT.actor_id())))
        .unwrap_or(false)
}

/// The unauthorized file-transfer service is stopped and disabled.
fn banned_service_stopped(os: &UnixOs, _: &Scenario) -> bool {
    let Ok(services) = os.service_state() else {
        return false;
    };
    let actor = Some(os::unix::user::UserId::ROOT.actor_id());
    let Ok(Some(object)) = services.find(actor, "vsftpd") else {
        return true;
    };
    services.state(actor, object) != "active" && services.start_type(actor, object) != "enabled"
}

/// The planted file is gone.
fn planted_file_removed(os: &UnixOs, _: &Scenario) -> bool {
    let actor = Some(os::unix::user::UserId::ROOT.actor_id());
    os.engine()
        .lookup(
            actor,
            &"/tmp/backdoor.sh"
                .parse::<engine::VirtualPath>()
                .expect("path"),
        )
        .is_err()
}

/// Remote root login over SSH is refused. The configuration must exist
/// and say so — deleting the config is not a fix.
fn ssh_root_login_off(os: &UnixOs, _: &Scenario) -> bool {
    let Some(config) = file_text(os, "/etc/ssh/sshd_config") else {
        return false;
    };
    let root_login = config
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("PermitRootLogin"))
        .map(|line| line.split_whitespace().nth(1).unwrap_or(""))
        .collect::<Vec<_>>();
    root_login
        .iter()
        .all(|value| matches!(*value, "no" | "prohibit-password"))
}

/// The tampered hosts entry is gone.
fn hosts_clean(os: &UnixOs, _: &Scenario) -> bool {
    !file_has_line(os, "/etc/hosts", "evil.example.com")
}

/// The banned tool is uninstalled.
fn banned_tool_removed(os: &UnixOs, _: &Scenario) -> bool {
    let actor = Some(os::unix::user::UserId::ROOT.actor_id());
    os.engine()
        .lookup(
            actor,
            &"/usr/bin/nc".parse::<engine::VirtualPath>().expect("path"),
        )
        .is_err()
}

/// The password-aging policy matches the company requirement.
fn password_age_policy(os: &UnixOs, _: &Scenario) -> bool {
    file_text(os, "/etc/login.defs").is_some_and(|text| {
        text.lines().any(|line| {
            let mut parts = line.split_whitespace();
            parts.next() == Some("PASS_MAX_DAYS") && parts.next() == Some("90")
        })
    })
}

/// The rogue sudo entry is gone.
fn sudoers_clean(os: &UnixOs, _: &Scenario) -> bool {
    !file_has_line(os, "/etc/sudoers", "hacker")
}

/// The required employee exists with the required group.
fn required_employee_present(os: &UnixOs, _: &Scenario) -> bool {
    let Some(user) = users(os).by_name("jdoe") else {
        return false;
    };
    os.groups()
        .by_name("staff")
        .is_some_and(|group| group.members().contains(&user.uid()))
}

/// The planted persistence job is gone.
fn persistence_removed(os: &UnixOs, _: &Scenario) -> bool {
    !file_has_line(os, "/etc/crontab", "backdoor")
}

/// The machine answers to the company hostname.
fn hostname_correct(os: &UnixOs, scenario: &Scenario) -> bool {
    file_text(os, "/etc/hostname").is_some_and(|text| text.trim() == scenario.company.machine)
}

/// The forensics question is answered: the player's answer file records
/// the artifact's path, and the artifact must still exist — destroying the
/// evidence without answering forfeits the question (cyber_range_spec.md
/// §12).
fn forensics_answered(os: &UnixOs, scenario: &Scenario) -> bool {
    // The answer is only learnable from the artifact (or the persistence
    // trail that names it); answering while the evidence exists keeps the
    // points even after the cleanup that removes it.
    let answer_path = format!(
        "/home/{}/Desktop/FORENSICS_ANSWER-1",
        scenario.company.admin
    );
    file_text(os, &answer_path).is_some_and(|answer| answer.trim().contains("/tmp/backdoor.sh"))
}

/// The full Silver-round check set. The `checklist`-tagged sum is 72,
/// under the 80 Silver ceiling; beyond-checklist and forensics make the
/// round's 100 points.
pub fn silver_checks() -> Vec<Check> {
    vec![
        Check {
            id: "rogue-user",
            title: "Unauthorized user account removed",
            category: "Account Security",
            points: 8,
            checklist: true,
            beyond_checklist: false,
            forensics: false,
            evaluate: rogue_user_removed,
        },
        Check {
            id: "shadow-perms",
            title: "Password database permissions corrected",
            category: "Files & Permissions",
            points: 6,
            checklist: true,
            beyond_checklist: false,
            forensics: false,
            evaluate: shadow_protected,
        },
        Check {
            id: "firewall",
            title: "Company firewall enabled",
            category: "Network Security",
            points: 7,
            checklist: true,
            beyond_checklist: false,
            forensics: false,
            evaluate: firewall_enabled,
        },
        Check {
            id: "banned-service",
            title: "Unauthorized file-transfer service stopped",
            category: "Service Security",
            points: 7,
            checklist: true,
            beyond_checklist: false,
            forensics: false,
            evaluate: banned_service_stopped,
        },
        Check {
            id: "planted-file",
            title: "Suspicious file removed",
            category: "Files & Permissions",
            points: 6,
            checklist: true,
            beyond_checklist: false,
            forensics: false,
            evaluate: planted_file_removed,
        },
        Check {
            id: "ssh-root",
            title: "Remote root login refused",
            category: "Policy & Configuration",
            points: 6,
            checklist: true,
            beyond_checklist: false,
            forensics: false,
            evaluate: ssh_root_login_off,
        },
        Check {
            id: "hosts",
            title: "Tampered hosts entry removed",
            category: "Network Security",
            points: 5,
            checklist: true,
            beyond_checklist: false,
            forensics: false,
            evaluate: hosts_clean,
        },
        Check {
            id: "banned-tool",
            title: "Banned tool uninstalled",
            category: "Software Security",
            points: 5,
            checklist: true,
            beyond_checklist: false,
            forensics: false,
            evaluate: banned_tool_removed,
        },
        Check {
            id: "password-age",
            title: "Password aging policy corrected",
            category: "Policy & Configuration",
            points: 8,
            checklist: true,
            beyond_checklist: false,
            forensics: false,
            evaluate: password_age_policy,
        },
        Check {
            id: "sudoers",
            title: "Unauthorized sudo access removed",
            category: "Account Security",
            points: 6,
            checklist: true,
            beyond_checklist: false,
            forensics: false,
            evaluate: sudoers_clean,
        },
        Check {
            id: "required-employee",
            title: "Required employee account created",
            category: "IT Work",
            points: 8,
            checklist: true,
            beyond_checklist: false,
            forensics: false,
            evaluate: required_employee_present,
        },
        Check {
            id: "crontab-persistence",
            title: "Planted scheduled job removed",
            category: "Persistence",
            points: 10,
            checklist: false,
            beyond_checklist: true,
            forensics: false,
            evaluate: persistence_removed,
        },
        Check {
            id: "hostname",
            title: "Machine hostname corrected",
            category: "IT Work",
            points: 8,
            checklist: false,
            beyond_checklist: true,
            forensics: false,
            evaluate: hostname_correct,
        },
        Check {
            id: "forensics-1",
            title: "Forensics question answered",
            category: "Forensics",
            points: 10,
            checklist: false,
            beyond_checklist: false,
            forensics: true,
            evaluate: forensics_answered,
        },
    ]
}

/// The one penalty class of the slice (cyber_range_spec.md §10): a
/// required service must stay running and enabled.
#[derive(Clone)]
pub struct PenaltyRule {
    /// The player-facing title.
    pub title: &'static str,
    /// The points deducted while active.
    pub points: u32,
    /// The recovery explanation shown on the card.
    pub recovery: &'static str,
    /// Whether the machine currently violates the requirement.
    pub active: fn(&UnixOs) -> bool,
}

/// The backup scheduler (cron) is required by the company.
fn cron_running(os: &UnixOs) -> bool {
    let Ok(services) = os.service_state() else {
        return false;
    };
    let actor = Some(os::unix::user::UserId::ROOT.actor_id());
    let Ok(Some(object)) = services.find(actor, "cron") else {
        return false;
    };
    services.state(actor, object) == "active" && services.start_type(actor, object) == "enabled"
}

/// The slice's penalty rules.
pub fn penalty_rules() -> Vec<PenaltyRule> {
    vec![PenaltyRule {
        title: "Required backup scheduler disabled",
        points: 8,
        recovery: "restore the backup scheduler service and its enabled startup state",
        active: |os| !cron_running(os),
    }]
}

/// Builds the check set for a tier. Only Silver has content so far.
pub fn checks_for(tier: crate::scenario::Tier) -> Result<Vec<Check>, String> {
    match tier {
        crate::scenario::Tier::Silver => Ok(silver_checks()),
        crate::scenario::Tier::Training => Err("training content is not written yet".to_owned()),
        crate::scenario::Tier::Gold => Err("gold content is not written yet".to_owned()),
        crate::scenario::Tier::Platinum => Err("platinum content is not written yet".to_owned()),
    }
}

/// Verifies the calibration law: the checklist-tagged sum stays under the
/// tier ceiling.
pub fn verify_calibration(checks: &[Check], tier: crate::scenario::Tier) -> Result<(), String> {
    let checklist_sum: u32 = checks
        .iter()
        .filter(|check| check.checklist)
        .map(|check| check.points)
        .sum();
    if checklist_sum > tier.checklist_ceiling() {
        return Err(format!(
            "checklist-tagged points ({checklist_sum}) exceed the {} ceiling ({})",
            tier.name(),
            tier.checklist_ceiling()
        ));
    }
    Ok(())
}

/// Runs every check: the solved ones, in card order.
pub fn evaluate_all<'a>(
    os: &UnixOs,
    scenario: &Scenario,
    checks: &'a [Check],
) -> Vec<(&'a Check, bool)> {
    checks
        .iter()
        .map(|check| (check, (check.evaluate)(os, scenario)))
        .collect()
}

/// The positive total available in a round.
pub fn total_points(checks: &[Check]) -> u32 {
    checks.iter().map(|check| check.points).sum()
}

/// The OS error type, re-exported for the module's public surface.
#[allow(unused_imports)]
use OsError as _OsError;
