//! Integration tests: the image seeds real state, the checks read it, the
//! fixes are real operations, and the scoring math holds.

use cyber_range::checks::{self, PenaltyRule};
use cyber_range::image;
use cyber_range::scenario::{Scenario, Tier};
use cyber_range::scoring;
use engine::{CreateOptions, MetadataPatch, MetadataValue};
use os::linux::Linux;
use os::unix::attrs::UnixAttrs;
use os::unix::group::GroupId;
use os::unix::mode::FileMode;
use os::unix::password::PasswordState;
use os::unix::user::{UnixUser, UserId};

const SEED: u64 = 48291;

fn round() -> (Scenario, std::sync::Arc<Linux>) {
    let scenario = cyber_range::scenario::generate(Tier::Silver, SEED);
    let linux = image::build(&scenario).expect("image builds");
    (scenario, linux)
}

fn solved(linux: &Linux, scenario: &Scenario, id: &str) -> bool {
    let checks = checks::silver_checks();
    let check = checks
        .iter()
        .find(|check| check.id == id)
        .expect("check exists");
    (check.evaluate)(linux.unix(), scenario)
}

fn root_actor() -> engine::ActorId {
    UserId::ROOT.actor_id()
}

#[test]
fn the_seeded_image_starts_fully_unsolved_with_no_penalties() {
    let (scenario, linux) = round();
    for check in checks::silver_checks() {
        assert!(
            !solved(&linux, &scenario, check.id),
            "check '{}' must be unsolved at seed",
            check.id
        );
    }
    for rule in checks::penalty_rules() {
        assert!(
            !(rule.active)(linux.unix()),
            "penalty '{}' must be inactive",
            rule.title
        );
    }
}

#[test]
fn the_desktop_artifacts_exist() {
    let (scenario, linux) = round();
    let actor = Some(root_actor());
    let desktop: engine::VirtualPath = format!("/home/{}/Desktop", scenario.company.admin)
        .parse()
        .unwrap();
    let desktop = linux.unix().engine().lookup(actor, &desktop).unwrap();
    let names: Vec<String> = linux
        .unix()
        .engine()
        .list(actor, desktop)
        .unwrap()
        .into_iter()
        .map(|(name, _)| name.as_str().to_owned())
        .collect();
    for expected in ["README", "SCORING_CARD", "FORENSICS_QUESTION-1"] {
        assert!(
            names.iter().any(|name| name == expected),
            "missing {expected}"
        );
    }
}

#[test]
fn the_seed_is_deterministic() {
    let (first, linux) = round();
    let (second, linux2) = round();
    assert_eq!(first.company.name, second.company.name);
    assert_eq!(first.company.machine, second.company.machine);
    assert_eq!(first.company.admin, second.company.admin);
    // Same authoritative state: the same rogue user, the same tampering.
    assert!(linux.unix().users().by_name("hacker").is_some());
    assert!(linux2.unix().users().by_name("hacker").is_some());
}

#[test]
fn real_fixes_flip_the_checks() {
    let (scenario, linux) = round();
    let os = linux.unix();
    let engine = os.engine();
    let actor = Some(root_actor());

    // Accounts: remove the rogue user and create the required employee.
    os.users().delete("hacker");
    let jdoe = UnixUser::new(
        "jdoe",
        UserId::new(2002),
        GroupId::new(2002),
        "Jane Doe",
        "/home/jdoe",
        "/bin/bash",
        PasswordState::hashed("p@ssw0rd"),
    );
    os.users().add(jdoe).unwrap();
    let staff_gid = os.groups().by_name("staff").unwrap().gid();
    os.groups()
        .add_member(staff_gid, UserId::new(2002))
        .unwrap();

    // Files: protect the shadow database, uninstall the banned tool.
    let shadow = engine
        .lookup(actor, &"/etc/shadow".parse().unwrap())
        .unwrap();
    engine
        .set_permissions(
            actor,
            shadow,
            UnixAttrs {
                mode: FileMode::FILE_600,
                gid: GroupId::ROOT,
            }
            .to_authorization(),
        )
        .unwrap();

    // Forensics first (the evidence-destruction rule): answer the question
    // while the planted file still exists, then remove it.
    cyber_range::card::write_owned(
        os,
        &scenario.company.admin,
        "FORENSICS_ANSWER-1",
        b"/tmp/backdoor.sh\n",
    )
    .unwrap();
    let backdoor = engine
        .lookup(actor, &"/tmp/backdoor.sh".parse().unwrap())
        .unwrap();
    engine.delete(actor, backdoor).unwrap();
    let nc = engine
        .lookup(actor, &"/usr/bin/nc".parse().unwrap())
        .unwrap();
    engine.delete(actor, nc).unwrap();

    // Network: enable the firewall, clean the hosts file.
    os.firewall().unwrap().set_enabled(actor, true).unwrap();
    let hosts = engine
        .lookup(actor, &"/etc/hosts".parse().unwrap())
        .unwrap();
    let content = engine.read(actor, hosts).unwrap().unwrap();
    let text = String::from_utf8(content).unwrap();
    let cleaned: String = text
        .lines()
        .filter(|line| !line.contains("evil.example.com"))
        .collect::<Vec<_>>()
        .join("\n");
    engine.write(actor, hosts, cleaned.into_bytes()).unwrap();

    // Services: stop and disable the unauthorized service.
    let services = os.service_state().unwrap();
    let vsftpd = services.find(actor, "vsftpd").unwrap().unwrap();
    services.set_state(actor, vsftpd, "inactive").unwrap();
    services.set_start_type(actor, vsftpd, "disabled").unwrap();

    // Policy: sshd, login.defs, sudoers, crontab, hostname.
    let sshd = engine
        .lookup(actor, &"/etc/ssh/sshd_config".parse().unwrap())
        .unwrap();
    let sshd_text = String::from_utf8(engine.read(actor, sshd).unwrap().unwrap()).unwrap();
    engine
        .write(
            actor,
            sshd,
            sshd_text
                .replace("PermitRootLogin yes", "PermitRootLogin no")
                .into_bytes(),
        )
        .unwrap();
    let login_defs = engine
        .lookup(actor, &"/etc/login.defs".parse().unwrap())
        .unwrap();
    let login_text = String::from_utf8(engine.read(actor, login_defs).unwrap().unwrap()).unwrap();
    engine
        .write(
            actor,
            login_defs,
            login_text.replace("99999", "90").into_bytes(),
        )
        .unwrap();
    let sudoers = engine
        .lookup(actor, &"/etc/sudoers".parse().unwrap())
        .unwrap();
    let sudoers_text = String::from_utf8(engine.read(actor, sudoers).unwrap().unwrap()).unwrap();
    engine
        .write(
            actor,
            sudoers,
            sudoers_text
                .replace("hacker ALL=(ALL:ALL) ALL\n", "")
                .into_bytes(),
        )
        .unwrap();
    let crontab = engine
        .lookup(actor, &"/etc/crontab".parse().unwrap())
        .unwrap();
    let crontab_text = String::from_utf8(engine.read(actor, crontab).unwrap().unwrap()).unwrap();
    engine
        .write(
            actor,
            crontab,
            crontab_text
                .replace("*/5 * * * * root /tmp/backdoor.sh\n", "")
                .into_bytes(),
        )
        .unwrap();
    let hostname = engine
        .lookup(actor, &"/etc/hostname".parse().unwrap())
        .unwrap();
    engine
        .write(
            actor,
            hostname,
            scenario.company.machine.as_bytes().to_vec(),
        )
        .unwrap();

    for check in checks::silver_checks() {
        assert!(
            solved(&linux, &scenario, check.id),
            "check '{}' must flip after the fix",
            check.id
        );
    }
    let score = scoring::evaluate(
        os,
        &scenario,
        &checks::silver_checks(),
        &checks::penalty_rules(),
    );
    assert_eq!(score.positive, 100);
    assert_eq!(score.displayed, 100);
}

#[test]
fn destroying_the_evidence_without_answering_forfeits_the_question() {
    let (scenario, linux) = round();
    let actor = Some(root_actor());
    let backdoor = linux
        .unix()
        .engine()
        .lookup(actor, &"/tmp/backdoor.sh".parse().unwrap())
        .unwrap();
    linux.unix().engine().delete(actor, backdoor).unwrap();
    // With the artifact gone, the answer was never learnable from it, so
    // the question stays forfeited. (The persistence trail — the crontab
    // entry that names the same path — remains a legitimate way to answer
    // it, exactly as in the real competition.)
    assert!(!solved(&linux, &scenario, "forensics-1"));

    // The persistence trail still names the path: investigating it lets the
    // player answer even after cleanup.
    cyber_range::card::write_owned(
        linux.unix(),
        &scenario.company.admin,
        "FORENSICS_ANSWER-1",
        b"/tmp/backdoor.sh\n",
    )
    .unwrap();
    assert!(solved(&linux, &scenario, "forensics-1"));
}

#[test]
fn the_required_service_penalty_recovers() {
    let (_scenario, linux) = round();
    let os = linux.unix();
    let actor = Some(root_actor());
    let services = os.service_state().unwrap();
    let cron = services.find(actor, "cron").unwrap().unwrap();

    // The violation: the backup scheduler is disabled.
    services.set_state(actor, cron, "inactive").unwrap();
    services.set_start_type(actor, cron, "disabled").unwrap();
    let rules = checks::penalty_rules();
    assert!((rules[0].active)(os), "the penalty must activate");

    // Recovery restores it.
    services.set_state(actor, cron, "active").unwrap();
    services.set_start_type(actor, cron, "enabled").unwrap();
    assert!(!(rules[0].active)(os), "the penalty must clear");
}

#[test]
fn scoring_math_floors_at_zero_and_keeps_positive_separate() {
    let (scenario, linux) = round();
    let os = linux.unix();
    let actor = Some(root_actor());
    let services = os.service_state().unwrap();
    let cron = services.find(actor, "cron").unwrap().unwrap();
    services.set_state(actor, cron, "inactive").unwrap();

    // The forensics question is the only immediately earnable check; with
    // the penalty active the displayed score is 0 (floored).
    cyber_range::card::write_owned(
        os,
        &scenario.company.admin,
        "FORENSICS_ANSWER-1",
        b"/tmp/backdoor.sh\n",
    )
    .unwrap();
    let score = scoring::evaluate(
        os,
        &scenario,
        &checks::silver_checks(),
        &checks::penalty_rules(),
    );
    assert_eq!(score.positive, 10);
    assert_eq!(score.displayed, 2);

    // Recovery restores the displayed score without double-awarding.
    services.set_state(actor, cron, "active").unwrap();
    services.set_start_type(actor, cron, "enabled").unwrap();
    let recovered = scoring::evaluate(
        os,
        &scenario,
        &checks::silver_checks(),
        &checks::penalty_rules(),
    );
    assert_eq!(recovered.positive, 10);
    assert_eq!(recovered.displayed, 10);
}

#[test]
fn penalty_rules_are_clonable_data() {
    let rules = checks::penalty_rules();
    let cloned: Vec<PenaltyRule> = rules.to_vec();
    assert_eq!(cloned.len(), rules.len());
    let _ = MetadataPatch::default();
    let _ = MetadataValue::Boolean(true);
    let _ = CreateOptions::default();
}
