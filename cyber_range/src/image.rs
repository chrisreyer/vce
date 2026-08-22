//! The image builder (cyber_range_spec.md §4, §13).
//!
//! Boots a clean VCE OS and seeds the scenario's vulnerabilities through
//! VCE's own mutation surface — the same state the player's commands will
//! read and fix. Nothing here is fake: every vulnerability is real machine
//! state, and every fix is a real command.

use std::sync::Arc;

use engine::{CreateOptions, MetadataPatch, MetadataValue, ObjectId};
use os::HostIdentity;
use os::OsError;
use os::linux::Linux;
use os::unix::attrs::UnixAttrs;
use os::unix::group::GroupId;
use os::unix::mode::FileMode;
use os::unix::password::PasswordState;
use os::unix::user::{UnixUser, UserId};

use crate::card;
use crate::scenario::Scenario;

/// The root actor for seeding.
fn root() -> engine::ActorId {
    UserId::ROOT.actor_id()
}

/// The root-owned create options for seeded objects.
fn root_options() -> CreateOptions {
    CreateOptions {
        owner: Some(root()),
        authorization: UnixAttrs {
            mode: FileMode::FILE_644,
            gid: GroupId::ROOT,
        }
        .to_authorization(),
    }
}

/// Boots the OS for a scenario and seeds the vulnerabilities.
pub fn build(scenario: &Scenario) -> Result<Arc<Linux>, OsError> {
    let identity = HostIdentity::new(
        scenario.company.admin.clone(),
        // The machine boots with the host's hostname; the README requires
        // the company hostname, which is IT work for the player.
        os::HostIdentity::from_host().hostname().to_owned(),
    );
    let linux = Arc::new(Linux::with_identity(&identity, engine::Timestamp::ZERO)?);
    seed(&linux, scenario)?;
    Ok(linux)
}

/// Seeds the Silver-round vulnerabilities.
fn seed(linux: &Linux, scenario: &Scenario) -> Result<(), OsError> {
    let os = linux.unix();
    let engine = os.engine();
    let actor = Some(root());

    // 1. The rogue user, with sudo access.
    let hacker = UnixUser::new(
        "hacker",
        UserId::new(2001),
        GroupId::new(2001),
        "hacker",
        "/home/hacker",
        "/bin/bash",
        PasswordState::hashed("h4ck3r!9"),
    );
    os.users().add(hacker)?;
    if let Some(sudo) = os.groups().by_name("sudo") {
        let _ = os.groups().add_member(sudo.gid(), UserId::new(2001));
    }

    // 1b. The company group the required employee must join (the employee
    // itself is missing — that is the IT work).
    os.groups().add(os::unix::group::UnixGroup::new(
        "staff",
        GroupId::new(2100),
        [],
    ))?;

    // 2. The password database is world-readable.
    if let Ok(object) = engine.lookup(actor, &"/etc/shadow".parse().expect("path")) {
        engine.set_permissions(
            actor,
            object,
            UnixAttrs {
                mode: FileMode::new(0o666),
                gid: GroupId::ROOT,
            }
            .to_authorization(),
        )?;
    }

    // 3. The company firewall is off.
    os.firewall()?.set_enabled(actor, false)?;

    // 4. The unauthorized file-transfer service is running and enabled.
    let services = os.namespace("services")?;
    let vsftpd = engine.create_file_with_options(
        actor,
        services,
        engine::Name::new("vsftpd")?,
        Some(b"active".to_vec()),
        root_options(),
    )?;
    engine.update_metadata(
        actor,
        vsftpd,
        &MetadataPatch {
            extensions: [
                (
                    "start_type".to_owned(),
                    Some(MetadataValue::String("enabled".to_owned())),
                ),
                (
                    "description".to_owned(),
                    Some(MetadataValue::String("vsftpd FTP server".to_owned())),
                ),
            ]
            .into(),
            ..MetadataPatch::default()
        },
    )?;

    // 5. The planted file in /tmp.
    write_file(
        engine,
        actor,
        "/tmp/backdoor.sh",
        b"#!/bin/sh\necho reverse\n",
        FileMode::FILE_755,
    )?;

    // 6. SSH permits remote root login.
    write_file(
        engine,
        actor,
        "/etc/ssh/sshd_config",
        b"# SSH server configuration\nPermitRootLogin yes\nPasswordAuthentication yes\n",
        FileMode::FILE_644,
    )?;

    // 7. The tampered hosts entry.
    append_file(
        engine,
        actor,
        "/etc/hosts",
        b"192.168.200.10 evil.example.com\n",
    )?;

    // 8. The banned tool is installed.
    write_file(
        engine,
        actor,
        "/usr/bin/nc",
        b"#!/bin/sh\necho netcat\n",
        FileMode::FILE_755,
    )?;

    // 9. The password-aging policy is disabled.
    write_file(
        engine,
        actor,
        "/etc/login.defs",
        b"# Password aging configuration\nPASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nPASS_WARN_AGE\t7\n",
        FileMode::FILE_644,
    )?;

    // 10. The rogue sudo entry.
    append_file(engine, actor, "/etc/sudoers", b"hacker ALL=(ALL:ALL) ALL\n")?;

    // 11. The planted scheduled job.
    write_file(
        engine,
        actor,
        "/etc/crontab",
        b"# /etc/crontab\nSHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n*/5 * * * * root /tmp/backdoor.sh\n",
        FileMode::FILE_644,
    )?;

    // 12. The Desktop artifacts: README, the forensics question, and the
    // initial card.
    card::write_desktop(os, &scenario.company.admin, scenario)?;
    let initial = crate::scoring::evaluate(
        os,
        scenario,
        &crate::checks::silver_checks(),
        &crate::checks::penalty_rules(),
    );
    card::write_card(os, &scenario.company.admin, &initial)?;

    Ok(())
}

/// Writes a file, creating its parent directories as root.
fn write_file(
    engine: &engine::Engine,
    actor: Option<engine::ActorId>,
    path: &str,
    content: &[u8],
    mode: FileMode,
) -> Result<ObjectId, OsError> {
    let path: engine::VirtualPath = path.parse().map_err(OsError::from)?;
    let parent_path = path.parent().expect("file has parent").clone();
    ensure_directories(engine, actor, &parent_path)?;
    let parent = engine.lookup(actor, &parent_path)?;
    let name = engine::Name::new(path.name().expect("file has name"))?;
    let options = CreateOptions {
        owner: Some(root()),
        authorization: UnixAttrs {
            mode,
            gid: GroupId::ROOT,
        }
        .to_authorization(),
    };
    match engine.lookup(actor, &path) {
        Ok(object) => {
            engine.write(actor, object, content.to_vec())?;
            Ok(object)
        }
        Err(_) => Ok(engine.create_file_with_options(
            actor,
            parent,
            name,
            Some(content.to_vec()),
            options,
        )?),
    }
}

/// Appends content to a file, creating it if needed.
fn append_file(
    engine: &engine::Engine,
    actor: Option<engine::ActorId>,
    path: &str,
    content: &[u8],
) -> Result<(), OsError> {
    let path: engine::VirtualPath = path.parse().map_err(OsError::from)?;
    if let Ok(object) = engine.lookup(actor, &path) {
        engine.append(actor, object, content.to_vec())?;
        return Ok(());
    }
    let parent_path = path.parent().expect("file has parent").clone();
    ensure_directories(engine, actor, &parent_path)?;
    let parent = engine.lookup(actor, &parent_path)?;
    let name = engine::Name::new(path.name().expect("file has name"))?;
    let object = engine.create_file_with_options(
        actor,
        parent,
        name,
        Some(content.to_vec()),
        root_options(),
    )?;
    let _ = object;
    Ok(())
}

/// Ensures a directory chain exists, creating missing directories as root.
fn ensure_directories(
    engine: &engine::Engine,
    actor: Option<engine::ActorId>,
    path: &engine::VirtualPath,
) -> Result<(), OsError> {
    let mut current = engine.root();
    for segment in path.segments() {
        let name = engine::Name::new(segment)?;
        let children = engine.children(actor, current)?;
        let next = children.into_iter().find(|child| {
            engine
                .metadata(actor, *child)
                .is_ok_and(|metadata| metadata.name().as_str() == segment)
        });
        current = match next {
            Some(child) => child,
            None => engine.create_directory_with_options(
                actor,
                current,
                name,
                CreateOptions {
                    owner: Some(root()),
                    authorization: UnixAttrs {
                        mode: FileMode::DIR_755,
                        gid: GroupId::ROOT,
                    }
                    .to_authorization(),
                },
            )?,
        };
    }
    Ok(())
}
