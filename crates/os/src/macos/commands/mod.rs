//! macOS-specific commands.

pub mod admin;
pub mod brew;
pub mod defaults;
pub mod dscl;
pub mod fdesetup;
pub mod launchctl;
pub mod networksetup;
pub mod open;
pub mod socketfilterfw;
pub mod sw_vers;

pub use dscl::{Dscl, Dseditgroup, Sysadminctl};

use std::collections::BTreeMap;
use std::sync::Arc;

use engine::ObjectId;

use crate::OsError;
use crate::runtime::Command;
use crate::unix::unix_os::UnixOs;

/// Installs macOS-specific commands.
pub fn install(
    os: &UnixOs,
    actor: crate::unix::user::UserId,
) -> Result<BTreeMap<ObjectId, Arc<dyn Command>>, OsError> {
    let engine = os.engine();
    let homebrew_bin = ensure_path(engine, actor, "/opt/homebrew/bin")?;
    ensure_path(engine, actor, "/usr/local/bin")?;
    // `/bin/zsh` is the standard login shell on macOS (the shared Unix
    // install provides `/bin/sh` and `/bin/bash`).
    let system_bin = ensure_path(engine, actor, "/bin")?;
    let usr_bin = ensure_path(engine, actor, "/usr/bin")?;
    let usr_sbin = ensure_path(engine, actor, "/usr/sbin")?;
    let application_firewall = ensure_path(engine, actor, "/usr/libexec/ApplicationFirewall")?;

    let commands: Vec<(&str, ObjectId, Arc<dyn Command>)> = vec![
        ("brew", homebrew_bin, Arc::new(brew::brew())),
        ("open", usr_bin, Arc::new(open::Open)),
        ("launchctl", system_bin, Arc::new(launchctl::Launchctl)),
        (
            "networksetup",
            usr_sbin,
            Arc::new(networksetup::Networksetup),
        ),
        ("spctl", usr_sbin, Arc::new(admin::Spctl)),
        ("systemsetup", usr_sbin, Arc::new(admin::Systemsetup)),
        ("scutil", usr_sbin, Arc::new(admin::Scutil)),
        ("passwd", usr_bin, Arc::new(admin::Passwd)),
        ("dscl", usr_bin, Arc::new(Dscl)),
        ("dseditgroup", usr_sbin, Arc::new(Dseditgroup)),
        ("sysadminctl", usr_sbin, Arc::new(Sysadminctl)),
        ("defaults", usr_bin, Arc::new(defaults::Defaults)),
        ("sw_vers", usr_bin, Arc::new(sw_vers::SwVers)),
        ("fdesetup", usr_bin, Arc::new(fdesetup::Fdesetup)),
        (
            "socketfilterfw",
            application_firewall,
            Arc::new(socketfilterfw::Socketfilterfw),
        ),
        // The standard macOS editor.
        ("vim", system_bin, Arc::new(crate::unix::commands::Vim)),
        ("vi", system_bin, Arc::new(crate::unix::commands::Vim)),
    ];

    let mut bindings = BTreeMap::new();
    for (name, directory, command) in commands {
        let object = create_executable(engine, actor, directory, name)?;
        bindings.insert(object, command);
    }

    // The zsh program ships with the system; like `/bin/sh` and `/bin/bash`
    // its behavior is installed by the Shell layer when a session exists:
    // the Shell layer assigns the grammar and runs scripts through it.
    create_executable(engine, actor, system_bin, "zsh")?;

    Ok(bindings)
}

fn ensure_path(
    engine: &engine::Engine,
    actor: crate::unix::user::UserId,
    path_str: &str,
) -> Result<ObjectId, OsError> {
    let path: engine::VirtualPath = path_str.parse().expect("valid path");
    Ok(engine.lookup(Some(actor.actor_id()), &path)?)
}

fn create_executable(
    engine: &engine::Engine,
    actor: crate::unix::user::UserId,
    directory: ObjectId,
    name: &str,
) -> Result<ObjectId, OsError> {
    crate::fs_util::create_executable(engine, actor.actor_id(), directory, name)
}

/// Reads a preference plist as root; a missing or unparsable file is an
/// empty dictionary, like `defaults` treats it.
pub(crate) fn read_plist(
    context: &crate::runtime::CommandContext<'_, '_, '_, '_>,
    path: &str,
) -> crate::macos::plist::PlistDict {
    let root = Some(crate::unix::user::UserId::ROOT.actor_id());
    path.parse::<engine::VirtualPath>()
        .ok()
        .and_then(|path| context.os.engine().lookup(root, &path).ok())
        .and_then(|object| context.os.engine().read(root, object).ok().flatten())
        .and_then(|bytes| crate::macos::plist::parse(&String::from_utf8_lossy(&bytes)))
        .unwrap_or_default()
}

/// Writes a preference plist with the caller's credentials, creating it
/// (mode 0644) when absent.
pub(crate) fn write_plist(
    context: &mut crate::runtime::CommandContext<'_, '_, '_, '_>,
    path: &str,
    dict: &crate::macos::plist::PlistDict,
) -> Result<(), OsError> {
    let actor = Some(context.credentials.actor());
    let path: engine::VirtualPath = path.parse()?;
    let content = crate::macos::plist::render(dict).into_bytes();
    if let Ok(object) = context.os.engine().lookup(actor, &path) {
        context.os.engine().write(actor, object, content)?;
        return Ok(());
    }
    // System databases such as /var/db/com.apple.xpc.launchd appear on
    // first write, as their daemons create them.
    let parent = crate::fs_util::ensure_directory_chain(
        context.os.engine(),
        actor,
        &path.parent().expect("plist has a parent"),
        &crate::fs_util::root_file_options_with_mode(crate::unix::mode::FileMode::DIR_755),
    )?;
    context.os.create_file(
        context.credentials,
        parent,
        engine::Name::new(path.name().expect("plist has a name"))?,
        Some(content),
        crate::unix::mode::FileMode::FILE_644,
    )?;
    Ok(())
}
