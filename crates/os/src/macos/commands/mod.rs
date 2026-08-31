//! macOS-specific commands.

pub mod brew;
pub mod defaults;
pub mod dscl;
pub mod fdesetup;
pub mod launchctl;
pub mod networksetup;
pub mod open;
pub mod socketfilterfw;
pub mod sw_vers;
pub mod sysadminctl;

pub use dscl::Dscl;
pub use sysadminctl::Sysadminctl;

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
    let local_bin = ensure_path(engine, actor, "/usr/local/bin")?;
    // `/bin/zsh` is the standard login shell on macOS (the shared Unix
    // install provides `/bin/sh` and `/bin/bash`).
    let system_bin = ensure_path(engine, actor, "/bin")?;
    let usr_bin = ensure_path(engine, actor, "/usr/bin")?;
    let application_firewall = ensure_path(engine, actor, "/usr/libexec/ApplicationFirewall")?;

    let commands: Vec<(&str, ObjectId, Arc<dyn Command>)> = vec![
        ("brew", homebrew_bin, Arc::new(brew::brew())),
        ("open", local_bin, Arc::new(open::Open)),
        ("launchctl", local_bin, Arc::new(launchctl::Launchctl)),
        (
            "networksetup",
            local_bin,
            Arc::new(networksetup::Networksetup),
        ),
        ("dscl", local_bin, Arc::new(Dscl)),
        ("sysadminctl", local_bin, Arc::new(Sysadminctl)),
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
