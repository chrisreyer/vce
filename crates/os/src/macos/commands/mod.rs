//! macOS-specific commands.

pub mod brew;
pub mod open;
pub use crate::unix::commands::stub::Stub;
pub mod dscl;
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
    let bin = ensure_path(engine, actor, "/usr/local/bin")?;
    // `/bin/zsh` is the standard login shell on macOS (the shared Unix
    // install provides `/bin/sh` and `/bin/bash`).
    let system_bin = ensure_path(engine, actor, "/bin")?;

    let commands: Vec<(&str, ObjectId, Arc<dyn Command>)> = vec![
        ("zsh", system_bin, Arc::new(crate::unix::commands::sh::Sh)),
        ("brew", bin, Arc::new(brew::brew())),
        ("open", bin, Arc::new(open::Open)),
        ("launchctl", bin, Arc::new(Stub::new("launchctl"))),
        ("networksetup", bin, Arc::new(Stub::new("networksetup"))),
        ("dscl", bin, Arc::new(Dscl)),
        ("sysadminctl", bin, Arc::new(Sysadminctl)),
    ];

    let mut bindings = BTreeMap::new();
    for (name, directory, command) in commands {
        let object = create_executable(engine, actor, directory, name)?;
        bindings.insert(object, command);
    }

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
