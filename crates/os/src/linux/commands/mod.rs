//! Linux-specific commands (spec §18).

pub mod apt;
pub use crate::unix::commands::stub::Stub;
pub mod ifconfig;
pub mod ip;
pub mod ufw;
pub mod useradd;
pub mod usermod;

pub use ifconfig::Ifconfig;
pub use ip::Ip;
pub use ufw::Ufw;
pub use useradd::UserAdd;
pub use usermod::UserMod;

use std::collections::BTreeMap;
use std::sync::Arc;

use engine::ObjectId;

use crate::OsError;
use crate::runtime::Command;
use crate::unix::unix_os::UnixOs;

/// Installs Linux-specific commands.
pub fn install(
    os: &UnixOs,
    actor: crate::unix::user::UserId,
) -> Result<BTreeMap<ObjectId, Arc<dyn Command>>, OsError> {
    let engine = os.engine();
    let bin = ensure_bin(engine, actor)?;
    let usr_bin = ensure_usr_bin(engine, actor)?;

    let commands: Vec<(&str, ObjectId, Arc<dyn Command>)> = vec![
        ("apt", bin, Arc::new(apt::apt())),
        ("useradd", usr_bin, Arc::new(UserAdd)),
        ("usermod", usr_bin, Arc::new(UserMod)),
        ("ifconfig", usr_bin, Arc::new(Ifconfig)),
        ("ip", bin, Arc::new(Ip)),
        ("ufw", usr_bin, Arc::new(Ufw)),
        // Tools that are not modeled yet are present but honestly report so.
        ("systemctl", bin, Arc::new(Stub::new("systemctl"))),
        ("route", usr_bin, Arc::new(Stub::new("route"))),
        ("netstat", usr_bin, Arc::new(Stub::new("netstat"))),
    ];

    let mut bindings = BTreeMap::new();
    for (name, directory, command) in commands {
        let object = create_executable(engine, actor, directory, name)?;
        bindings.insert(object, command);
    }

    Ok(bindings)
}

fn ensure_bin(
    engine: &engine::Engine,
    actor: crate::unix::user::UserId,
) -> Result<ObjectId, OsError> {
    let path: engine::VirtualPath = "/bin".parse().expect("valid path");
    Ok(engine.lookup(Some(actor.actor_id()), &path)?)
}

fn ensure_usr_bin(
    engine: &engine::Engine,
    actor: crate::unix::user::UserId,
) -> Result<ObjectId, OsError> {
    let path: engine::VirtualPath = "/usr/bin".parse().expect("valid path");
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
