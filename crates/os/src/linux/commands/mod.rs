//! Linux-specific commands.

pub mod account;
pub mod apt;
pub mod dpkg;
pub mod hostnamectl;
pub mod ifconfig;
pub mod ip;
pub mod route;
pub mod service;
pub mod shadow;
pub mod sockets;
pub mod systemctl;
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
    let usr_sbin = engine.lookup(
        Some(actor.actor_id()),
        &"/usr/sbin".parse().expect("valid path"),
    )?;

    let commands: Vec<(&str, ObjectId, Arc<dyn Command>)> = vec![
        ("apt", bin, Arc::new(apt::Apt::APT)),
        ("apt-get", bin, Arc::new(apt::Apt::APT_GET)),
        ("useradd", usr_sbin, Arc::new(UserAdd)),
        ("usermod", usr_sbin, Arc::new(UserMod)),
        ("userdel", usr_sbin, Arc::new(account::UserDel)),
        ("groupadd", usr_sbin, Arc::new(account::GroupAdd)),
        ("groupdel", usr_sbin, Arc::new(account::GroupDel)),
        ("adduser", usr_sbin, Arc::new(shadow::AddUser)),
        ("deluser", usr_sbin, Arc::new(shadow::DelUser)),
        ("chpasswd", usr_sbin, Arc::new(shadow::Chpasswd)),
        ("passwd", usr_bin, Arc::new(shadow::Passwd)),
        ("chage", usr_bin, Arc::new(shadow::Chage)),
        ("gpasswd", usr_bin, Arc::new(shadow::Gpasswd)),
        ("ifconfig", usr_bin, Arc::new(Ifconfig)),
        ("ip", bin, Arc::new(Ip)),
        ("ufw", usr_bin, Arc::new(Ufw)),
        ("systemctl", bin, Arc::new(systemctl::Systemctl)),
        // The SysV spelling of the same unit state (one fact, one
        // authority: both read and mutate `service_state`).
        ("service", usr_bin, Arc::new(service::Service)),
        ("route", usr_bin, Arc::new(route::Route)),
        ("netstat", usr_bin, Arc::new(sockets::Netstat)),
        ("ss", usr_bin, Arc::new(sockets::Ss)),
        ("hostnamectl", usr_bin, Arc::new(hostnamectl::Hostnamectl)),
        ("dpkg", usr_bin, Arc::new(dpkg::Dpkg)),
        ("getent", usr_bin, Arc::new(crate::unix::commands::Getent)),
        ("stat", usr_bin, Arc::new(crate::unix::commands::Stat)),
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
