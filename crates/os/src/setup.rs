//! Machine setup: the public surface for configuring a machine before a
//! session runs.
//!
//! Embedding applications and tests configure a fresh OS: write system files,
//! adjust permissions, render the account databases. Everything
//! that work needs lives here, so setup tools never reach into the
//! renderers and file helpers that implement it.

use engine::{ActorId, Engine, ObjectId};

use crate::OsError;
use crate::unix::mode::FileMode;
use crate::unix::unix_os::UnixOs;

/// The canonical account-database file locations.
///
/// Every reader and writer — setup tools, account commands, scenario
/// tampering — names them from here, so no site can silently drift to a
/// different location.
pub const PASSWD_FILE: &str = crate::unix::bootstrap::PASSWD_FILE;
/// The canonical group-database file location.
pub const GROUP_FILE: &str = crate::unix::bootstrap::GROUP_FILE;
/// The canonical password-hash database location.
pub const SHADOW_FILE: &str = crate::unix::bootstrap::SHADOW_FILE;
/// The canonical sudo policy file location.
pub const SUDOERS_FILE: &str = crate::unix::bootstrap::SUDOERS_FILE;

/// Re-renders `/etc/passwd`, `/etc/group`, and `/etc/shadow` from the live
/// user and group databases.
///
/// Setup tools call this after seeding accounts, so the rendered files a
/// player's first command reads reflect the database exactly.
pub fn rerender_accounts(os: &UnixOs) -> Result<(), OsError> {
    crate::unix::bootstrap::rerender_etc(os)
}

/// Writes a root-owned system file, creating missing parents, with the
/// given mode.
///
/// The public spelling of the OS's system-file writer: every setup tool
/// writes through it, and it delegates to the single implementation in
/// [`crate::fs_util`], so ownership policy has one blast radius.
pub fn write_system_file(
    engine: &Engine,
    actor: Option<ActorId>,
    path: &str,
    content: &[u8],
    mode: FileMode,
) -> Result<ObjectId, OsError> {
    let path_value: engine::VirtualPath = path.parse()?;
    if let Ok(object) = engine.lookup(actor, &path_value) {
        engine.replace_file_with_options(
            actor,
            object,
            content.to_vec(),
            engine::CreateOptions {
                owner: Some(crate::unix::user::UserId::ROOT.actor_id()),
                authorization: crate::unix::attrs::UnixAttrs {
                    mode,
                    gid: crate::unix::group::GroupId::ROOT,
                }
                .to_authorization(),
            },
        )?;
        Ok(object)
    } else {
        crate::fs_util::write_root_file_with_mode(engine, actor, path, content, mode)
    }
}

/// Creates or replaces a Unix file with its content and complete ownership
/// metadata in one Engine transaction.
pub fn write_file_with_metadata(
    os: &UnixOs,
    actor: Option<ActorId>,
    path: &str,
    content: &[u8],
    owner: &str,
    group: &str,
    mode: FileMode,
) -> Result<ObjectId, OsError> {
    let owner = os
        .users()
        .by_name(owner)
        .ok_or_else(|| OsError::UnknownUser(owner.to_owned()))?;
    let group = os
        .groups()
        .by_name(group)
        .ok_or_else(|| OsError::UnknownGroup(group.to_owned()))?;
    let path: engine::VirtualPath = path.parse()?;
    let options = engine::CreateOptions {
        owner: Some(owner.actor_id()),
        authorization: crate::unix::attrs::UnixAttrs {
            mode,
            gid: group.gid(),
        }
        .to_authorization(),
    };
    match os.engine().lookup(actor, &path) {
        Ok(object) => {
            os.engine()
                .replace_file_with_options(actor, object, content.to_vec(), options)?;
            Ok(object)
        }
        Err(engine::Error::PathNotFound(_)) | Err(engine::Error::ObjectNotFound(_)) => {
            let parent_path = path.parent().expect("absolute path has a parent").clone();
            let parent = crate::fs_util::ensure_directory_chain(
                os.engine(),
                actor,
                &parent_path,
                &crate::fs_util::root_file_options_with_mode(FileMode::DIR_755),
            )?;
            let name = engine::Name::new(path.name().expect("absolute path has a name"))?;
            Ok(os.engine().create_file_with_options(
                actor,
                parent,
                name,
                Some(content.to_vec()),
                options,
            )?)
        }
        Err(error) => Err(error.into()),
    }
}

/// Appends to a root-owned system file, creating it (and its parents) with
/// the standard mode when missing.
pub fn append_system_file(
    engine: &Engine,
    actor: Option<ActorId>,
    path: &str,
    content: &[u8],
) -> Result<(), OsError> {
    let path: engine::VirtualPath = path.parse().map_err(OsError::from)?;
    let mut text = match engine.lookup(actor, &path) {
        Ok(object) => engine
            .read(actor, object)?
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_default(),
        Err(_) => String::new(),
    };
    text.push_str(&String::from_utf8_lossy(content));
    crate::fs_util::write_root_file(engine, actor, path.to_string().as_str(), text.as_bytes())?;
    Ok(())
}

/// Sets a file's mode bits as root, by path.
pub fn set_file_mode(
    os: &UnixOs,
    actor: Option<ActorId>,
    path: &str,
    mode: FileMode,
) -> Result<(), OsError> {
    let path: engine::VirtualPath = path.parse().map_err(OsError::from)?;
    let object = os.engine().lookup(actor, &path)?;
    let mut attrs = os.attrs(object)?;
    attrs.mode = mode;
    os.engine()
        .set_permissions(actor, object, attrs.to_authorization())?;
    Ok(())
}
