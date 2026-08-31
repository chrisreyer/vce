//! Shared filesystem helpers.

use engine::{ActorId, CreateOptions, Engine, Name, ObjectId, VirtualPath};

use crate::OsError;
use crate::unix::attrs::UnixAttrs;
use crate::unix::group::GroupId;
use crate::unix::mode::FileMode;

/// The path of the virtual null device.
///
/// The OS owns the semantics: writes to it are discarded, reads yield
/// nothing.
pub const DEV_NULL: &str = "/dev/null";

/// The standard attributes of a system file: root-owned, world-readable.
///
/// This is the statement of that policy for the boot layout; every
/// OS-side writer that needs different attributes ([`root_file_options_with_mode`])
/// or writes through [`write_root_file`] names the policy directly.
pub fn root_file_options() -> CreateOptions {
    root_file_options_with_mode(FileMode::FILE_644)
}

/// [`root_file_options`] with an explicit mode.
pub fn root_file_options_with_mode(mode: FileMode) -> CreateOptions {
    CreateOptions {
        owner: Some(crate::unix::user::UserId::ROOT.actor_id()),
        authorization: UnixAttrs {
            mode,
            gid: GroupId::ROOT,
        }
        .to_authorization(),
    }
}

/// Writes a root-owned, world-readable system file, creating its parent
/// chain when missing and overwriting when present.
///
/// This is the single implementation of "the OS maintains a system file"
/// over the virtual filesystem. Every writer of authoritative system state
/// (`ufw.conf`, unit definitions, `/run` state, setup tools, the bootstrap)
/// writes through it, so ownership policy has one blast radius.
pub fn write_root_file(
    engine: &Engine,
    actor: Option<ActorId>,
    path: &str,
    content: &[u8],
) -> Result<ObjectId, OsError> {
    write_root_file_with_mode(engine, actor, path, content, FileMode::FILE_644)
}

/// [`write_root_file`] with an explicit mode, for the rare system
/// file whose real counterpart is not world-readable (an executable
/// planted script, a private key).
pub fn write_root_file_with_mode(
    engine: &Engine,
    actor: Option<ActorId>,
    path: &str,
    content: &[u8],
    mode: FileMode,
) -> Result<ObjectId, OsError> {
    let path: VirtualPath = path.parse()?;
    let options = CreateOptions {
        owner: Some(crate::unix::user::UserId::ROOT.actor_id()),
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
        Err(_) => {
            let parent = path.parent().expect("absolute path has a parent").clone();
            let dir_options = CreateOptions {
                owner: Some(crate::unix::user::UserId::ROOT.actor_id()),
                authorization: UnixAttrs {
                    mode: FileMode::DIR_755,
                    gid: GroupId::ROOT,
                }
                .to_authorization(),
            };
            let parent = ensure_directory_chain(engine, actor, &parent, &dir_options)?;
            let name = Name::new(path.name().expect("absolute path has a name"))?;
            Ok(engine.create_file_with_options(
                actor,
                parent,
                name,
                Some(content.to_vec()),
                options,
            )?)
        }
    }
}

/// Returns `true` when the path refers to the virtual null device.
pub fn is_null_device(path: &VirtualPath) -> bool {
    path.to_string() == DEV_NULL
}

/// Ensures every directory along `path` exists, creating missing ones with
/// the given `options`.
///
/// This is the single implementation of `mkdir -p` semantics over the virtual
/// filesystem. Both Unix bootstrap and Windows bootstrap use it, so a change
/// to directory-creation policy has a single blast radius.
pub(crate) fn ensure_directory_chain(
    engine: &Engine,
    actor: Option<ActorId>,
    path: &VirtualPath,
    options: &CreateOptions,
) -> Result<ObjectId, OsError> {
    let mut current = engine.root();
    let mut current_path = VirtualPath::root();
    for segment in path.segments() {
        let name = Name::new(segment)?;
        current_path = current_path.join(&name);
        // `lookup` resolves any symlink in the chain, exactly like the
        // kernel's path resolution; a missing component is created.
        match engine.lookup(actor, &current_path) {
            Ok(object) => current = object,
            Err(engine::Error::PathNotFound(_)) | Err(engine::Error::ObjectNotFound(_)) => {
                if std::env::var_os("VCE_DEBUG_MKDIR").is_some() {
                    let mut names = Vec::new();
                    for child in engine.children(actor, current).unwrap_or_default() {
                        if let Ok(m) = engine.metadata(actor, child) {
                            names.push(m.name().as_str().to_owned());
                        }
                    }
                    let link_probe = engine.lookup_no_follow(
                        actor,
                        &format!("{current_path}")
                            .parse()
                            .unwrap_or(VirtualPath::root()),
                    );
                    eprintln!(
                        "DBG mkdir {segment} under {current:?} for {current_path}; siblings={names:?}; no_follow={link_probe:?}"
                    );
                }
                current =
                    engine.create_directory_with_options(actor, current, name, options.clone())?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(current)
}

/// Creates an executable file in `directory` if it does not already exist.
///
/// This is the single implementation for `*/bin/*` population.
/// All OS layers (Unix shared, Linux, macOS, Windows) use this helper so a
/// change to executable-file policy has a single blast radius.
pub(crate) fn create_executable(
    engine: &Engine,
    actor: engine::ActorId,
    directory: ObjectId,
    name: &str,
) -> Result<ObjectId, OsError> {
    let existing = engine
        .children(Some(actor), directory)?
        .into_iter()
        .find(|child| {
            engine
                .metadata(Some(actor), *child)
                .is_ok_and(|metadata| metadata.name().as_str() == name)
        });
    if let Some(object) = existing {
        return Ok(object);
    }
    let object_name = Name::new(name)?;
    Ok(engine.create_file_with_options(
        Some(actor),
        directory,
        object_name,
        None,
        CreateOptions {
            owner: Some(actor),
            authorization: UnixAttrs {
                mode: FileMode::FILE_755,
                gid: crate::unix::group::GroupId::ROOT,
            }
            .to_authorization(),
        },
    )?)
}
