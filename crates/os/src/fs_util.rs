//! Shared filesystem helpers.

use engine::{ActorId, CreateOptions, Engine, Name, ObjectId, VirtualPath};

use crate::OsError;
use crate::unix::attrs::UnixAttrs;
use crate::unix::mode::FileMode;

/// The path of the virtual null device.
///
/// The OS owns the semantics: writes to it are discarded, reads yield
/// nothing.
pub const DEV_NULL: &str = "/dev/null";

/// Returns `true` when the path refers to the virtual null device.
pub fn is_null_device(path: &VirtualPath) -> bool {
    path.to_string() == DEV_NULL
}

/// Ensures every directory along `path` exists, creating missing ones with
/// the given `options`.
///
/// This is the single implementation of `mkdir -p` semantics over the virtual
/// filesystem (spec §6). Both Unix bootstrap and Windows bootstrap use it,
/// so a change to directory-creation policy has a single blast radius (spec
/// “no structural DRY violation”).
pub(crate) fn ensure_directory_chain(
    engine: &Engine,
    actor: Option<ActorId>,
    path: &VirtualPath,
    options: &CreateOptions,
) -> Result<ObjectId, OsError> {
    let mut current = engine.root();
    for segment in path.segments() {
        let name = Name::new(segment)?;
        let children = engine.children(actor, current)?;
        let next = children.into_iter().find(|child| {
            engine
                .metadata(actor, *child)
                .is_ok_and(|metadata| metadata.name().as_str() == segment)
        });
        current = match next {
            Some(child) => child,
            None => engine.create_directory_with_options(actor, current, name, options.clone())?,
        };
    }
    Ok(current)
}

/// Creates an executable file in `directory` if it does not already exist.
///
/// This is the single implementation for `*/bin/*` population (spec §21).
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
