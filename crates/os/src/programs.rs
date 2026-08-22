//! Installed programs (spec §37).
//!
//! An installed program is the same relation on every OS flavor: a
//! directory under the programs directory carrying its version as the
//! metadata `version` field. macOS bundles add their `.app`/`Contents/MacOS`
//! structure on top; Windows programs are plain directories. The install
//! and version helpers here are the single representation both flavors
//! build on, so `open`/`wmic product`/`dir` observe one consistent shape.

use engine::{ActorId, CreateOptions, Engine, Name, ObjectId};

use crate::OsError;

/// Installs a program as a directory with a version, creating it if needed.
///
/// Re-installing an existing program updates its version, like a package
/// upgrade. The caller supplies the creation options (its OS's ownership
/// and authorization conventions).
pub fn install(
    engine: &Engine,
    actor: Option<ActorId>,
    directory: ObjectId,
    name: &str,
    version: &str,
    options: &CreateOptions,
) -> Result<ObjectId, OsError> {
    let object = match engine
        .list(actor, directory)?
        .into_iter()
        .find(|(entry, _)| entry.as_str() == name)
    {
        Some((_, object)) => object,
        None => engine.create_directory_with_options(
            actor,
            directory,
            Name::new(name)?,
            options.clone(),
        )?,
    };
    engine.update_metadata(
        actor,
        object,
        &engine::MetadataPatch {
            version: Some(Some(version.to_owned())),
            ..engine::MetadataPatch::default()
        },
    )?;
    Ok(object)
}

/// The version of an installed program, if declared.
pub fn version(engine: &Engine, actor: Option<ActorId>, object: ObjectId) -> Option<String> {
    engine
        .metadata(actor, object)
        .ok()
        .and_then(|metadata| metadata.version().map(ToOwned::to_owned))
}
