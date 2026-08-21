//! Virtual applications (spec §37).
//!
//! Applications are filesystem objects plus behavior: a bundle directory
//! under `/Applications` carrying its version as metadata. The registry is a
//! stateless view over the Engine, so application state is real Engine state
//! rather than a separate registry.

use engine::{ActorId, CreateOptions, Engine, MetadataPatch, MetadataValue, Name, VirtualPath};

use crate::OsError;

/// The directory holding installed applications.
pub const APPLICATIONS_PATH: &str = "/Applications";

/// The metadata extension key holding an application's version.
pub const VERSION_KEY: &str = "version";

/// An installed application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Application {
    /// The bundle name (for example `Firefox.app`).
    pub name: String,
    /// The version, if declared (for example `17.2`).
    pub version: String,
    /// The bundle path.
    pub path: VirtualPath,
}

/// The application registry: a stateless view over `/Applications`.
#[derive(Clone, Copy, Debug, Default)]
pub struct ApplicationRegistry;

impl ApplicationRegistry {
    /// Creates a registry.
    pub fn new() -> Self {
        Self
    }

    /// Installs an application as a bundle directory under `/Applications`.
    ///
    /// The bundle carries its version as metadata (spec §37). Installing an
    /// existing bundle updates its version.
    pub fn install(
        &self,
        engine: &Engine,
        actor: Option<ActorId>,
        name: &str,
        version: &str,
    ) -> Result<(), OsError> {
        let bundle_name = if name.ends_with(".app") {
            name.to_owned()
        } else {
            format!("{name}.app")
        };
        let path: VirtualPath = format!("{APPLICATIONS_PATH}/{bundle_name}").parse()?;
        let parent_path = path.parent().expect("bundle has parent").clone();
        let parent = engine.lookup(actor, &parent_path)?;
        let object = match engine.lookup(actor, &path) {
            Ok(object) => object,
            Err(_) => engine.create_directory_with_options(
                actor,
                parent,
                Name::new(&bundle_name)?,
                CreateOptions {
                    owner: actor,
                    authorization: crate::unix::attrs::UnixAttrs {
                        mode: crate::unix::mode::FileMode::DIR_755,
                        gid: crate::unix::group::GroupId::ROOT,
                    }
                    .to_authorization(),
                },
            )?,
        };
        engine.update_metadata(
            actor,
            object,
            &MetadataPatch {
                extensions: [(
                    VERSION_KEY.to_owned(),
                    Some(MetadataValue::String(version.to_owned())),
                )]
                .into(),
                ..MetadataPatch::default()
            },
        )?;
        Ok(())
    }

    /// Lists installed applications, read from the filesystem.
    pub fn list(
        &self,
        engine: &Engine,
        actor: Option<ActorId>,
    ) -> Result<Vec<Application>, OsError> {
        let path: VirtualPath = APPLICATIONS_PATH.parse()?;
        let directory = engine.lookup(actor, &path)?;
        let mut applications = Vec::new();
        for (name, object) in engine.list(actor, directory)? {
            if !name.as_str().ends_with(".app") {
                continue;
            }
            let metadata = engine.metadata(actor, object)?;
            let version = metadata
                .extension(VERSION_KEY)
                .and_then(|value| match value {
                    MetadataValue::String(text) => Some(text.clone()),
                    _ => None,
                })
                .unwrap_or_else(|| "1.0".to_owned());
            applications.push(Application {
                name: name.as_str().to_owned(),
                version,
                path: path.join(&name),
            });
        }
        Ok(applications)
    }
}
