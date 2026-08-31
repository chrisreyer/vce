//! Virtual macOS applications.
//!
//! Applications are filesystem objects plus behavior: a bundle directory
//! under `/Applications` carrying its version as metadata. The registry is a
//! stateless view over the Engine, so application state is real Engine state
//! rather than a separate registry.

use engine::{ActorId, CreateOptions, Engine, ObjectId, VirtualPath};

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The behavior of a launched application.
///
/// `open` itself returns, but the application process remains in the
/// OS-visible process namespace until `kill` terminates it. There is no GUI
/// side effect: the running process object is the state a real administrator
/// can observe and control.
pub struct ApplicationCommand {
    /// The application's display name (for example `Firefox`).
    name: &'static str,
}

impl ApplicationCommand {
    /// Creates the launch behavior for an application.
    pub const fn new(name: &'static str) -> Self {
        Self { name }
    }
}

impl Command for ApplicationCommand {
    fn name(&self) -> &'static str {
        self.name
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let Some(launcher) = context.launcher.as_mut() else {
            return Err(OsError::CannotExecute(self.name.to_owned()));
        };
        launcher.retain_current_process();
        Ok(ExitStatus::SUCCESS)
    }
}

/// The directory holding installed applications.
pub const APPLICATIONS_PATH: &str = "/Applications";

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
    /// The bundle carries its version as metadata. Installing an
    /// existing bundle updates its version.
    pub fn install(
        &self,
        engine: &Engine,
        actor: Option<ActorId>,
        name: &str,
        version: &str,
    ) -> Result<ObjectId, OsError> {
        let owner = actor.ok_or_else(|| {
            OsError::InvalidPathArgument("application install requires an actor".to_owned())
        })?;
        let directory_options = CreateOptions {
            owner: actor,
            authorization: crate::unix::attrs::UnixAttrs {
                mode: crate::unix::mode::FileMode::DIR_755,
                gid: crate::unix::group::GroupId::new(80),
            }
            .to_authorization(),
        };
        let bundle_name = if name.ends_with(".app") {
            name.to_owned()
        } else {
            format!("{name}.app")
        };
        let path: VirtualPath = format!("{APPLICATIONS_PATH}/{bundle_name}").parse()?;
        let parent_path = path.parent().expect("bundle has parent").clone();
        let parent = engine.lookup(actor, &parent_path)?;
        let _object = crate::programs::install(
            engine,
            actor,
            parent,
            &bundle_name,
            version,
            &directory_options,
        )?;
        // The bundle's main executable, so launching the application
        // invokes a real executable object.
        let main_path = format!(
            "{path}/Contents/MacOS/{}",
            bundle_name.trim_end_matches(".app")
        );
        if engine
            .lookup(actor, &main_path.parse::<VirtualPath>()?)
            .is_err()
        {
            let main_parent_path: VirtualPath = format!("{path}/Contents/MacOS").parse()?;
            let _ = crate::fs_util::ensure_directory_chain(
                engine,
                actor,
                &main_parent_path,
                &directory_options,
            );
            let main_parent = engine.lookup(actor, &main_parent_path)?;
            let main_executable = engine.create_file_with_options(
                actor,
                main_parent,
                engine::Name::new(bundle_name.trim_end_matches(".app"))?,
                None,
                crate::unix::attrs::UnixAttrs {
                    mode: crate::unix::mode::FileMode::FILE_755,
                    gid: crate::unix::group::GroupId::new(80),
                }
                .to_create_options(Some(owner)),
            )?;
            return Ok(main_executable);
        }
        let main_path: VirtualPath = format!(
            "{path}/Contents/MacOS/{}",
            bundle_name.trim_end_matches(".app")
        )
        .parse()?;
        Ok(engine.lookup(actor, &main_path)?)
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
            let version =
                crate::programs::version(engine, actor, object).unwrap_or_else(|| "1.0".to_owned());
            applications.push(Application {
                name: name.as_str().to_owned(),
                version,
                path: path.join(&name),
            });
        }
        Ok(applications)
    }
}
