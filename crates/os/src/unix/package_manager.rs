//! The shared package manager command.
//!
//! The common mechanics used by Linux package tools: a declarative external
//! catalog, installation that materializes files and binds their executable
//! behavior, removal, and listing. Installed state is the real dpkg database
//! under `/var/lib/dpkg`; it is never mirrored into a detached marker
//! namespace. Homebrew has its own implementation because Cellar/Caskroom
//! state and cask artifacts are materially different.

use std::sync::Arc;

use engine::{Name, VirtualPath};

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::mode::FileMode;

/// A declarative package definition: the files it materializes,
/// with modes and optional content.
#[derive(Clone, Copy, Debug)]
pub struct Package {
    /// The package name.
    pub name: &'static str,
    /// Files to materialize: path, mode, optional content.
    pub files: &'static [(&'static str, u16, Option<&'static str>)],
}

/// The configuration for a package-manager command such as `apt`.
pub struct PackageManagerConfig {
    /// The command name (`"apt"`).
    pub name: &'static str,
    /// The package catalog.
    pub packages: &'static [Package],
    /// The "package not found" message for this dialect.
    pub not_found: fn(&str) -> String,
    /// The stub banner for an installed package's executable.
    pub stub_banner: fn(&str) -> String,
    /// Whether install/remove require root.
    pub requires_root: bool,
}

/// A package manager command parameterized by its [`PackageManagerConfig`].
pub struct PackageManager {
    config: PackageManagerConfig,
}

impl PackageManager {
    /// Creates a package manager for a dialect.
    pub const fn new(config: PackageManagerConfig) -> Self {
        Self { config }
    }
}

impl Command for PackageManager {
    fn name(&self) -> &'static str {
        self.config.name
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if context.argv.len() < 2 {
            let _ = context
                .stderr
                .write(format!("{}: missing subcommand\n", self.config.name).as_bytes());
            return Ok(ExitStatus::FAILURE);
        }

        let subcommand = context.argv[1].as_str();
        let privileged = self.config.requires_root
            && matches!(subcommand, "install" | "remove" | "uninstall")
            && !context.credentials.is_root();
        if privileged {
            let _ = context.stderr.write(
                format!("{}: permission denied, are you root?\n", self.config.name).as_bytes(),
            );
            return Ok(ExitStatus::FAILURE);
        }

        match subcommand {
            "install" => self.install(context),
            "remove" | "uninstall" => self.remove(context),
            "list" => self.list(context),
            other => {
                let _ = context.stderr.write(
                    format!("{}: unknown subcommand '{other}'\n", self.config.name).as_bytes(),
                );
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}

impl PackageManager {
    fn install(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if context.argv.len() < 3 {
            let _ = context
                .stderr
                .write(format!("{}: missing package name\n", self.config.name).as_bytes());
            return Ok(ExitStatus::FAILURE);
        }

        let root_actor = crate::unix::user::UserId::ROOT.actor_id();
        let mut exit_status = ExitStatus::SUCCESS;
        for package_name in context.argv.iter().skip(2).cloned() {
            let package = self
                .config
                .packages
                .iter()
                .find(|package| package.name == package_name);
            let Some(package) = package else {
                let _ = context
                    .stderr
                    .write((self.config.not_found)(&package_name).as_bytes());
                exit_status = ExitStatus::FAILURE;
                continue;
            };

            for (path_str, mode, content) in package.files {
                let path: VirtualPath = path_str.parse().expect("valid package path");
                let parent_path = path.parent().expect("package file has parent").clone();
                let file_name = path.name().expect("package file has name").to_owned();

                // Ensure parent directories exist (via OS helper, as root).
                let parent = ensure_parent(context, &parent_path)?;

                let engine = context.os.engine();
                let file_actor = Some(root_actor);

                // If file already exists, ensure it is registered and skip.
                if let Ok(existing) = engine.lookup(file_actor, &path) {
                    if let Some(launcher) = context.launcher.as_mut()
                        && launcher.binding(existing).is_none()
                    {
                        let stub: Arc<dyn crate::runtime::Command> =
                            Arc::new(PackageStub::new(package.name, self.config.stub_banner));
                        launcher.register(existing, stub);
                    }
                    continue;
                }

                let name = Name::new(&file_name)?;
                let object = engine.create_file_with_options(
                    file_actor,
                    parent,
                    name.clone(),
                    content.map(|content| content.as_bytes().to_vec()),
                    engine::CreateOptions {
                        owner: Some(root_actor),
                        authorization: crate::unix::attrs::UnixAttrs {
                            mode: FileMode::new(*mode),
                            gid: crate::unix::group::GroupId::ROOT,
                        }
                        .to_authorization(),
                    },
                )?;
                // Register the new executable so `which` and execution work.
                if let Some(launcher) = context.launcher.as_mut() {
                    let stub: Arc<dyn crate::runtime::Command> =
                        Arc::new(PackageStub::new(package.name, self.config.stub_banner));
                    launcher.register(object, stub);
                }
            }

            // Record the installation in dpkg's canonical database.
            record_install(context, package)?;

            let _ = context
                .stdout
                .write(format!("{}: installed {package_name}\n", self.config.name).as_bytes());
        }

        Ok(exit_status)
    }

    fn remove(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if context.argv.len() < 3 {
            let _ = context
                .stderr
                .write(format!("{}: missing package name\n", self.config.name).as_bytes());
            return Ok(ExitStatus::FAILURE);
        }

        let root_actor = crate::unix::user::UserId::ROOT.actor_id();
        let mut exit_status = ExitStatus::SUCCESS;
        for package_name in context.argv.iter().skip(2).cloned() {
            let package = self
                .config
                .packages
                .iter()
                .find(|package| package.name == package_name);
            let Some(package) = package else {
                let _ = context
                    .stderr
                    .write((self.config.not_found)(&package_name).as_bytes());
                exit_status = ExitStatus::FAILURE;
                continue;
            };

            for (path_str, _, _) in package.files {
                let path: VirtualPath = path_str.parse().expect("valid package path");
                if let Ok(object) = context.os.engine().lookup(Some(root_actor), &path) {
                    context.os.engine().delete(Some(root_actor), object)?;
                }
            }

            record_remove(context, package)?;
            let _ = context
                .stdout
                .write(format!("{}: removed {package_name}\n", self.config.name).as_bytes());
        }

        Ok(exit_status)
    }

    fn list(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        // The catalog explains what could be installed; dpkg's status file
        // is the sole authority for what is installed.
        let installed = installed_packages(context)?;
        let _ = context.stdout.write(b"Listing... Done\n");
        for package in self.config.packages {
            let state = if installed.iter().any(|name| name == package.name) {
                "[installed]"
            } else {
                "[available]"
            };
            let line = format!("{state} {}\n", package.name);
            let _ = context.stdout.write(line.as_bytes());
        }
        Ok(ExitStatus::SUCCESS)
    }
}

/// A stub executable for an installed package, with the dialect's banner.
struct PackageStub {
    name: &'static str,
    banner: fn(&str) -> String,
}

impl PackageStub {
    const fn new(name: &'static str, banner: fn(&str) -> String) -> Self {
        Self { name, banner }
    }
}

impl crate::runtime::Command for PackageStub {
    fn name(&self) -> &'static str {
        self.name
    }

    fn execute(
        &self,
        context: &mut crate::runtime::CommandContext<'_, '_, '_, '_>,
    ) -> Result<crate::runtime::ExitStatus, crate::OsError> {
        let _ = context.stdout.write((self.banner)(self.name).as_bytes());
        Ok(crate::runtime::ExitStatus::SUCCESS)
    }
}

/// The canonical dpkg status database.
pub(crate) const DPKG_STATUS: &str = "/var/lib/dpkg/status";
/// The directory of dpkg per-package file lists.
pub(crate) const DPKG_INFO: &str = "/var/lib/dpkg/info";

/// Packages whose dpkg status paragraph says `install ok installed`.
pub(crate) fn installed_packages(
    context: &CommandContext<'_, '_, '_, '_>,
) -> Result<Vec<String>, OsError> {
    let engine = context.os.engine();
    let actor = Some(crate::unix::user::UserId::ROOT.actor_id());
    let path: VirtualPath = DPKG_STATUS.parse()?;
    let text = match engine.lookup(actor, &path) {
        Ok(object) => {
            String::from_utf8_lossy(&engine.read(actor, object)?.unwrap_or_default()).into_owned()
        }
        Err(_) => String::new(),
    };
    Ok(text
        .split("\n\n")
        .filter(|paragraph| {
            paragraph
                .lines()
                .any(|line| line == "Status: install ok installed")
        })
        .filter_map(|paragraph| {
            paragraph
                .lines()
                .find_map(|line| line.strip_prefix("Package: ").map(ToOwned::to_owned))
        })
        .collect())
}

/// Ensures the parent directory chain exists, creating missing directories
/// as root.
fn ensure_parent(
    context: &mut CommandContext<'_, '_, '_, '_>,
    parent_path: &VirtualPath,
) -> Result<engine::ObjectId, OsError> {
    let engine = context.os.engine();
    if let Ok(object) = engine.lookup(Some(context.credentials.actor()), parent_path) {
        return Ok(object);
    }
    let root_actor = crate::unix::user::UserId::ROOT.actor_id();
    let options = engine::CreateOptions {
        owner: Some(root_actor),
        authorization: crate::unix::attrs::UnixAttrs {
            mode: FileMode::DIR_755,
            gid: crate::unix::group::GroupId::ROOT,
        }
        .to_authorization(),
    };
    crate::fs_util::ensure_directory_chain(engine, Some(root_actor), parent_path, &options)
}

/// Records an installation in dpkg's status database and file manifest.
fn record_install(
    context: &mut CommandContext<'_, '_, '_, '_>,
    package: &Package,
) -> Result<(), OsError> {
    let actor = Some(crate::unix::user::UserId::ROOT.actor_id());
    let mut paragraphs = status_paragraphs(context)?;
    paragraphs.retain(|paragraph| !paragraph.starts_with(&format!("Package: {}\n", package.name)));
    paragraphs.push(format!(
        "Package: {}\nStatus: install ok installed\nPriority: optional\nSection: utils\nInstalled-Size: 1\nArchitecture: amd64\nVersion: 1.0\nDescription: virtual package",
        package.name
    ));
    crate::fs_util::write_root_file(
        context.os.engine(),
        actor,
        DPKG_STATUS,
        format!("{}\n", paragraphs.join("\n\n")).as_bytes(),
    )?;
    let manifest = package
        .files
        .iter()
        .map(|(path, _, _)| *path)
        .collect::<Vec<_>>()
        .join("\n");
    crate::fs_util::write_root_file(
        context.os.engine(),
        actor,
        &format!("{DPKG_INFO}/{}.list", package.name),
        format!("{manifest}\n").as_bytes(),
    )?;
    Ok(())
}

/// Removes a package paragraph and its file manifest from dpkg's database.
fn record_remove(
    context: &mut CommandContext<'_, '_, '_, '_>,
    package: &Package,
) -> Result<(), OsError> {
    let engine = context.os.engine();
    let actor = Some(crate::unix::user::UserId::ROOT.actor_id());
    let mut paragraphs = status_paragraphs(context)?;
    paragraphs.retain(|paragraph| !paragraph.starts_with(&format!("Package: {}\n", package.name)));
    let status = if paragraphs.is_empty() {
        String::new()
    } else {
        format!("{}\n", paragraphs.join("\n\n"))
    };
    crate::fs_util::write_root_file(engine, actor, DPKG_STATUS, status.as_bytes())?;
    let manifest: VirtualPath = format!("{DPKG_INFO}/{}.list", package.name).parse()?;
    if let Ok(object) = engine.lookup(actor, &manifest) {
        engine.delete(actor, object)?;
    }
    Ok(())
}

fn status_paragraphs(context: &CommandContext<'_, '_, '_, '_>) -> Result<Vec<String>, OsError> {
    let engine = context.os.engine();
    let actor = Some(crate::unix::user::UserId::ROOT.actor_id());
    let path: VirtualPath = DPKG_STATUS.parse()?;
    let text = match engine.lookup(actor, &path) {
        Ok(object) => {
            String::from_utf8_lossy(&engine.read(actor, object)?.unwrap_or_default()).into_owned()
        }
        Err(_) => String::new(),
    };
    Ok(text
        .split("\n\n")
        .map(str::trim)
        .filter(|paragraph| !paragraph.is_empty())
        .map(ToOwned::to_owned)
        .collect())
}
