//! Command resolution: from a name to an executable (spec §23).

use engine::{Engine, Name, ObjectId, VirtualPath};

use crate::environment::Environment;
use crate::error::OsError;
use crate::security::credentials::Credentials;

use super::command::Command;
use super::executable::{Executable, ResolvedExecutable, Shebang};

/// The outcome of resolving a command name.
#[derive(Clone)]
pub enum CommandResolution {
    /// The name resolved to an executable.
    Found(ResolvedExecutable),
    /// No executable with that name exists.
    NotFound,
}

/// Resolves command names through PATH and the filesystem.
///
/// Resolution order (spec §23):
///
/// 1. A name containing a path separator is treated as a filesystem path
///    (absolute, or relative to the working directory).
/// 2. Otherwise each PATH entry is tried in order.
/// 3. An object that carries a behavior binding resolves to
///    [`ResolvedExecutable::Bound`]; otherwise, if it is a script with a
///    shebang, to [`ResolvedExecutable::Script`].
///
/// The caller (the Shell) applies aliases, functions, and builtins before
/// external resolution, and performs the authorization check when the
/// invocation is actually launched.
pub struct CommandResolver<'a> {
    engine: &'a Engine,
    bindings: &'a dyn Fn(ObjectId) -> Option<std::sync::Arc<dyn Command>>,
}

impl<'a> CommandResolver<'a> {
    /// Creates a resolver over the engine and the runtime's binding table.
    pub fn new(
        engine: &'a Engine,
        bindings: &'a dyn Fn(ObjectId) -> Option<std::sync::Arc<dyn Command>>,
    ) -> Self {
        Self { engine, bindings }
    }

    /// Resolves a command name for a session.
    pub fn resolve(
        &self,
        name: &str,
        credentials: &Credentials,
        cwd: &VirtualPath,
        environment: &Environment,
    ) -> Result<CommandResolution, OsError> {
        if name.contains('/') {
            let path = resolve_path_name(name, cwd)?;
            return Ok(self
                .resolve_path(&path, credentials)
                .map(CommandResolution::Found)
                .unwrap_or(CommandResolution::NotFound));
        }
        for directory in environment.path_entries() {
            let candidate = directory.join(&Name::new(name).map_err(OsError::from)?);
            if let Some(resolution) = self.resolve_path(&candidate, credentials) {
                // PATH candidates must be executable, as on real shells:
                // non-executable files are skipped and the search continues.
                let executable = self
                    .engine
                    .check(
                        Some(credentials.actor()),
                        engine::Operation::Execute,
                        resolution.object_id(),
                    )
                    .is_ok();
                if executable {
                    return Ok(CommandResolution::Found(resolution));
                }
            }
        }
        Ok(CommandResolution::NotFound)
    }

    /// Resolves a filesystem path to an executable, if it exists and is
    /// executable in form (bound command or script).
    fn resolve_path(
        &self,
        path: &VirtualPath,
        credentials: &Credentials,
    ) -> Option<ResolvedExecutable> {
        let object = self.engine.lookup(Some(credentials.actor()), path).ok()?;
        let name = path.name()?.to_owned();
        if let Some(behavior) = (self.bindings)(object) {
            return Some(ResolvedExecutable::Bound(Executable {
                object,
                name,
                behavior,
            }));
        }
        let content = self.engine.read(Some(credentials.actor()), object).ok()??;
        let first_line = content.split(|byte| *byte == b'\n').next()?;
        let shebang = Shebang::parse(std::str::from_utf8(first_line).ok()?)?;
        Some(ResolvedExecutable::Script { object, shebang })
    }
}

/// Resolves a path that may contain `.` and `..` components against a
/// working directory into an absolute path.
pub fn resolve_path_name(name: &str, cwd: &VirtualPath) -> Result<VirtualPath, OsError> {
    if name.starts_with('/') {
        return name
            .parse::<VirtualPath>()
            .map_err(|_| OsError::InvalidPathArgument(name.to_owned()));
    }
    let mut path = cwd.clone();
    for component in name.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                if let Some(parent) = path.parent() {
                    path = parent;
                }
            }
            _ => {
                let segment = Name::new(component)
                    .map_err(|_| OsError::InvalidPathArgument(name.to_owned()))?;
                path = path.join(&segment);
            }
        }
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relative_path_names_resolve_against_cwd() {
        let cwd: VirtualPath = "/home/demo".parse().unwrap();
        let path = resolve_path_name("bin/tool", &cwd).unwrap();
        assert_eq!(path.to_string(), "/home/demo/bin/tool");
    }

    #[test]
    fn absolute_path_names_are_used_directly() {
        let cwd: VirtualPath = "/home/demo".parse().unwrap();
        let path = resolve_path_name("/bin/ls", &cwd).unwrap();
        assert_eq!(path.to_string(), "/bin/ls");
    }

    #[test]
    fn dotdot_components_traverse_upwards() {
        let cwd: VirtualPath = "/home/demo/sub".parse().unwrap();
        let path = resolve_path_name("../tool", &cwd).unwrap();
        assert_eq!(path.to_string(), "/home/demo/tool");
    }

    #[test]
    fn shebang_integration() {
        let shebang = Shebang::parse("#!/usr/bin/env bash").unwrap();
        assert_eq!(shebang.interpreter, "/usr/bin/env");
        assert_eq!(shebang.argument, Some("bash".to_owned()));
    }
}
