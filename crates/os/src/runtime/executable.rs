//! Executable files and their behavior bindings (spec §21–§23).

use std::sync::Arc;

use engine::ObjectId;

use super::command::Command;

/// An executable file bound to its command behavior.
///
/// The executable object is a filesystem object (for example `/bin/ls`);
/// the binding is the [`Command`] implementation the object invokes. The
/// binding is attached by the OS when the runtime is assembled, and it
/// survives movement of the object (spec §22): `mv /bin/ls /home/rey/ls`
/// preserves the behavior.
#[derive(Clone)]
pub struct Executable {
    /// The executable filesystem object.
    pub object: ObjectId,
    /// The display name (the object's name, for example `"ls"`).
    pub name: String,
    /// The command behavior the object invokes.
    pub behavior: Arc<dyn Command>,
}

/// The parsed shebang line of a script (`#!`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shebang {
    /// The interpreter path (for example `/bin/bash`).
    pub interpreter: String,
    /// An optional interpreter argument (for example `-e`).
    pub argument: Option<String>,
}

impl Shebang {
    /// Parses a shebang line (`#!interpreter [argument]`).
    ///
    /// Returns `None` for lines that are not shebangs. Spaces after `#!`
    /// are allowed; a leading whitespace is trimmed from the interpreter.
    pub fn parse(line: &str) -> Option<Shebang> {
        let line = line.strip_prefix("#!")?;
        let mut parts = line.trim_start().splitn(2, char::is_whitespace);
        let interpreter = parts.next()?.to_owned();
        let argument = parts
            .next()
            .filter(|part| !part.trim().is_empty())
            .map(str::trim_start)
            .map(ToOwned::to_owned);
        Some(Shebang {
            interpreter,
            argument,
        })
    }
}

/// The outcome of resolving a command name to an executable (spec §23).
#[derive(Clone)]
pub enum ResolvedExecutable {
    /// A filesystem executable with a direct behavior binding.
    Bound(Executable),
    /// A script whose shebang names an interpreter; the Shell executes it
    /// through that interpreter.
    Script {
        /// The script filesystem object.
        object: ObjectId,
        /// The parsed shebang.
        shebang: Shebang,
    },
}

impl ResolvedExecutable {
    /// The filesystem object behind the resolution.
    pub fn object_id(&self) -> ObjectId {
        match self {
            ResolvedExecutable::Bound(executable) => executable.object,
            ResolvedExecutable::Script { object, .. } => *object,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shebang_parses_interpreter_only() {
        let shebang = Shebang::parse("#!/bin/bash").unwrap();
        assert_eq!(shebang.interpreter, "/bin/bash");
        assert_eq!(shebang.argument, None);
    }

    #[test]
    fn shebang_parses_interpreter_with_argument() {
        let shebang = Shebang::parse("#!/bin/sh -e").unwrap();
        assert_eq!(shebang.interpreter, "/bin/sh");
        assert_eq!(shebang.argument, Some("-e".to_owned()));
    }

    #[test]
    fn shebang_allows_leading_whitespace() {
        let shebang = Shebang::parse("#! /usr/bin/env bash").unwrap();
        assert_eq!(shebang.interpreter, "/usr/bin/env");
        assert_eq!(shebang.argument, Some("bash".to_owned()));
    }

    #[test]
    fn non_shebang_lines_return_none() {
        assert_eq!(
            Shebang::parse("#!/bin/bash"),
            Some(Shebang {
                interpreter: "/bin/bash".to_owned(),
                argument: None,
            })
        );
        assert_eq!(Shebang::parse("echo hi"), None);
        assert_eq!(Shebang::parse("# comment"), None);
        assert_eq!(Shebang::parse(""), None);
    }
}
