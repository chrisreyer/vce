//! Command exit status.

use std::fmt;

/// The exit status of a finished command invocation (spec §29).
///
/// The Shell uses exit status for `&&`/`||`, `if`/`while`/`until`, scripts,
/// and pipelines. Zero is success; any other value is a failure carrying a
/// conventional code.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub struct ExitStatus(u8);

impl ExitStatus {
    /// The success status (0).
    pub const SUCCESS: ExitStatus = ExitStatus(0);

    /// The generic failure status used by commands without a more specific
    /// code (1).
    pub const FAILURE: ExitStatus = ExitStatus(1);

    /// A command-line usage error (2), the conventional value for `bash -c`
    /// and builtins misuse.
    pub const USAGE: ExitStatus = ExitStatus(2);

    /// The status for a command that was not found (127).
    pub const NOT_FOUND: ExitStatus = ExitStatus(127);

    /// Wraps a raw status code.
    pub const fn new(code: u8) -> Self {
        Self(code)
    }

    /// The raw status code.
    pub const fn code(self) -> u8 {
        self.0
    }

    /// Returns `true` for the success status.
    pub const fn is_success(self) -> bool {
        self.0 == 0
    }

    /// The logical negation of a status (`! pipeline` semantics).
    pub const fn negated(self) -> Self {
        if self.is_success() {
            Self::FAILURE
        } else {
            Self::SUCCESS
        }
    }
}

impl fmt::Display for ExitStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn success_is_zero() {
        assert!(ExitStatus::SUCCESS.is_success());
        assert_eq!(ExitStatus::SUCCESS.code(), 0);
        assert!(!ExitStatus::FAILURE.is_success());
    }

    #[test]
    fn status_round_trips() {
        assert_eq!(ExitStatus::new(3).code(), 3);
        assert_eq!(ExitStatus::new(0), ExitStatus::SUCCESS);
    }
}
