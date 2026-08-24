//! Error types for the OS layer.

use engine::ObjectId;

/// The error type for OS-layer operations.
///
/// Engine errors are carried transparently via [`OsError::Engine`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OsError {
    /// An underlying Engine operation failed.
    #[error(transparent)]
    Engine(#[from] engine::Error),

    /// A user with the same name or id already exists.
    #[error("user `{0}` already exists")]
    UserAlreadyExists(String),

    /// A group with the same name or id already exists.
    #[error("group `{0}` already exists")]
    GroupAlreadyExists(String),

    /// Authentication failed because the credentials do not match.
    ///
    /// The same error is returned for unknown users and wrong passwords, so
    /// the existence of an account is not revealed.
    #[error("authentication failed for `{0}`")]
    AuthenticationFailed(String),

    /// The account exists but is locked and cannot authenticate.
    #[error("account `{0}` is locked")]
    LockedAccount(String),

    /// A user referenced by id does not exist.
    #[error("no user with id {0}")]
    UnknownUserId(u32),

    /// A group referenced by id does not exist.
    #[error("no group with id {0}")]
    UnknownGroupId(u32),

    /// A user referenced by name does not exist.
    #[error("no user named `{0}`")]
    UnknownUser(String),

    /// A group referenced by name does not exist.
    #[error("no group named `{0}`")]
    UnknownGroup(String),

    /// The object carries no Unix security attributes.
    #[error("object {0} has no Unix attributes")]
    MissingUnixAttrs(ObjectId),

    /// The object carries malformed Unix security attributes.
    #[error("object {0} has invalid Unix attributes: {1}")]
    InvalidUnixAttrs(ObjectId, String),

    /// A mode string could not be parsed as octal.
    #[error("`{0}` is not a valid octal mode")]
    InvalidMode(String),

    /// The credentials cannot be elevated to the requested identity.
    #[error("cannot elevate to uid {0}")]
    InvalidElevation(u32),

    /// A path argument was malformed or unsafe.
    #[error("invalid path argument `{0}`")]
    InvalidPathArgument(String),

    /// A command invocation lacked a required positional argument.
    #[error("{command}: missing argument {index}")]
    MissingArgument {
        /// The command that reported the error.
        command: String,
        /// The zero-based argument index.
        index: usize,
    },

    /// A file could not be executed.
    #[error("cannot execute `{0}`")]
    CannotExecute(String),

    /// The session is not authorized to execute the object.
    #[error("execute permission denied for object {0}")]
    ExecuteDenied(ObjectId),

    /// A network interface referenced by name does not exist.
    #[error("no network interface named `{0}`")]
    UnknownInterface(String),

    /// The account lacks the privileges the operation requires
    /// (administrative rights on Windows).
    #[error("Access is denied.")]
    AccessDenied,
}
