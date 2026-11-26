//! Error types for the Engine.

use crate::core::metadata::Name;
use crate::core::object_id::ObjectId;
use crate::filesystem::path::VirtualPath;
use crate::security::authorization::{ActorId, Operation};

/// The error type for all Engine operations.
///
/// Each error displays as the C library `strerror` text of the errno it
/// corresponds to, because commands print it exactly where a real program
/// prints `strerror(errno)` (`cat: /x: No such file or directory`). The
/// `Debug` form keeps the object and path details for diagnostics.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    /// The referenced object does not exist.
    #[error("No such file or directory")]
    ObjectNotFound(ObjectId),

    /// No object exists at the given path.
    #[error("No such file or directory")]
    PathNotFound(VirtualPath),

    /// The operation requires a directory, but the object is not one.
    #[error("Not a directory")]
    NotADirectory(ObjectId),

    /// The operation requires a file, but the object is not one.
    #[error("Is a directory")]
    NotAFile(ObjectId),

    /// A sibling object with the same name already exists.
    #[error("File exists")]
    NameAlreadyExists {
        /// The conflicting name.
        name: Name,
        /// The directory that already contains the name.
        directory: ObjectId,
    },

    /// The string is not a valid object name.
    #[error("Invalid argument")]
    InvalidName(String),

    /// The string is not a valid virtual path.
    #[error("Invalid argument")]
    InvalidPath(String),

    /// The string is not a valid metadata key.
    #[error("Invalid argument")]
    InvalidMetadataKey(String),

    /// Moving the object into itself or one of its descendants would create a cycle.
    #[error("Invalid argument")]
    CyclicMove(ObjectId),

    /// Copying the object into itself or one of its descendants would recurse forever.
    #[error("Invalid argument")]
    CyclicCopy(ObjectId),

    /// Resolving a symbolic link exceeded the depth cap (a loop).
    #[error("Too many levels of symbolic links")]
    SymlinkLoop(String),

    /// The object still has a parent; detach it before attaching elsewhere.
    #[error("Device or resource busy")]
    AttachedObject(ObjectId),

    /// Attaching the object beneath itself (or one of its descendants) would
    /// create a parent cycle.
    #[error("Invalid argument")]
    CyclicAttach(ObjectId),

    /// The root object cannot be moved.
    #[error("Device or resource busy")]
    RootMove,

    /// The root object cannot be deleted.
    #[error("Device or resource busy")]
    RootDelete,

    /// The root object cannot be detached.
    #[error("Device or resource busy")]
    RootDetach,

    /// The current actor is not authorized to perform the operation.
    #[error("Permission denied")]
    NotAuthorized {
        /// The object the operation targeted.
        object: ObjectId,
        /// The operation that was denied.
        operation: Operation,
        /// The actor that performed the operation, if any.
        actor: Option<ActorId>,
    },
}
