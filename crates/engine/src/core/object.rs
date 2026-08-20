//! Object kinds.
//!
//! The Engine models two kinds of objects: files and directories. A file may
//! carry real content (`Some(bytes)`) or be metadata-only (`None`, spec §9).
//! Detached namespaces are ordinary directories that are simply not reachable
//! from the filesystem root.

/// The kind of an Engine object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObjectKind {
    /// A file. `content` is `Some` when the file has modeled content and
    /// `None` when it is metadata-only.
    File {
        /// The modeled content of the file, if any.
        content: Option<Vec<u8>>,
    },
    /// A directory. Directories may contain other objects.
    Directory,
}

impl ObjectKind {
    /// Returns `true` for files.
    pub fn is_file(&self) -> bool {
        matches!(self, Self::File { .. })
    }

    /// Returns `true` for directories.
    pub fn is_directory(&self) -> bool {
        matches!(self, Self::Directory)
    }
}
