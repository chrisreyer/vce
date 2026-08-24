//! The generic filesystem.
//!
//! The Engine provides a generic filesystem tree, virtual paths,
//! and detached namespaces. The Engine never hardcodes OS-specific
//! paths; the OS assigns meaning to the tree it builds.

pub mod detached_namespace;
pub mod path;
pub(crate) mod store;

pub use crate::filesystem::path::SEPARATOR;
