//! The generic filesystem.
//!
//! The Engine provides a generic filesystem tree (spec §6), virtual paths,
//! and detached namespaces (spec §7). The Engine never hardcodes OS-specific
//! paths; the OS assigns meaning to the tree it builds.

pub mod detached_namespace;
pub mod path;
pub(crate) mod store;

pub use crate::filesystem::path::SEPARATOR;
