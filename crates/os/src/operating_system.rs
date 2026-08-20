//! The [`OperatingSystem`] trait.
//!
//! Every concrete virtual OS implements this trait. It is intentionally
//! minimal: the shared state and behavior of each OS family lives in the
//! concrete types (composition is preferred for state, spec §19).

use engine::Engine;

/// A virtual operating system built on the Engine.
///
/// The OS gives the generic Engine state operating-system meaning (spec §15).
/// Applications work with a concrete OS (for example [`crate::linux::Linux`]);
/// the trait exists so that generic tooling can treat any OS uniformly.
pub trait OperatingSystem: Send + Sync {
    /// The OS's display name (for example `"Linux"` or `"macOS"`).
    fn name(&self) -> &'static str;

    /// The Engine this OS is built on.
    fn engine(&self) -> &Engine;
}
