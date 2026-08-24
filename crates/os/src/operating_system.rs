//! The [`OperatingSystem`] trait.
//!
//! Every concrete virtual OS implements this trait. It is intentionally
//! minimal: the shared state and behavior of each OS family lives in the
//! concrete types (composition is preferred for state).

use engine::Engine;

use crate::unix::UnixOs;

/// A virtual operating system built on the Engine.
///
/// The OS gives the generic Engine state operating-system meaning.
/// Applications work with a concrete OS (for example [`crate::linux::Linux`]);
/// the trait exists so that generic tooling can treat any OS uniformly.
pub trait OperatingSystem: Send + Sync {
    /// The OS's display name (for example `"Linux"` or `"macOS"`).
    fn name(&self) -> &'static str;

    /// The name a login screen or system panel would show — the flavor's
    /// own branding (`"Ubuntu 24.04 LTS"`), which may be more specific
    /// than [`Self::name`].
    fn display_name(&self) -> String {
        self.name().to_owned()
    }

    /// The Engine this OS is built on.
    fn engine(&self) -> &Engine;
}

/// A Unix-flavored OS: Linux and macOS compose the shared [`UnixOs`] and
/// expose it through this trait, so generic tooling (booting, login, shell
/// sessions) can treat every Unix family uniformly without an adapter.
pub trait UnixFlavor: OperatingSystem {
    /// The shared Unix OS underneath this flavor.
    fn unix(&self) -> &UnixOs;
}
