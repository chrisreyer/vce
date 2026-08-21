//! The `brew` package manager (macOS) — the macOS dialect of the shared
//! package manager.

use crate::unix::package_manager::{Package, PackageManager, PackageManagerConfig};

/// The declarative catalog of virtual packages for `brew`.
const PACKAGES: &[Package] = &[
    Package {
        name: "curl",
        files: &[("/usr/local/bin/curl", 0o755, Some("curl stub"))],
    },
    Package {
        name: "wget",
        files: &[("/usr/local/bin/wget", 0o755, Some("wget stub"))],
    },
];

/// Creates the `brew` command with the macOS dialect.
pub fn brew() -> PackageManager {
    PackageManager::new(PackageManagerConfig {
        name: "brew",
        namespace: "brew",
        packages: PACKAGES,
        not_found: |name| format!("brew: no such package '{name}'\n"),
        stub_banner: |name| format!("{name} (brew virtual) 1.0\n"),
        requires_root: false,
    })
}
