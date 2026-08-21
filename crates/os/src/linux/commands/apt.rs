//! The `apt` package manager (spec §42, §43) — the Linux dialect of the
//! shared package manager.

use crate::unix::package_manager::{Package, PackageManager, PackageManagerConfig};

/// The declarative catalog of virtual packages for `apt`.
const PACKAGES: &[Package] = &[
    Package {
        name: "curl",
        files: &[("/usr/bin/curl", 0o755, Some("curl stub"))],
    },
    Package {
        name: "git",
        files: &[("/usr/bin/git", 0o755, Some("git stub"))],
    },
    Package {
        name: "vim",
        files: &[("/usr/bin/vim", 0o755, Some("vim stub"))],
    },
    Package {
        name: "htop",
        files: &[("/usr/bin/htop", 0o755, Some("htop stub"))],
    },
];

/// Creates the `apt` command with the Linux dialect.
pub fn apt() -> PackageManager {
    PackageManager::new(PackageManagerConfig {
        name: "apt",
        namespace: "apt",
        packages: PACKAGES,
        not_found: |name| format!("apt: package '{name}' not found\n"),
        stub_banner: |name| format!("{name} (virtual package) 1.0\n"),
        requires_root: true,
    })
}
