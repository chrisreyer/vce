# Changelog

## 0.1.1 — 2026-09-02

- Added a standalone public-API smoke application that exercises every OS
  profile through only the `vce` crate boundary.
- Made normalized builder identities agree with the account used by sessions,
  and reject reserved system account names before boot.
- Made optional file reads return `None` for missing paths and added standard
  error chaining for wrapped Engine, OS, and Session failures.
- Corrected Windows profile branding and native macOS `defaults read` string
  output.
- Preserved XML metacharacters in macOS preference plist keys and values.
- Unified interactive key translation across the login screen, password
  prompt, and shell, including pasted newlines and release-event filtering.
- Expanded the embedding guide, capability matrix, crate-level example, and
  low-level type re-exports.

## 0.1.0 — 2026-08-31

The first public VCE release.

- Stateful Ubuntu 24.04, modern macOS, and Windows 10 Pro profiles.
- Bash, Zsh, PowerShell, and cmd sessions.
- A supported Rust embedding API for constructing, configuring, retaining,
  observing, and operating machines.
- Canonical filesystem, registry, package-manager, service, firewall,
  application, and process state across implemented commands.
- Interactive virtual-terminal support for programs such as `man`, `less`,
  `nano`, `vim`, and `top`.
- Prebuilt command-line archives for Linux x86-64, macOS Intel and Apple
  silicon, and Windows x86-64.
