#![warn(missing_docs)]

//! The Shell layer of the Virtual Computing Engine (VCE).
//!
//! This crate implements the **Shell** layer of the architecture described in
//! `vce_tech_spec.md`: a shared execution core plus concrete shell
//! implementations (Bash and Zsh as peers, PowerShell for Windows), each
//! owning its own grammar, builtin table, and dialect. Applications drive
//! shells through the [`shell::Shell`] trait, so a VM can boot into
//! whichever shell its OS declares.

/// The common [`Shell`] trait implemented by every shell.
pub mod shell;

/// The shared shell execution core (spec §26).
pub mod core;

/// Word expansion in the session (spec §24).
pub mod expansion;

/// The Bash shell implementation.
pub mod bash;

/// The Zsh shell implementation.
pub mod zsh;

/// The PowerShell shell implementation (Windows).
pub mod powershell;

pub use crate::shell::Shell;
