#![warn(missing_docs)]

//! The Shell layer of the Virtual Computing Engine (VCE).
//!
//! This crate implements the **Shell** layer of the architecture described in
//! `vce_tech_spec.md`: a concrete shell language (Bash-flavored), the
//! builtins, and the runtime that coordinates command execution.

/// The Bash-flavored shell implementation.
pub mod bash;
