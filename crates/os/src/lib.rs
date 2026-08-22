#![warn(missing_docs)]

//! The OS layer of the Virtual Computing Engine (VCE).
//!
//! This crate implements the **OS** layer of the architecture described in
//! `vce_tech_spec.md`. It gives the generic Engine state operating-system
//! meaning (spec §15): filesystem layout, users, groups, credentials,
//! authentication, the authorization policy, the environment, and PATH.
//!
//! The Engine remains generic; everything OS-specific lives here.
//!
//! # Modules
//!
//! - [`environment`] — the process environment and PATH.
//! - [`operating_system`] — the [`OperatingSystem`] trait implemented by each
//!   concrete virtual OS.
//! - [`security`] — credentials and authentication (OS-level concepts).
//! - [`unix`] — the Unix security model and shared Unix operating system.
//! - [`linux`] — the concrete Linux (Ubuntu-flavored) operating system.
//! - [`macos`] — the concrete macOS operating system.
//! - [`windows`] — the concrete Windows foundation.
//!
//! # Architecture notes
//!
//! - The OS installs a real [`engine::AuthorizationPolicy`] into the Engine.
//!   The policy is fixed at Engine construction (spec §14), so each OS builds
//!   its user and group databases first, constructs the Engine with the
//!   policy, then bootstraps its filesystem as the root user.
//! - Filesystem security metadata is stored in the Engine's opaque
//!   [`engine::AuthorizationData`] (spec §8, §10): the Engine stores it
//!   without understanding it, the Unix layer encodes mode bits and the group
//!   id into it, and the owner reference is the Engine's generic `owner`
//!   field.
//! - The concrete Unix OSes compose shared state (spec §19): [`UnixOs`] owns
//!   the Engine, the user/group databases, and the environment;
//!   [`linux::Linux`] and [`macos::MacOS`] configure that state with their own
//!   layouts, default accounts, and environments.
//! - Time is virtual and deterministic: each OS takes a boot time and seeds
//!   the Engine's [`engine::VirtualClock`] with it.
//! - The virtual machine's default identity (user name and host name) mirrors
//!   the host machine running the simulation ([`HostIdentity`]). This is a
//!   deliberate exemption to the default-host-dependence rule (spec §48):
//!   only identity *names* come from the host, never state.

pub mod applications;
pub mod audit;
pub mod datetime;
pub mod environment;
pub mod error;
pub mod firewall;
pub mod fs_util;
pub mod host;
pub mod linux;
pub mod macos;
pub mod network;
pub mod operating_system;
pub mod process;
pub mod programs;
pub mod runtime;
pub mod script;
pub mod security;
pub mod service_state;
pub mod unix;
pub mod windows;

pub use crate::environment::Environment;
pub use crate::error::OsError;
pub use crate::host::HostIdentity;
pub use crate::operating_system::OperatingSystem;
pub use crate::runtime::{
    Command, CommandContext, CommandRuntime, ExitStatus, ProcessState, ResolvedExecutable,
};
pub use crate::security::credentials::Credentials;
pub use crate::unix::mode::{AccessClass, FileMode, Permission};
pub use crate::unix::unix_os::UnixOs;
