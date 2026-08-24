#![warn(missing_docs)]

//! The OS layer of the Virtual Computing Engine (VCE).
//!
//! This crate implements the **OS** layer of the architecture. It gives
//! the generic Engine state operating-system meaning: filesystem layout,
//! users, groups, credentials,
//! authentication, the authorization policy, the environment, and PATH.
//!
//! The Engine remains generic; everything OS-specific lives here.
//!
//! # Modules
//!
//! - [`audit`] — audit logging over the Engine's event stream.
//! - [`datetime`] — virtual time formatting (shared by `date` and friends).
//! - [`environment`] — the process environment and PATH.
//! - [`error`] — the OS-layer error type.
//! - [`firewall`] — the ufw firewall state, backed by its `/etc/ufw` files.
//! - [`fs_util`] — shared filesystem helpers.
//! - [`identity`] — the host-machine identity used to name a virtual machine.
//! - [`network`] — virtual networking state (kernel state in a detached
//!   namespace).
//! - [`operating_system`] — the [`OperatingSystem`] trait implemented by each
//!   concrete virtual OS.
//! - [`process`] — the OS-visible process schema (kernel state in a detached
//!   namespace).
//! - [`programs`] — the shared installed-program representation.
//! - [`runtime`] — command execution: behavior bindings, resolution, jobs.
//! - [`security`] — credentials and authentication (OS-level concepts).
//! - [`setup`] — the public machine-setup surface for scenarios and tests.
//! - [`unix`] — the Unix security model, the shared Unix operating system,
//!   and its systemd unit-file service state.
//! - [`linux`] — the concrete Linux (Ubuntu-flavored) operating system.
//! - [`macos`] — the concrete macOS operating system, including the
//!   `/Applications` bundle registry.
//! - [`windows`] — the concrete Windows foundation.
//!
//! # Architecture notes
//!
//! - A machine here is **purely observable state**: there is no kernel
//!   beneath the filesystem and no real networking, drivers, or daemons —
//!   only the state a user can observe, plus commands that really mutate
//!   it. Every fact lives where someone would look for it: `ufw status`
//!   reports exactly the bytes `cat /etc/ufw/user.rules` sees. Rendered
//!   views (an `/etc` listing) are projections of authoritative state,
//!   never sources in their own right.
//! - The OS installs a real [`engine::AuthorizationPolicy`] into the Engine.
//!   The policy is fixed at Engine construction, so each OS builds
//!   its user and group databases first, constructs the Engine with the
//!   policy, then bootstraps its filesystem as the root user.
//! - Filesystem security metadata is stored in the Engine's opaque
//!   [`engine::AuthorizationData`]: the Engine stores it
//!   without understanding it, the Unix layer encodes mode bits and the group
//!   id into it, and the owner reference is the Engine's generic `owner`
//!   field.
//! - The concrete Unix OSes compose shared state: [`UnixOs`] owns
//!   the Engine, the user/group databases, and the environment;
//!   [`linux::Linux`] and [`macos::MacOS`] configure that state with their own
//!   layouts, default accounts, and environments.
//! - Time is virtual and deterministic: each OS takes a boot time and seeds
//!   the Engine's [`engine::VirtualClock`] with it.
//! - The virtual machine's default identity (user name and host name) mirrors
//!   the host machine running the simulation ([`HostIdentity`]). This is a
//!   deliberate exemption to the default-host-dependence rule:
//!   only identity *names* come from the host, never state.

pub mod audit;
pub mod datetime;
pub mod environment;
pub mod error;
pub mod firewall;
pub mod fs_util;
pub mod identity;
pub mod linux;
pub mod macos;
pub mod network;
pub mod operating_system;
pub mod process;
pub mod programs;
pub mod runtime;
pub mod security;
pub mod setup;
pub mod unix;
pub mod windows;

pub use crate::environment::Environment;
pub use crate::error::OsError;
pub use crate::identity::HostIdentity;
pub use crate::operating_system::{OperatingSystem, UnixFlavor};
pub use crate::runtime::{
    Command, CommandContext, CommandRuntime, ExitStatus, ProcessState, ResolvedExecutable,
};
pub use crate::security::credentials::Credentials;
pub use crate::unix::mode::{AccessClass, FileMode, Permission};
pub use crate::unix::unix_os::UnixOs;
