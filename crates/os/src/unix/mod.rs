//! The shared Unix operating-system layer.
//!
//! [`UnixOs`] is the composition of everything a Unix family shares: the
//! Engine, the user and group databases, the environment, and the filesystem
//! bootstrap. Linux and macOS configure it with their own layouts, accounts,
//! and environment.
//!
//! The Unix security model lives here:
//!
//! - mode bits ([`FileMode`]) and the group id are encoded into the Engine's
//!   opaque [`AuthorizationData`](engine::AuthorizationData) per object;
//! - the owning user is the Engine's generic `owner` reference
//!   (uid == actor id);
//! - [`UnixAuthorizationPolicy`] is the Engine policy enforcing the model.

pub mod attrs;
pub mod bootstrap;
pub mod commands;
pub mod group;
pub mod group_database;
pub mod login_defs;
pub mod login_records;
pub mod mode;
pub mod password;
pub mod pattern;
pub mod policy;
pub mod service_state;
pub mod sudoers;
pub mod unix_os;
pub mod user;
pub mod user_database;

pub use attrs::UnixAttrs;
pub use group::{GroupId, UnixGroup};
pub use group_database::UnixGroupDatabase;
pub use mode::{AccessClass, FileMode, Permission};
pub use password::PasswordState;
pub use policy::UnixAuthorizationPolicy;
pub use unix_os::UnixOs;
pub use user::{UnixUser, UserId};
pub use user_database::UnixUserDatabase;
