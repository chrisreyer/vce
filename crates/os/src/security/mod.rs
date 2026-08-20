//! OS-level credentials and authentication (spec §10, §10.1).
//!
//! A [`Credentials`] value represents an authenticated session: the real
//! user identity plus the *effective* identity used for authorization. The
//! Engine only ever sees the actor reference derived from the effective
//! identity ([`Credentials::actor`]); the OS owns everything else.

pub mod credentials;

pub use credentials::Credentials;
