//! Unix password state (shadow-like).
//!
//! Passwords are stored as SHA-256 hex digests. This is intentionally a
//! simplified shadow model: real systems use salted, iterated password hashes.
//! The representation is realistic enough to be inspected via `/etc/shadow`
//! while keeping the virtual environment deterministic.

use sha2::{Digest, Sha256};

/// The shadow password state of a user account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PasswordState {
    /// The account cannot authenticate (shadow field `!`).
    Locked,
    /// The account has no password and logs in without one (empty shadow
    /// field).
    None,
    /// A password is set; the SHA-256 hex digest of the password is stored.
    Hashed {
        /// The SHA-256 hex digest of the password.
        sha256_hex: String,
    },
}

impl PasswordState {
    /// Creates the state for a freshly hashed password.
    pub fn hashed(password: &str) -> Self {
        Self::Hashed {
            sha256_hex: hash_password(password),
        }
    }

    /// Returns `true` when the given password matches this state.
    pub fn verify(&self, password: &str) -> bool {
        match self {
            PasswordState::Locked => false,
            PasswordState::None => true,
            PasswordState::Hashed { sha256_hex } => sha256_hex.as_str() == hash_password(password),
        }
    }

    /// The `/etc/shadow` password field for this state.
    pub fn shadow_field(&self) -> String {
        match self {
            PasswordState::Locked => "!".to_owned(),
            PasswordState::None => String::new(),
            PasswordState::Hashed { sha256_hex } => sha256_hex.clone(),
        }
    }
}

/// Hashes a password to its SHA-256 hex digest.
pub fn hash_password(password: &str) -> String {
    let digest = Sha256::digest(password.as_bytes());
    format!("{digest:x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashed_passwords_verify() {
        let state = PasswordState::hashed("ubuntu");
        assert!(state.verify("ubuntu"));
        assert!(!state.verify("ubuntu2"));
        assert!(!PasswordState::Locked.verify("anything"));
        assert!(PasswordState::None.verify("anything"));
    }

    #[test]
    fn hashes_are_stable_and_distinct() {
        assert_eq!(hash_password("abc"), hash_password("abc"));
        assert_ne!(hash_password("abc"), hash_password("abd"));
    }
}
