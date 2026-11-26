//! Unix password state: the `/etc/shadow` password field, kept exactly as
//! the file shows it.
//!
//! A set password is a yescrypt-format string, `$y$j9T$<salt>$<hash>`, like
//! Ubuntu 24.04 writes. The hash part is a salted SHA-256 digest rather than
//! real yescrypt (cheap and deterministic); everything observable follows
//! the real rules: a leading `!` locks the account and keeps the hash for
//! `passwd -u`, `*` or `!` alone never authenticates, and an empty field
//! logs in without a password.

use sha2::{Digest, Sha256};

/// The shadow password field of an account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordState(String);

/// yescrypt's parameter prefix as Ubuntu writes it.
const YESCRYPT: &str = "$y$j9T$";

impl PasswordState {
    /// No password set and no login (`!`): what `useradd` creates.
    pub fn locked() -> Self {
        Self("!".to_owned())
    }

    /// A system account that never logs in (`*`).
    pub fn disabled() -> Self {
        Self("*".to_owned())
    }

    /// An empty field: login without a password.
    pub fn empty() -> Self {
        Self(String::new())
    }

    /// A freshly set password.
    ///
    /// ponytail: the salt derives from the password so seeds reproduce;
    /// equal passwords therefore hash alike. Per-account salts need the
    /// account name threaded through every caller.
    pub fn hashed(password: &str) -> Self {
        let salt = crypt64(&Sha256::digest(format!("salt:{password}").as_bytes()))[..22].to_owned();
        Self(format!("{YESCRYPT}{salt}${}", digest(&salt, password)))
    }

    /// The state a shadow field names.
    pub fn from_shadow_field(field: &str) -> Self {
        Self(field.to_owned())
    }

    /// The `/etc/shadow` password field.
    pub fn shadow_field(&self) -> &str {
        &self.0
    }

    /// Whether the field locks the account (`!…` or `*…`).
    pub fn is_locked(&self) -> bool {
        self.0.starts_with('!') || self.0.starts_with('*')
    }

    /// Whether the field is empty (no password needed).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `passwd -l`: prefix `!`, keeping the hash.
    pub fn lock(&self) -> Self {
        if self.0.starts_with('!') {
            self.clone()
        } else {
            Self(format!("!{}", self.0))
        }
    }

    /// `passwd -u`: drop one leading `!`. `None` when that would leave an
    /// empty (passwordless) field, which `passwd` refuses.
    pub fn unlock(&self) -> Option<Self> {
        let rest = self.0.strip_prefix('!').unwrap_or(&self.0);
        (!rest.is_empty()).then(|| Self(rest.to_owned()))
    }

    /// The `passwd -S` status letter(s): `L`, `NP`, or `P`.
    pub fn status(&self) -> &'static str {
        if self.is_locked() {
            "L"
        } else if self.is_empty() {
            "NP"
        } else {
            "P"
        }
    }

    /// Returns `true` when the given password matches this state.
    pub fn verify(&self, password: &str) -> bool {
        if self.is_empty() {
            return true;
        }
        if self.is_locked() {
            return false;
        }
        match self
            .0
            .strip_prefix(YESCRYPT)
            .and_then(|rest| rest.split_once('$'))
        {
            Some((salt, hash)) => digest(salt, password) == hash,
            None => false,
        }
    }
}

/// The salted digest, in crypt's base-64 alphabet.
fn digest(salt: &str, password: &str) -> String {
    crypt64(&Sha256::digest(format!("{salt}${password}").as_bytes()))
}

/// crypt(3)'s base-64: `./0-9A-Za-z`, no padding.
fn crypt64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let value = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, b)| acc | u32::from(*b) << (8 * i));
        for i in 0..=chunk.len() {
            out.push(ALPHABET[(value >> (6 * i) & 63) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashed_passwords_verify_and_look_like_yescrypt() {
        let state = PasswordState::hashed("ubuntu");
        assert!(state.verify("ubuntu"));
        assert!(!state.verify("ubuntu2"));
        let field = state.shadow_field();
        assert!(field.starts_with("$y$j9T$"));
        assert_eq!(field.len(), 7 + 22 + 1 + 43);
        assert!(!PasswordState::locked().verify("anything"));
        assert!(PasswordState::empty().verify("anything"));
    }

    #[test]
    fn locking_keeps_the_hash() {
        let state = PasswordState::hashed("pw");
        let locked = state.lock();
        assert!(!locked.verify("pw"));
        assert_eq!(locked.status(), "L");
        assert_eq!(locked.unlock(), Some(state));
        assert_eq!(PasswordState::locked().unlock(), None);
    }
}
