//! Host machine identity (a cosmetic bootstrap input).
//!
//! By default, a virtual OS mirrors the identity of the machine running it:
//! the default user account is named after the host user, and the virtual
//! host name matches the host's. This is a deliberate exemption to the
//! default-host-dependence rule (spec §48): only *identity names* are read
//! from the host (environment variables and the `hostname` command), never
//! filesystem, networking, or process state. The virtual environment remains
//! fully self-contained.
//!
//! Scenarios that need determinism construct an explicit [`HostIdentity`]
//! instead of relying on [`HostIdentity::from_host`].

/// The fallback username when the host identity cannot be determined.
const FALLBACK_USERNAME: &str = "user";

/// The fallback host name when the host identity cannot be determined.
const FALLBACK_HOSTNAME: &str = "vce";

/// The environment variables consulted for the host username.
const USERNAME_ENV_KEYS: &[&str] = &["USER", "USERNAME"];

/// The environment variables consulted for the host name.
const HOSTNAME_ENV_KEYS: &[&str] = &["HOSTNAME", "COMPUTERNAME"];

/// The maximum length of a virtual username (matching real Unix limits).
const MAX_USERNAME_LEN: usize = 32;

/// The maximum length of a virtual host name (matching real host name
/// limits).
const MAX_HOSTNAME_LEN: usize = 63;

/// The identity of the host machine, used to name the virtual machine's
/// default user and host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostIdentity {
    username: String,
    hostname: String,
}

impl HostIdentity {
    /// Creates an identity from explicit values (already sanitized).
    pub fn new(username: impl Into<String>, hostname: impl Into<String>) -> Self {
        Self {
            username: sanitize_username(&username.into()),
            hostname: sanitize_hostname(&hostname.into()),
        }
    }

    /// Reads the host machine's identity.
    ///
    /// Consulted in order, with sanitization and fallbacks:
    ///
    /// - username: `USER`, then `USERNAME` (Windows), then the fallback.
    /// - host name: `HOSTNAME`, then `COMPUTERNAME` (Windows), then the
    ///   `hostname` command, then the fallback.
    pub fn from_host() -> Self {
        let username = USERNAME_ENV_KEYS
            .iter()
            .find_map(|key| std::env::var(key).ok())
            .map(|value| sanitize_username(&value))
            .unwrap_or_else(|| FALLBACK_USERNAME.to_owned());
        let hostname = HOSTNAME_ENV_KEYS
            .iter()
            .find_map(|key| std::env::var(key).ok())
            .or_else(hostname_command)
            .map(|value| sanitize_hostname(&value))
            .unwrap_or_else(|| FALLBACK_HOSTNAME.to_owned());
        Self { username, hostname }
    }

    /// The sanitized username.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// The sanitized host name.
    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    /// Returns `true` if the username is reserved (an existing system
    /// account that the default user would collide with).
    ///
    /// Usernames are sanitized to lowercase, so the reserved names are
    /// compared in their lowercase form.
    pub fn is_reserved_username(&self) -> bool {
        self.username == "root" || self.username == "administrator"
    }
}

/// Runs the `hostname` command, returning its trimmed output.
fn hostname_command() -> Option<String> {
    let output = std::process::Command::new("hostname").output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

/// Normalizes a host username: lowercase, keeping `a-z0-9_-` only, and
/// truncated to the real Unix limit. Empty results fall back.
fn sanitize_username(username: &str) -> String {
    let sanitized: String = username
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '-' || *ch == '_')
        .flat_map(char::to_lowercase)
        .take(MAX_USERNAME_LEN)
        .collect();
    if sanitized.is_empty() {
        FALLBACK_USERNAME.to_owned()
    } else {
        sanitized
    }
}

/// Normalizes a host name: lowercase, keeping `a-z0-9.-` only, and truncated
/// to the real limit. Empty results fall back.
fn sanitize_hostname(hostname: &str) -> String {
    let sanitized: String = hostname
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '-' || *ch == '.')
        .flat_map(char::to_lowercase)
        .take(MAX_HOSTNAME_LEN)
        .collect();
    if sanitized.is_empty() {
        FALLBACK_HOSTNAME.to_owned()
    } else {
        sanitized
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames_are_lowercased_and_stripped() {
        assert_eq!(sanitize_username("Chris Reyer"), "chrisreyer");
        assert_eq!(sanitize_username("REY"), "rey");
        assert_eq!(sanitize_username("a/b\\c"), "abc");
        assert_eq!(sanitize_username(""), "user");
        assert_eq!(sanitize_username("///"), "user");
    }

    #[test]
    fn hostnames_keep_dots() {
        assert_eq!(sanitize_hostname("REYS-MAC.local"), "reys-mac.local");
        assert_eq!(sanitize_hostname(""), "vce");
    }

    #[test]
    fn explicit_identities_are_sanitized() {
        let identity = HostIdentity::new("REY", "REYS-MAC");
        assert_eq!(identity.username(), "rey");
        assert_eq!(identity.hostname(), "reys-mac");
    }

    #[test]
    fn reserved_usernames_are_detected() {
        assert!(HostIdentity::new("root", "h").is_reserved_username());
        assert!(HostIdentity::new("Administrator", "h").is_reserved_username());
        assert!(!HostIdentity::new("rey", "h").is_reserved_username());
    }
}
