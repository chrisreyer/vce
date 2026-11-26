//! `/etc/login.defs`: the shadow suite's defaults, read when a tool needs
//! them (as the real tools read the file on every run).

use crate::unix::unix_os::UnixOs;

/// The parsed `KEY value` lines of `/etc/login.defs`.
pub struct LoginDefs(Vec<(String, String)>);

impl LoginDefs {
    /// Reads the file (empty when it is missing).
    pub fn read(os: &UnixOs) -> Self {
        let root = Some(crate::unix::user::UserId::ROOT.actor_id());
        let text = "/etc/login.defs"
            .parse()
            .ok()
            .and_then(|path| os.engine().lookup(root, &path).ok())
            .and_then(|object| os.engine().read(root, object).ok().flatten())
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_default();
        Self(
            text.lines()
                .filter(|line| !line.trim_start().starts_with('#'))
                .filter_map(|line| {
                    let mut words = line.split_whitespace();
                    Some((words.next()?.to_owned(), words.next()?.to_owned()))
                })
                .collect(),
        )
    }

    /// A key's value; the last definition wins, as in the real parser.
    pub fn value(&self, key: &str) -> Option<&str> {
        self.0
            .iter()
            .rev()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.as_str())
    }

    /// A numeric key.
    pub fn number(&self, key: &str) -> Option<i64> {
        self.value(key)?.parse().ok()
    }
}
