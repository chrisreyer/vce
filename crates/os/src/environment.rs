//! The process environment and PATH.
//!
//! The environment is OS-owned state (spec §15). It is a deterministic,
//! insertion-ordered map of variables; PATH is a dedicated view over it.

use std::collections::BTreeMap;

use engine::VirtualPath;

/// The environment variable holding the executable search path.
pub const PATH_KEY: &str = "PATH";

/// The delimiter between PATH entries.
const PATH_DELIMITER: char = ':';

/// A set of environment variables.
///
/// Variables are stored sorted by key so that iteration order is
/// deterministic (a property the Shell and commands can rely on).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Environment {
    vars: BTreeMap<String, String>,
}

impl Environment {
    /// Creates an empty environment.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets a variable, replacing any previous value.
    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.vars.insert(key.into(), value.into());
    }

    /// Removes a variable, returning its previous value if any.
    pub fn remove(&mut self, key: &str) -> Option<String> {
        self.vars.remove(key)
    }

    /// Returns a variable's value, if set.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.vars.get(key).map(String::as_str)
    }

    /// Returns `true` when the variable is set.
    pub fn contains(&self, key: &str) -> bool {
        self.vars.contains_key(key)
    }

    /// The executable search path, split into its entries.
    ///
    /// Empty entries (for example a trailing `:` in the variable) are
    /// skipped. Entries are not validated against the filesystem here; that
    /// is the Shell's command-resolution concern.
    pub fn path_entries(&self) -> Vec<VirtualPath> {
        self.vars
            .get(PATH_KEY)
            .into_iter()
            .flat_map(|value| value.split(PATH_DELIMITER))
            .filter(|entry| !entry.is_empty())
            .filter_map(|entry| entry.parse().ok())
            .collect()
    }

    /// Sets the executable search path from a list of directory paths.
    pub fn set_path(&mut self, entries: &[VirtualPath]) {
        let value = entries
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<String>>()
            .join(&PATH_DELIMITER.to_string());
        self.set(PATH_KEY, value);
    }

    /// Iterates over all variables, sorted by key.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.vars
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
    }

    /// The number of variables.
    pub fn len(&self) -> usize {
        self.vars.len()
    }

    /// Returns `true` when there are no variables.
    pub fn is_empty(&self) -> bool {
        self.vars.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_entries_skip_empty_components() {
        let mut environment = Environment::new();
        environment.set("PATH", "/usr/bin:/bin:");
        assert_eq!(
            environment.path_entries(),
            vec!["/usr/bin".parse().unwrap(), "/bin".parse().unwrap()]
        );
    }

    #[test]
    fn set_path_round_trips() {
        let mut environment = Environment::new();
        let entries: Vec<VirtualPath> = ["/usr/bin", "/bin"]
            .into_iter()
            .map(|path| path.parse().unwrap())
            .collect();
        environment.set_path(&entries);
        assert_eq!(environment.path_entries(), entries);
    }

    #[test]
    fn iteration_is_sorted() {
        let mut environment = Environment::new();
        environment.set("b", "2");
        environment.set("a", "1");
        let keys: Vec<&str> = environment.iter().map(|(key, _)| key).collect();
        assert_eq!(keys, ["a", "b"]);
    }
}
