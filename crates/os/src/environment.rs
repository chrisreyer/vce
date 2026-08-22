//! The process environment and PATH.
//!
//! The environment is OS-owned state (spec §15). It is a deterministic,
//! sorted map of variables; PATH is a dedicated view over it.

use std::collections::BTreeMap;

use engine::VirtualPath;

/// The environment variable holding the executable search path.
pub const PATH_KEY: &str = "PATH";

/// The delimiters between PATH entries (`:` for Unix, `;` for Windows).
const PATH_DELIMITERS: &[char] = &[':', ';'];

/// A set of environment variables.
///
/// Variables are stored sorted by key so that iteration order is
/// deterministic (a property the Shell and commands can rely on). This is a
/// deliberate choice over insertion order: two sessions that set the same
/// variables in different orders still iterate identically.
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
    ///
    /// Both `:` (Unix) and `;` (Windows) are accepted as delimiters. A
    /// Windows drive prefix like `C:/` is not split.
    pub fn path_entries(&self) -> Vec<VirtualPath> {
        self.vars
            .get(PATH_KEY)
            .into_iter()
            .flat_map(|value| {
                let mut entries = Vec::new();
                let mut current = String::new();
                let mut chars = value.chars().peekable();
                while let Some(ch) = chars.next() {
                    if PATH_DELIMITERS.contains(&ch) {
                        // Don't split `C:/` drive prefix.
                        if ch == ':'
                            && current.len() == 1
                            && current
                                .chars()
                                .next()
                                .is_some_and(|c| c.is_ascii_alphabetic())
                            && chars
                                .peek()
                                .is_some_and(|next| *next == '/' || *next == '\\')
                        {
                            current.push(ch);
                            continue;
                        }
                        if !current.is_empty() {
                            entries.push(current.clone());
                            current.clear();
                        }
                    } else {
                        current.push(ch);
                    }
                }
                if !current.is_empty() {
                    entries.push(current);
                }
                entries
            })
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
            .join(&PATH_DELIMITERS[0].to_string());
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
