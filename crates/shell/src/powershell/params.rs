//! Cmdlet parameter binding, the one place PowerShell argument rules live.
//!
//! As PowerShell binds them: `-Name value` pairs (case-insensitive, any
//! unambiguous prefix, `-Name:value` too), switches, and positional
//! arguments, which fill the unbound parameters in declaration order. An
//! array parameter (declared with a trailing `*`) takes every following
//! value: `-Value 'a','b'` arrives as two words.

use std::collections::BTreeMap;

/// Marks a quoted word that starts with `-`: PowerShell reads `'-x'` as a
/// value, never a parameter name, and words are plain strings by the time
/// cmdlets see them. The binder honors and removes the mark.
const QUOTED: char = '\u{1}';

/// Marks a quoted word when it could be mistaken for a parameter.
pub(crate) fn mark_quoted(word: String) -> String {
    if word.starts_with('-') {
        format!("{QUOTED}{word}")
    } else {
        word
    }
}

/// The words without quoting marks, for commands that are not cmdlets.
pub(crate) fn unmarked(argv: &[String]) -> Vec<String> {
    argv.iter()
        .map(|word| word.strip_prefix(QUOTED).unwrap_or(word).to_owned())
        .collect()
}

/// The bound arguments of one cmdlet invocation.
#[derive(Debug, Default)]
pub(crate) struct Bound {
    named: BTreeMap<&'static str, Vec<String>>,
    switches: Vec<&'static str>,
}

impl Bound {
    /// A parameter's (first) value.
    pub(crate) fn value(&self, name: &str) -> Option<String> {
        self.named
            .get(name)
            .and_then(|values| values.first().cloned())
    }

    /// An array parameter's values.
    pub(crate) fn values(&self, name: &str) -> Vec<String> {
        self.named.get(name).cloned().unwrap_or_default()
    }

    /// Whether a switch was given.
    pub(crate) fn switch(&self, name: &str) -> bool {
        self.switches.contains(&name)
    }
}

/// PowerShell's error for an argument no parameter accepts.
pub(crate) fn binding_error(cmdlet: &str, argument: &str) -> String {
    let category = cmdlet.replace('-', "");
    match argument.strip_prefix('-') {
        Some(name) => format!(
            "{cmdlet} : A parameter cannot be found that matches parameter name '{name}'.\n    + CategoryInfo          : InvalidArgument: (:) [{cmdlet}], ParameterBindingException\n    + FullyQualifiedErrorId : NamedParameterNotFound,Microsoft.PowerShell.Commands.{category}Command\n"
        ),
        None => format!(
            "{cmdlet} : A positional parameter cannot be found that accepts argument '{argument}'.\n    + CategoryInfo          : InvalidArgument: (:) [{cmdlet}], ParameterBindingException\n    + FullyQualifiedErrorId : PositionalParameterNotFound,Microsoft.PowerShell.Commands.{category}Command\n"
        ),
    }
}

/// Binds `argv` (with `argv[0]` the cmdlet) to `parameters` (in positional
/// order; `Name*` marks an array) and `switches`. `Err` carries the
/// argument no parameter accepts.
pub(crate) fn bind(
    argv: &[String],
    parameters: &[&'static str],
    switches: &[&'static str],
) -> Result<Bound, String> {
    let names: Vec<(&'static str, bool)> = parameters
        .iter()
        .map(|name| match name.strip_suffix('*') {
            Some(base) => (base, true),
            None => (*name, false),
        })
        .collect();
    let lookup = |wanted: &str, candidates: &[&'static str]| -> Option<&'static str> {
        let lower = wanted.to_ascii_lowercase();
        if let Some(exact) = candidates
            .iter()
            .find(|name| name.eq_ignore_ascii_case(wanted))
        {
            return Some(exact);
        }
        let mut prefixed = candidates
            .iter()
            .filter(|name| name.to_ascii_lowercase().starts_with(&lower));
        let first = prefixed.next().copied();
        first.filter(|_| prefixed.next().is_none())
    };
    let parameter_names: Vec<&'static str> = names.iter().map(|(name, _)| *name).collect();
    let is_array = |name: &str| {
        names
            .iter()
            .any(|(candidate, array)| *candidate == name && *array)
    };

    let mut bound = Bound::default();
    let mut positional = Vec::new();
    let mut index = 1;
    while index < argv.len() {
        let argument = &argv[index];
        index += 1;
        if let Some(value) = argument.strip_prefix(QUOTED) {
            positional.push(value.to_owned());
            continue;
        }
        let Some(spelled) = argument
            .strip_prefix('-')
            .filter(|rest| rest.starts_with(|c: char| c.is_ascii_alphabetic()))
        else {
            positional.push(argument.clone());
            continue;
        };
        let (spelled, inline) = match spelled.split_once(':') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (spelled, None),
        };
        if let Some(switch) = lookup(spelled, switches) {
            // `-Force:$false` turns a switch off.
            if !inline.is_some_and(|value| value.eq_ignore_ascii_case("$false")) {
                bound.switches.push(switch);
            }
            continue;
        }
        let Some(parameter) = lookup(spelled, &parameter_names) else {
            return Err(argument.clone());
        };
        let values = bound.named.entry(parameter).or_default();
        if let Some(value) = inline {
            values.push(value);
        } else if is_array(parameter) {
            while index < argv.len()
                && (!argv[index].starts_with('-') || argv[index].starts_with(QUOTED))
            {
                values.push(
                    argv[index]
                        .strip_prefix(QUOTED)
                        .unwrap_or(&argv[index])
                        .to_owned(),
                );
                index += 1;
            }
        } else if let Some(value) = argv.get(index) {
            values.push(value.strip_prefix(QUOTED).unwrap_or(value).to_owned());
            index += 1;
        }
    }
    let unbound: Vec<&'static str> = parameter_names
        .iter()
        .copied()
        .filter(|name| !bound.named.contains_key(name))
        .collect();
    let mut free = unbound.into_iter();
    let mut positional = positional.into_iter().peekable();
    while positional.peek().is_some() {
        let Some(parameter) = free.next() else {
            return Err(positional.next().expect("peeked"));
        };
        let values = bound.named.entry(parameter).or_default();
        if is_array(parameter) {
            values.extend(positional.by_ref());
        } else {
            values.extend(positional.next());
        }
    }
    Ok(bound)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    #[test]
    fn binds_like_powershell() {
        let bound = bind(
            &argv(&["Set-Content", "C:\\a.txt", "one", "two"]),
            &["Path", "Value*"],
            &["Force"],
        )
        .unwrap();
        assert_eq!(bound.value("Path").as_deref(), Some("C:\\a.txt"));
        assert_eq!(bound.values("Value"), ["one", "two"]);
        let bound = bind(
            &argv(&["New-Item", "-it", "Directory", "-pa", "x", "-fo"]),
            &["Path", "ItemType"],
            &["Force"],
        )
        .unwrap();
        assert_eq!(bound.value("ItemType").as_deref(), Some("Directory"));
        assert!(bound.switch("Force"));
        assert_eq!(
            bind(&argv(&["Get-Item", "-Bogus", "x"]), &["Path"], &[]).unwrap_err(),
            "-Bogus"
        );
        assert_eq!(
            bind(&argv(&["Get-Item", "a", "b"]), &["Path"], &[]).unwrap_err(),
            "b"
        );
    }
}
