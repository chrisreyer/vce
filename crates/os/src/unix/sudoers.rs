//! The sudo policy: `/etc/sudoers` and the files it includes, read on every
//! `sudo` as the real plugin reads them. The file is the state: an edit
//! takes effect on the next `sudo`.
//!
//! ponytail: user specifications only (`who host = (runas) [TAG:] cmds`);
//! `Defaults` lines and aliases are accepted and ignored. Add alias
//! expansion when a scenario needs `User_Alias` or `Cmnd_Alias`.

use crate::unix::unix_os::UnixOs;

/// One user specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// The user (`name`), group (`%name`), or `ALL` the rule applies to.
    pub who: String,
    /// The run-as list as written, without parentheses (`ALL:ALL`).
    pub runas: String,
    /// Whether `NOPASSWD:` applies.
    pub nopasswd: bool,
    /// The permitted commands (`ALL`, or full paths with optional args).
    pub commands: Vec<String>,
}

impl Rule {
    /// Whether the rule applies to a user with these group names.
    pub fn applies_to(&self, user: &str, groups: &[String]) -> bool {
        match self.who.strip_prefix('%') {
            Some(group) => groups.iter().any(|name| name == group),
            None => self.who == "ALL" || self.who == user,
        }
    }

    /// Whether the rule permits running `path` with `args`.
    pub fn permits(&self, path: &str, args: &[String]) -> bool {
        self.commands.iter().any(|command| {
            let mut words = command.split_whitespace();
            match words.next() {
                Some("ALL") => true,
                Some(allowed) if allowed == path => {
                    let allowed_args: Vec<&str> = words.collect();
                    // A bare path permits any arguments; `""` permits none.
                    allowed_args.is_empty()
                        || allowed_args == [r#""""#] && args.is_empty()
                        || allowed_args
                            .iter()
                            .copied()
                            .eq(args.iter().map(String::as_str))
                }
                _ => false,
            }
        })
    }

    /// The `sudo -l` line: `(ALL : ALL) NOPASSWD: ALL`.
    pub fn listing(&self) -> String {
        let runas = self.runas.replace(':', " : ");
        let tag = if self.nopasswd { "NOPASSWD: " } else { "" };
        format!("({runas}) {tag}{}", self.commands.join(", "))
    }
}

/// A parse failure, as `visudo` reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyntaxError {
    /// The file.
    pub file: String,
    /// The 1-based line.
    pub line: usize,
}

/// The global `Defaults` settings, as `sudo -l` prints them: quotes
/// dropped, `:` escaped, `+=` closed up.
pub fn defaults(os: &UnixOs) -> Vec<String> {
    let mut settings = Vec::new();
    for (_, line) in logical_lines(&text_of(os, "/etc/sudoers").unwrap_or_default()) {
        let line = line.trim();
        let Some(rest) = line
            .strip_prefix("Defaults")
            .filter(|rest| rest.starts_with(char::is_whitespace))
        else {
            continue;
        };
        let mut current = String::new();
        let mut quoted = false;
        for character in rest.trim().chars() {
            match character {
                '"' => quoted = !quoted,
                ',' if !quoted => settings.push(std::mem::take(&mut current)),
                ':' => current.push_str("\\:"),
                ' ' | '\t' if !quoted => {}
                other => current.push(other),
            }
        }
        settings.push(current);
    }
    settings.retain(|setting| !setting.is_empty());
    settings
}

/// Reads the policy from `/etc/sudoers` (macOS: the same path) and its
/// includes. Unreadable included files are skipped, as sudo warns and goes
/// on.
pub fn read(os: &UnixOs) -> Result<Vec<Rule>, SyntaxError> {
    let mut rules = Vec::new();
    load(os, "/etc/sudoers", &mut rules, 0)?;
    Ok(rules)
}

fn text_of(os: &UnixOs, path: &str) -> Option<String> {
    let root = Some(crate::unix::user::UserId::ROOT.actor_id());
    let engine = os.engine();
    let object = engine.lookup(root, &path.parse().ok()?).ok()?;
    let bytes = engine.read(root, object).ok()??;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn load(os: &UnixOs, path: &str, rules: &mut Vec<Rule>, depth: usize) -> Result<(), SyntaxError> {
    let Some(text) = text_of(os, path) else {
        return Ok(());
    };
    for (number, line) in logical_lines(&text) {
        let trimmed = line.trim();
        // `#include` and `@include` are directives; other `#` lines are
        // comments.
        let directive = trimmed
            .strip_prefix('@')
            .or_else(|| trimmed.strip_prefix('#'));
        if let Some(directive) = directive
            && let Some((keyword, target)) = directive.split_once(char::is_whitespace)
            && matches!(keyword, "include" | "includedir")
        {
            if depth < 8 {
                let target = target.trim().replace("/private/etc", "/etc");
                if keyword == "include" {
                    load(os, &target, rules, depth + 1)?;
                } else {
                    for file in included_files(os, &target) {
                        load(os, &file, rules, depth + 1)?;
                    }
                }
            }
            continue;
        }
        match parse_line(trimmed) {
            Ok(Some(rule)) => rules.push(rule),
            Ok(None) => {}
            Err(()) => {
                return Err(SyntaxError {
                    file: path.to_owned(),
                    line: number,
                });
            }
        }
    }
    Ok(())
}

/// The files `@includedir` reads: names without a `.` or trailing `~`, in
/// lexical order.
fn included_files(os: &UnixOs, directory: &str) -> Vec<String> {
    let root = Some(crate::unix::user::UserId::ROOT.actor_id());
    let engine = os.engine();
    let Some(object) = directory
        .parse()
        .ok()
        .and_then(|path| engine.lookup(root, &path).ok())
    else {
        return Vec::new();
    };
    let mut names: Vec<String> = engine
        .list(root, object)
        .unwrap_or_default()
        .into_iter()
        .map(|(name, _)| name.as_str().to_owned())
        .filter(|name| !name.contains('.') && !name.ends_with('~'))
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|name| format!("{directory}/{name}"))
        .collect()
}

/// Lines with `\` continuations joined, numbered by their first line.
fn logical_lines(text: &str) -> Vec<(usize, String)> {
    let mut lines = Vec::new();
    let mut pending: Option<(usize, String)> = None;
    for (index, line) in text.lines().enumerate() {
        let (number, mut joined) = pending.take().unwrap_or((index + 1, String::new()));
        match line.strip_suffix('\\') {
            Some(start) => {
                joined.push_str(start);
                pending = Some((number, joined));
            }
            None => {
                joined.push_str(line);
                lines.push((number, joined));
            }
        }
    }
    lines.extend(pending);
    lines
}

/// Parses one line: `Ok(None)` for blanks, comments, `Defaults`, and
/// aliases; `Err` for anything that is not a valid specification.
fn parse_line(line: &str) -> Result<Option<Rule>, ()> {
    let line = match line.find('#') {
        // `#` starts a comment unless it begins a `#uid`.
        Some(index) if index == 0 || line[..index].ends_with(char::is_whitespace) => &line[..index],
        _ => line,
    }
    .trim();
    if line.is_empty() {
        return Ok(None);
    }
    let first = line.split_whitespace().next().unwrap_or_default();
    if first.starts_with("Defaults") || first.ends_with("_Alias") {
        return Ok(None);
    }
    let (who, rest) = line.split_once(char::is_whitespace).ok_or(())?;
    let (hosts, spec) = rest.split_once('=').ok_or(())?;
    if hosts.trim().is_empty() {
        return Err(());
    }
    let mut spec = spec.trim();
    let mut runas = "root".to_owned();
    if let Some(open) = spec.strip_prefix('(') {
        let (inside, after) = open.split_once(')').ok_or(())?;
        runas = inside.split_whitespace().collect::<Vec<_>>().join("");
        spec = after.trim_start();
    }
    let mut nopasswd = false;
    while let Some((tag, after)) = spec.split_once(':') {
        let tag = tag.trim();
        if tag.is_empty() || !tag.chars().all(|c| c.is_ascii_uppercase() || c == '_') {
            break;
        }
        match tag {
            "NOPASSWD" => nopasswd = true,
            "PASSWD" => nopasswd = false,
            _ => {}
        }
        spec = after.trim_start();
    }
    let commands: Vec<String> = spec
        .split(',')
        .map(|command| command.trim().to_owned())
        .filter(|command| !command.is_empty())
        .collect();
    let valid = !commands.is_empty()
        && commands.iter().all(|command| {
            command == "ALL" || command.starts_with('/') || command.starts_with('!')
        });
    if !valid {
        return Err(());
    }
    Ok(Some(Rule {
        who: who.to_owned(),
        runas,
        nopasswd,
        commands,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specifications_parse_like_sudo() {
        let rule = parse_line("%sudo\tALL=(ALL:ALL) ALL").unwrap().unwrap();
        assert_eq!(rule.listing(), "(ALL : ALL) ALL");
        assert!(rule.applies_to("jordan", &["sudo".to_owned()]));
        let rule = parse_line("backup ALL = (root) NOPASSWD: /usr/bin/rsync, /bin/tar")
            .unwrap()
            .unwrap();
        assert!(rule.nopasswd);
        assert!(rule.permits("/bin/tar", &["-c".to_owned()]));
        assert!(!rule.permits("/bin/sh", &[]));
        assert_eq!(parse_line("Defaults\tenv_reset"), Ok(None));
        assert_eq!(parse_line("# comment"), Ok(None));
        assert_eq!(parse_line("jordan ALL"), Err(()));
    }
}
