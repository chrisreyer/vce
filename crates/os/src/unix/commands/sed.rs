//! The `sed` command: stream editing of text files.
//!
//! The common forms real administrators use for configuration hardening:
//! `sed -i 's/old/new/' FILE`, `sed -i 's/old/new/g' FILE`,
//! `sed -i '/pattern/d' FILE` (line deletion), and inspection forms like
//! `sed -n '1p' FILE` or `sed -n '/^Key/p' FILE`. Commands compose with
//! `;` (`sed -i '/^#/d;/^$/d' FILE`), and each command may carry an
//! address: a line number, `$` for the last line, or `/pattern/`.
//! Reading without `-i` writes the transformed stream; `-n` suppresses
//! the default echo so only `p` prints.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The `sed` command.
pub struct Sed;

impl Command for Sed {
    fn name(&self) -> &'static str {
        "sed"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let args: Vec<String> = context.argv.iter().skip(1).cloned().collect();
        let mut in_place = false;
        let mut quiet = false;
        let mut expressions: Vec<String> = Vec::new();
        let mut targets: Vec<String> = Vec::new();
        let mut index = 0;
        while index < args.len() {
            match args[index].as_str() {
                "-i" | "--in-place" => in_place = true,
                "-n" | "--quiet" | "--silent" => quiet = true,
                "-E" | "-r" => {}
                "-e" => {
                    index += 1;
                    if let Some(expression) = args.get(index) {
                        expressions.push(expression.clone());
                    }
                }
                other if other.starts_with('-') => {
                    let _ = context
                        .stderr
                        .write(format!("sed: invalid option -- '{other}'\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                }
                other if expressions.is_empty() => expressions.push(other.to_owned()),
                other => targets.push(other.to_owned()),
            }
            index += 1;
        }
        if expressions.is_empty() || targets.is_empty() {
            let _ = context
                .stderr
                .write(b"sed: usage: sed [-n] [-i] [-e 'script'...] 'script' [FILE...]\n");
            return Ok(ExitStatus::FAILURE);
        }
        // One script, possibly several `-e` chunks or `;`-joined commands.
        let script = match parse_script(&expressions.join(";")) {
            Some(script) => script,
            None => {
                let _ = context
                    .stderr
                    .write(b"sed: -e expression #1: unknown command\n");
                return Ok(ExitStatus::FAILURE);
            }
        };
        for target in &targets {
            self.run_on_file(context, &script, quiet, in_place, target)?;
        }
        Ok(ExitStatus::SUCCESS)
    }
}

impl Sed {
    /// Applies the script to one file's text.
    fn run_on_file(
        &self,
        context: &mut CommandContext<'_, '_, '_, '_>,
        script: &[ScriptItem],
        quiet: bool,
        in_place: bool,
        target: &str,
    ) -> Result<(), OsError> {
        let path = context.resolve_path(target)?;
        let object = context
            .os
            .engine()
            .lookup(Some(context.credentials.actor()), &path)?;
        let Some(content) = context
            .os
            .engine()
            .read(Some(context.credentials.actor()), object)?
        else {
            return Ok(());
        };
        let text = String::from_utf8_lossy(&content);
        let ended_with_newline = text.ends_with('\n');
        let total = text.lines().count();
        // Each input line becomes zero or more output lines: `d` drops it,
        // `p` adds copies, and unless `-n` the transformed line follows.
        let mut output: Vec<String> = Vec::new();
        for (offset, line) in text.lines().enumerate() {
            let line_number = offset + 1;
            let mut work = line.to_owned();
            let mut deleted = false;
            for item in script {
                if !item.address.matches(line_number, total, &work) {
                    continue;
                }
                match &item.command {
                    SedCommand::Delete => {
                        deleted = true;
                        break;
                    }
                    SedCommand::Print => output.push(work.clone()),
                    SedCommand::Substitute {
                        pattern,
                        replacement,
                        global,
                    } => {
                        work = substitute_in_line(&work, pattern, replacement, *global);
                    }
                }
            }
            if !deleted && !quiet {
                output.push(work);
            }
        }
        let joined = output.join("\n");
        let result = if ended_with_newline && !joined.is_empty() {
            format!("{joined}\n")
        } else {
            joined
        };
        if in_place {
            context.os.engine().write(
                Some(context.credentials.actor()),
                object,
                result.into_bytes(),
            )?;
        } else {
            let _ = context.stdout.write(result.as_bytes());
            if !result.is_empty() && !result.ends_with('\n') {
                let _ = context.stdout.write(b"\n");
            }
        }
        Ok(())
    }
}

/// One script entry: an optional address plus the command it gates.
struct ScriptItem {
    address: Address,
    command: SedCommand,
}

/// A command's address: which lines it applies to.
enum Address {
    /// Applies to every line.
    Every,
    /// A specific 1-based line number.
    Line(usize),
    /// The last line.
    Last,
    /// Lines matching a basic pattern.
    Pattern(String),
}

impl Address {
    fn matches(&self, line_number: usize, total: usize, line: &str) -> bool {
        match self {
            Address::Every => true,
            Address::Line(number) => *number == line_number,
            Address::Last => line_number == total,
            Address::Pattern(pattern) => find_match(line, pattern).is_some(),
        }
    }
}

/// A parsed `sed` command.
#[derive(Debug, PartialEq, Eq)]
enum SedCommand {
    /// `s/pattern/replacement/[g]`.
    Substitute {
        /// The search pattern.
        pattern: String,
        /// The replacement text.
        replacement: String,
        /// Whether the `g` flag replaces every occurrence.
        global: bool,
    },
    /// `d`: delete the line.
    Delete,
    /// `p`: print a copy of the line.
    Print,
}

/// The pattern with its anchors removed: the literal body being matched.
fn pattern_body(pattern: &str) -> &str {
    let body = pattern.strip_prefix('^').unwrap_or(pattern);
    if !body.is_empty() && pattern.ends_with('$') {
        body.strip_suffix('$').unwrap_or(body)
    } else {
        body
    }
}

/// Locates the first match of a basic-regex pattern in one line, returning
/// the byte offset and matched span.
///
/// Supported syntax is the honest core of real `sed` basic expressions:
/// literal text with the two anchors (`^` at the start of the pattern, `$`
/// at the end). Other metacharacters are literal. This keeps the common
/// hardening forms (`s/^Key value/Key other/`, `/^entry$/d`) real without
/// embedding a regex engine.
fn find_match(line: &str, pattern: &str) -> Option<(usize, usize)> {
    let anchored_start = pattern.starts_with('^');
    let anchored_end = pattern.len() > 1 && pattern.ends_with('$');
    let body = pattern_body(pattern);
    if body.is_empty() {
        // `^$` matches an empty line; an empty body otherwise matches the
        // empty string at the search position.
        return (!anchored_start || !anchored_end || line.is_empty()).then_some((0, 0));
    }
    let mut candidates: Box<dyn Iterator<Item = usize>> = if anchored_start {
        if line.starts_with(body) {
            Box::new(std::iter::once(0))
        } else {
            Box::new(std::iter::empty())
        }
    } else {
        Box::new(
            line.match_indices(body)
                .map(|(offset, _)| offset)
                .collect::<Vec<_>>()
                .into_iter(),
        )
    };
    candidates
        .find(|offset| !anchored_end || offset + body.len() == line.len())
        .map(|offset| (offset, offset + body.len()))
}

/// Applies one substitution command to a single line.
fn substitute_in_line(line: &str, pattern: &str, replacement: &str, global: bool) -> String {
    // A start-anchored pattern can match at most once per line, even with
    // the `g` flag; without `g`, only the first occurrence replaces.
    let max_matches = if global && !pattern.starts_with('^') {
        usize::MAX
    } else {
        1
    };
    let mut result = String::new();
    let mut rest = line;
    for _ in 0..max_matches {
        let Some((start, end)) = find_match(rest, pattern) else {
            break;
        };
        if end == start {
            // An empty-body match would loop forever; stop scanning.
            break;
        }
        result.push_str(&rest[..start]);
        // The real sed expands `&` to the matched text.
        result.push_str(&replacement.replace('&', &rest[start..end]));
        rest = &rest[end..];
    }
    result.push_str(rest);
    result
}

/// Parses a whole script: commands separated by `;`, each with an optional
/// address (`12`, `$`, `/pattern/`). Parsing is sequential so delimiters
/// may contain `;` (like `s/a;b/c/`).
fn parse_script(script: &str) -> Option<Vec<ScriptItem>> {
    let mut items = Vec::new();
    let mut rest = script.trim();
    while !rest.is_empty() {
        let (address, after_address) = parse_address(rest)?;
        let (command, after_command) = parse_one_command(after_address)?;
        items.push(ScriptItem { address, command });
        rest = after_command.trim();
        rest = rest.strip_prefix(';').unwrap_or(rest).trim();
    }
    if items.is_empty() {
        return None;
    }
    Some(items)
}

/// Parses one optional address prefix.
fn parse_address(text: &str) -> Option<(Address, &str)> {
    let first = text.chars().next()?;
    if first.is_ascii_digit() {
        let digits: String = text.chars().take_while(|ch| ch.is_ascii_digit()).collect();
        let rest = &text[digits.len()..];
        return digits
            .parse::<usize>()
            .ok()
            .map(|number| (Address::Line(number), rest));
    }
    if first == '$' {
        return Some((Address::Last, &text[1..]));
    }
    if matches!(first, '/' | '|' | '#') {
        let body_end = text[1..].find(first)?;
        return Some((
            Address::Pattern(text[1..1 + body_end].to_owned()),
            &text[1 + body_end + 1..],
        ));
    }
    Some((Address::Every, text))
}

/// Parses exactly one command at the start of `text`.
fn parse_one_command(text: &str) -> Option<(SedCommand, &str)> {
    if let Some(rest) = text.strip_prefix('s') {
        let delimiter = rest.chars().next()?;
        if !matches!(delimiter, '/' | '|' | '#') {
            return None;
        }
        let body = &rest[delimiter.len_utf8()..];
        // Pattern, then the closing delimiter, then flags up to `;` or end.
        let pattern_end = body.find(delimiter)?;
        let pattern = &body[..pattern_end];
        let after_pattern = &body[pattern_end + delimiter.len_utf8()..];
        let replacement_end = after_pattern.find(delimiter)?;
        let replacement = &after_pattern[..replacement_end];
        let flags_and_rest = &after_pattern[replacement_end + delimiter.len_utf8()..];
        let flags_end = flags_and_rest.find(';').unwrap_or(flags_and_rest.len());
        let flags = &flags_and_rest[..flags_end];
        if !flags.chars().all(|flag| flag == 'g') {
            return None;
        }
        return Some((
            SedCommand::Substitute {
                pattern: pattern.to_owned(),
                replacement: replacement.to_owned(),
                global: flags.contains('g'),
            },
            &flags_and_rest[flags_end..],
        ));
    }
    let first = text.chars().next()?;
    match first {
        'd' => Some((SedCommand::Delete, &text[1..])),
        'p' => Some((SedCommand::Print, &text[1..])),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{Address, SedCommand, find_match, parse_script, substitute_in_line};

    fn script(text: &str) -> Vec<(Address, SedCommand)> {
        parse_script(text)
            .expect("script parses")
            .into_iter()
            .map(|item| (item.address, item.command))
            .collect()
    }

    #[test]
    fn parses_substitutions() {
        assert!(matches!(
            script("s/old/new/").as_slice(),
            [(_, SedCommand::Substitute { global: false, .. })]
        ));
        assert!(matches!(
            script("s/old/new/g").as_slice(),
            [(_, SedCommand::Substitute { global: true, .. })]
        ));
        assert!(matches!(
            script("s|old|new|g").as_slice(),
            [(_, SedCommand::Substitute { global: true, .. })]
        ));
        assert!(parse_script("old").is_none());
        assert!(parse_script("s/old/new/x").is_none());
    }

    #[test]
    fn parses_delete_print_and_addresses() {
        assert!(matches!(
            script("/pattern/d").as_slice(),
            [(Address::Pattern(pattern), SedCommand::Delete)] if pattern == "pattern"
        ));
        assert!(matches!(
            script("$d").as_slice(),
            [(Address::Last, SedCommand::Delete)]
        ));
        assert!(matches!(
            script("3p").as_slice(),
            [(Address::Line(3), SedCommand::Print)]
        ));
        assert!(matches!(
            script("2s/yes/no/").as_slice(),
            [(Address::Line(2), SedCommand::Substitute { .. })]
        ));
        assert!(matches!(
            script("p").as_slice(),
            [(Address::Every, SedCommand::Print)]
        ));
    }

    #[test]
    fn scripts_compose_with_semicolons() {
        let parsed = script("/^#/d;/^$/d;s/yes/no/");
        assert_eq!(parsed.len(), 3);
        // A `;` inside the s body does not split the command.
        let parsed = script("s/a;b/c/");
        assert!(matches!(
            parsed.as_slice(),
            [(_, SedCommand::Substitute { pattern, replacement, .. })]
                if pattern == "a;b" && replacement == "c"
        ));
    }

    #[test]
    fn start_anchor_matches_only_the_line_start() {
        let line = "PermitRootLogin yes";
        assert_eq!(find_match(line, "^PermitRootLogin yes"), Some((0, 19)));
        assert_eq!(find_match(line, "^PermitRootLogin no"), None);
        // Without the anchor the text is found mid-line.
        assert_eq!(
            find_match("x PermitRootLogin yes", "PermitRootLogin"),
            Some((2, 17))
        );
    }

    #[test]
    fn end_anchor_matches_only_the_line_end() {
        assert_eq!(find_match("value 90", "90$"), Some((6, 8)));
        assert_eq!(find_match("value 900", "90$"), None);
    }

    #[test]
    fn anchored_substitution_rewrites_the_line() {
        let out = substitute_in_line(
            "PASS_MAX_DAYS\t99999",
            "^PASS_MAX_DAYS\\t99999",
            "PASS_MAX_DAYS 90",
            false,
        );
        // `\t` in a pattern is not an escape here (honest subset): the
        // literal backslash does not match, so the line is unchanged.
        assert_eq!(out, "PASS_MAX_DAYS\t99999");

        let out = substitute_in_line(
            "PermitRootLogin yes",
            "^PermitRootLogin yes$",
            "PermitRootLogin no",
            false,
        );
        assert_eq!(out, "PermitRootLogin no");
    }

    #[test]
    fn ampersand_expands_to_the_match() {
        assert_eq!(substitute_in_line("a b", "b", "[&]", false), "a [b]");
    }

    #[test]
    fn global_replaces_every_occurrence_but_start_anchor_matches_once() {
        assert_eq!(substitute_in_line("abab", "a", "x", true), "xbxb");
        assert_eq!(substitute_in_line("aaa", "^a", "x", true), "xaa");
    }
}
