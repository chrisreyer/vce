//! POSIX regular expressions for the text tools (`grep`, `sed`).
//!
//! Real Unix tools speak two dialects: basic (BRE, the default) where
//! `\( \) \{ \} \| \+ \?` are operators and the bare characters are
//! literal, and extended (ERE, `-E`) where the bare characters are the
//! operators. Both are translated into one Rust `regex` program, so every
//! tool matches identically. GNU extensions real administrators rely on
//! (`\+`, `\?`, `\|`, `\<`, `\>`, `\w`, `\s`, `\t`) are honored.
//! Back-references inside a pattern (`\(a\)\1`) are not supported and
//! report an invalid expression rather than matching wrongly.

use regex::Regex;

/// Which POSIX dialect a pattern is written in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    /// Basic regular expressions (`grep`, `sed`).
    Basic,
    /// Extended regular expressions (`grep -E`, `sed -E`).
    Extended,
    /// A fixed string (`grep -F`).
    Fixed,
}

/// Compiles a POSIX pattern.
pub fn compile(pattern: &str, dialect: Dialect, ignore_case: bool) -> Result<Regex, String> {
    let translated = match dialect {
        Dialect::Fixed => regex::escape(pattern),
        Dialect::Basic | Dialect::Extended => translate(pattern, dialect)?,
    };
    let source = if ignore_case {
        format!("(?i){translated}")
    } else {
        translated
    };
    Regex::new(&source).map_err(|_| "Invalid regular expression".to_owned())
}

fn translate(pattern: &str, dialect: Dialect) -> Result<String, String> {
    let extended = dialect == Dialect::Extended;
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut index = 0;
    // Whether the previous token can take a repetition operator; a leading
    // `*` (or one after `(`, `|`, `^`) is a literal star in POSIX.
    let mut can_repeat = false;
    while index < chars.len() {
        let ch = chars[index];
        index += 1;
        match ch {
            '\\' => {
                let Some(&next) = chars.get(index) else {
                    return Err("Trailing backslash".to_owned());
                };
                index += 1;
                can_repeat = true;
                match next {
                    '(' | ')' | '{' | '}' | '|' | '+' | '?' if !extended => {
                        out.push(next);
                        can_repeat = !matches!(next, '(' | '|');
                    }
                    '<' | '>' => {
                        out.push_str("\\b");
                        can_repeat = false;
                    }
                    'w' | 'W' | 's' | 'S' | 'b' | 'B' => {
                        out.push('\\');
                        out.push(next);
                    }
                    't' => out.push_str("\\t"),
                    'n' => out.push_str("\\n"),
                    '1'..='9' => return Err("Back-references are not supported".to_owned()),
                    other => out.push_str(&regex::escape(&other.to_string())),
                }
            }
            '[' => {
                index = bracket(&chars, index, &mut out)?;
                can_repeat = true;
            }
            '*' => {
                if can_repeat {
                    out.push('*');
                } else {
                    out.push_str("\\*");
                    can_repeat = true;
                }
            }
            '^' => {
                // Anchors only at the start of the pattern or a group in
                // BRE; ERE treats `^` as an anchor everywhere.
                if extended || out.is_empty() || out.ends_with('(') || out.ends_with('|') {
                    out.push('^');
                    can_repeat = false;
                } else {
                    out.push_str("\\^");
                    can_repeat = true;
                }
            }
            '$' => {
                let at_end = index == chars.len()
                    || (!extended && chars[index..].starts_with(&['\\', ')']))
                    || (!extended && chars[index..].starts_with(&['\\', '|']));
                if extended || at_end {
                    out.push('$');
                } else {
                    out.push_str("\\$");
                }
                can_repeat = !extended && !at_end;
            }
            '.' => {
                out.push('.');
                can_repeat = true;
            }
            '(' | ')' | '{' | '}' | '|' | '+' | '?' if extended => {
                if matches!(ch, '+' | '?' | '{') && !can_repeat {
                    out.push('\\');
                }
                out.push(ch);
                can_repeat = !matches!(ch, '(' | '|');
            }
            other => {
                out.push_str(&regex::escape(&other.to_string()));
                can_repeat = true;
            }
        }
    }
    Ok(out)
}

/// Copies one bracket expression starting after its `[`, returning the
/// index after its closing `]`. Backslash is literal inside POSIX brackets;
/// a leading `]` is a member; `[:class:]` names a character class.
fn bracket(chars: &[char], mut index: usize, out: &mut String) -> Result<usize, String> {
    out.push('[');
    if chars.get(index) == Some(&'^') {
        out.push('^');
        index += 1;
    }
    let mut first = true;
    loop {
        let Some(&ch) = chars.get(index) else {
            return Err("Unmatched [, [^, [:, [., or [=".to_owned());
        };
        index += 1;
        match ch {
            ']' if !first => {
                out.push(']');
                return Ok(index);
            }
            '[' if chars.get(index) == Some(&':') => {
                let rest: String = chars[index..].iter().collect();
                let Some(end) = rest.find(":]") else {
                    return Err("Unmatched [, [^, [:, [., or [=".to_owned());
                };
                out.push('[');
                out.push_str(&rest[..end + 2]);
                index += rest[..end + 2].chars().count();
            }
            '\\' | '[' | ']' | '&' | '~' => {
                out.push('\\');
                out.push(ch);
            }
            '-' => out.push('-'),
            other => out.push(other),
        }
        first = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_match(pattern: &str, dialect: Dialect, line: &str) -> bool {
        compile(pattern, dialect, false).unwrap().is_match(line)
    }

    #[test]
    fn basic_dialect_treats_bare_operators_as_literals() {
        assert!(is_match("a+b", Dialect::Basic, "a+b"));
        assert!(!is_match("a+b", Dialect::Basic, "aab"));
        assert!(is_match("a\\+b", Dialect::Basic, "aab"));
        assert!(is_match("\\(ab\\)\\{2\\}", Dialect::Basic, "abab"));
        assert!(is_match(
            "^PASS_MAX_DAYS.*",
            Dialect::Basic,
            "PASS_MAX_DAYS\t99999"
        ));
        assert!(is_match("*x", Dialect::Basic, "*x"));
        assert!(is_match("a|b", Dialect::Basic, "a|b"));
    }

    #[test]
    fn extended_dialect_has_operators() {
        assert!(is_match("^(yes|no)$", Dialect::Extended, "no"));
        assert!(is_match("[0-9]+", Dialect::Extended, "x42"));
        assert!(!is_match("^[0-9]+$", Dialect::Extended, "x42"));
    }

    #[test]
    fn brackets_and_classes() {
        assert!(is_match("[[:digit:]]", Dialect::Basic, "a1"));
        assert!(is_match("[]x]", Dialect::Basic, "]"));
        assert!(is_match("[\\]", Dialect::Basic, "\\"));
        assert!(is_match("^[^#]", Dialect::Basic, "Port 22"));
        assert!(!is_match("^[^#]", Dialect::Basic, "#Port 22"));
    }

    #[test]
    fn anchors_word_boundaries_and_fixed_strings() {
        assert!(is_match("\\<root\\>", Dialect::Basic, "the root user"));
        assert!(!is_match("\\<root\\>", Dialect::Basic, "rooted"));
        assert!(is_match("a$b", Dialect::Basic, "a$b"));
        assert!(is_match("a.b", Dialect::Fixed, "a.b"));
        assert!(!is_match("a.b", Dialect::Fixed, "axb"));
        assert!(
            compile("ROOT", Dialect::Basic, true)
                .unwrap()
                .is_match("root")
        );
    }
}
