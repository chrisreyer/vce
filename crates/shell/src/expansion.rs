//! Word expansion in the session (spec §24).
//!
//! Expansion runs inside [`ShellCore`], because parameter operators and
//! command substitution need the session: `$(...)` and backticks execute
//! the inner command through this shell and capture its output, and
//! `${VAR:=word}` mutates the session environment. Quoting semantics
//! (`'...'`, `"..."`, backslash, tilde) match the sh family.

use crate::core::ShellCore;

impl<'os> ShellCore<'os> {
    /// Expands a word with quoting semantics, discarding the glob marker.
    pub fn expand_word(&mut self, raw: &str) -> String {
        self.expand_word_with_glob(raw).0
    }

    /// Expands a word with quoting semantics, reporting whether it contains
    /// unquoted glob characters.
    pub fn expand_word_with_glob(&mut self, raw: &str) -> (String, bool) {
        let mut result = String::new();
        let mut glob = false;
        let mut index = 0;
        let mut at_start = true;
        let chars: Vec<char> = raw.chars().collect();
        while index < chars.len() {
            match chars[index] {
                '\'' => {
                    index += 1;
                    while index < chars.len() && chars[index] != '\'' {
                        result.push(chars[index]);
                        index += 1;
                    }
                    index += 1;
                }
                '"' => {
                    index += 1;
                    while index < chars.len() && chars[index] != '"' {
                        if chars[index] == '\\'
                            && index + 1 < chars.len()
                            && matches!(chars[index + 1], '$' | '`' | '"' | '\\')
                        {
                            result.push(chars[index + 1]);
                            index += 2;
                        } else if chars[index] == '$' {
                            if let Some((value, consumed)) = self.expand_parameter(&chars[index..])
                            {
                                result.push_str(&value);
                                index += consumed;
                            } else {
                                result.push(chars[index]);
                                index += 1;
                            }
                        } else if chars[index] == '`'
                            && let Some((value, consumed)) =
                                self.backtick_substitution(&chars, index)
                        {
                            result.push_str(&value);
                            index += consumed;
                        } else {
                            result.push(chars[index]);
                            index += 1;
                        }
                    }
                    index += 1;
                }
                '\\' if index + 1 < chars.len() => {
                    result.push(chars[index + 1]);
                    index += 2;
                }
                '~' if at_start && (index + 1 == chars.len() || chars[index + 1] == '/') => {
                    result.push_str(self.environment().get("HOME").unwrap_or("/"));
                    index += 1;
                }
                '$' => {
                    if let Some((value, consumed)) = self.expand_parameter(&chars[index..]) {
                        result.push_str(&value);
                        index += consumed;
                    } else {
                        result.push(chars[index]);
                        index += 1;
                    }
                }
                '`' => {
                    if let Some((value, consumed)) = self.backtick_substitution(&chars, index) {
                        result.push_str(&value);
                        index += consumed;
                    } else {
                        result.push(chars[index]);
                        index += 1;
                    }
                }
                '*' | '?' | '[' | ']' => {
                    glob = true;
                    result.push(chars[index]);
                    index += 1;
                }
                ch => {
                    result.push(ch);
                    index += 1;
                }
            }
            at_start = false;
        }
        (result, glob)
    }

    /// Expands `$VAR`, `${VAR}`, the parameter operators (`${VAR:-x}`,
    /// `:=`, `:?`, `:+`, `#`, `##`, `%`, `%%`, `${#VAR}`), and `$(...)`
    /// command substitution at the start of `chars`.
    ///
    /// Returns the value and the number of characters consumed, or `None`
    /// when `chars` does not start with a parameter reference.
    fn expand_parameter(&mut self, chars: &[char]) -> Option<(String, usize)> {
        if chars.first() != Some(&'$') {
            return None;
        }
        // `$(...)` command substitution.
        if chars.get(1) == Some(&'(') {
            return self.command_substitution(chars, 0);
        }
        if chars.get(1) == Some(&'{') {
            let close = chars.iter().position(|ch| *ch == '}')?;
            if close <= 2 {
                return None;
            }
            let body: String = chars[2..close].iter().collect();
            let consumed = close + 1;

            // `${#VAR}`: the length of the value.
            if let Some(name) = body.strip_prefix('#') {
                let length = self.environment().get(name).unwrap_or("").chars().count();
                return Some((length.to_string(), consumed));
            }

            // `${VAR:op word}` with `:-`, `:=`, `:?`, `:+`.
            {
                for operator in [":-", ":=", ":?", ":+"] {
                    if let Some((name, word)) = body.split_once(operator) {
                        let value = self.environment().get(name).unwrap_or("").to_owned();
                        let empty = value.is_empty();
                        let word = word.to_owned();
                        let result = match operator {
                            ":-" => {
                                if empty {
                                    word
                                } else {
                                    value
                                }
                            }
                            ":=" => {
                                if empty {
                                    self.environment_mut().set(name, word.clone());
                                    word
                                } else {
                                    value
                                }
                            }
                            ":?" => {
                                // Real shells print the message and abort;
                                // here the message substitutes into the
                                // word, keeping the failure visible.
                                if empty {
                                    format!("{name}: {word}")
                                } else {
                                    value
                                }
                            }
                            ":+" => {
                                if empty {
                                    String::new()
                                } else {
                                    word
                                }
                            }
                            _ => unreachable!(),
                        };
                        return Some((result, consumed));
                    }
                }
            }

            // `${VAR#pat}`, `${VAR##pat}`, `${VAR%pat}`, `${VAR%%pat}`.
            for operator in ["##", "#", "%%", "%"] {
                if let Some((name, pattern)) = body.split_once(operator) {
                    let value = self.environment().get(name).unwrap_or("").to_owned();
                    let stripped = strip_pattern(
                        &value,
                        pattern,
                        operator == "##" || operator == "%%",
                        operator == "%" || operator == "%%",
                    );
                    return Some((stripped, consumed));
                }
            }
            // `${1}`, `${10}`, … consult the positional frame first.
            let value = self
                .positional_value(&body)
                .unwrap_or_else(|| self.environment().get(&body).unwrap_or("").to_owned());
            return Some((value, consumed));
        }
        // Single-character special parameters like `$?` and `$$`; digits,
        // `0`, `#`, `@`, and `*` consult the positional frame first.
        if let Some(second) = chars.get(1)
            && matches!(second, '?' | '$' | '!' | '#' | '*' | '@' | '-' | '0'..='9')
        {
            if let Some(value) = self.positional_value(&second.to_string()) {
                return Some((value, 2));
            }
            let name = second.to_string();
            let value = self.environment().get(&name).unwrap_or("").to_owned();
            return Some((value, 2));
        }
        let start = 1;
        let mut end = start;
        while end < chars.len() && (chars[end].is_alphanumeric() || chars[end] == '_') {
            end += 1;
        }
        if end == start {
            return None;
        }
        let name: String = chars[start..end].iter().collect();
        let value = self.environment().get(&name).unwrap_or("").to_owned();
        Some((value, end))
    }

    /// `$(...)` command substitution: executes the inner command through
    /// this shell and returns its captured stdout.
    fn command_substitution(&mut self, chars: &[char], start: usize) -> Option<(String, usize)> {
        if chars.get(start) != Some(&'$') || chars.get(start + 1) != Some(&'(') {
            return None;
        }
        let mut depth = 0usize;
        let mut end = start + 2;
        while end < chars.len() {
            match chars[end] {
                '(' => depth += 1,
                ')' if depth == 0 => break,
                ')' => depth -= 1,
                _ => {}
            }
            end += 1;
        }
        if end >= chars.len() {
            return None;
        }
        let inner: String = chars[start + 2..end].iter().collect();
        let output = self.execute_captured(&inner);
        Some((output, end - start + 1))
    }

    /// Backtick command substitution: `` `command` ``.
    fn backtick_substitution(&mut self, chars: &[char], start: usize) -> Option<(String, usize)> {
        let mut end = start + 1;
        while end < chars.len() && chars[end] != '`' {
            end += 1;
        }
        if end >= chars.len() {
            return None;
        }
        let inner: String = chars[start + 1..end].iter().collect();
        let output = self.execute_captured(&inner);
        Some((output, end - start + 1))
    }

    /// Executes a command substitution and captures its stdout, with
    /// trailing newlines stripped like the real shells.
    fn execute_captured(&mut self, source: &str) -> String {
        let mut stdin = engine::BytesInput::new(Vec::new());
        let mut stdout = engine::BytesOutput::new();
        let mut stderr = engine::BytesOutput::new();
        let _ = self.execute(source, &mut stdin, &mut stdout, &mut stderr);
        let text = String::from_utf8_lossy(&stdout.into_bytes()).into_owned();
        text.trim_end_matches('\n').to_owned()
    }
}

/// Strips the shortest or longest prefix/suffix of `value` that matches a
/// glob pattern (`${VAR#pat}`, `${VAR##pat}`, `${VAR%pat}`, `${VAR%%pat}`).
fn strip_pattern(value: &str, pattern: &str, longest: bool, suffix: bool) -> String {
    let mut matches: Vec<usize> = Vec::new();
    let count = value.chars().count();
    for length in 0..=count {
        // The part being stripped: the prefix (first `length` chars) or
        // the suffix (last `length` chars) must match the pattern.
        let candidate: String = if suffix {
            value.chars().skip(count - length).collect()
        } else {
            value.chars().take(length).collect()
        };
        if glob_match(&candidate, pattern) {
            matches.push(length);
        }
    }
    let chosen = if longest {
        matches.last().copied().unwrap_or(0)
    } else {
        matches.first().copied().unwrap_or(0)
    };
    if suffix {
        value.chars().take(count - chosen).collect()
    } else {
        value.chars().skip(chosen).collect()
    }
}

/// Simple glob matching for `*`, `?`, and `[...]` character classes
/// (shared with the core's filesystem globbing).
///
/// Classes support single characters, inclusive ranges (`a-z`), and
/// negation with a leading `!` or `^` (`[!a-z]`). A `]` directly after the
/// opening `[` (or after the negation mark) is a literal member; an
/// unterminated `[` matches a literal `[`.
pub(crate) fn glob_match(text: &str, pattern: &str) -> bool {
    let text: Vec<char> = text.chars().collect();
    let pattern: Vec<char> = pattern.chars().collect();
    match_from(&text, 0, &pattern, 0)
}

/// A parsed `[...]` character class: its member ranges, whether it negates
/// (`[!a-z]`), and the index just past the closing `]`.
struct CharacterClass {
    /// Inclusive member ranges.
    members: Vec<(char, char)>,
    /// Whether the class negates its members.
    negate: bool,
    /// The pattern index just past the closing `]`.
    end: usize,
}

/// Matches `text[t..]` against `pattern[p..]`.
fn match_from(text: &[char], t: usize, pattern: &[char], p: usize) -> bool {
    if p == pattern.len() {
        return t == text.len();
    }
    match pattern[p] {
        '*' => {
            let mut next = p;
            while next < pattern.len() && pattern[next] == '*' {
                next += 1;
            }
            (t..=text.len()).any(|skip| match_from(text, skip, pattern, next))
        }
        '?' => t < text.len() && match_from(text, t + 1, pattern, p + 1),
        '[' => match parse_class(pattern, p) {
            Some(class) => {
                t < text.len()
                    && class.matches(text[t])
                    && match_from(text, t + 1, pattern, class.end)
            }
            // Unterminated `[`: a literal bracket.
            None => t < text.len() && text[t] == '[' && match_from(text, t + 1, pattern, p + 1),
        },
        c => t < text.len() && text[t] == c && match_from(text, t + 1, pattern, p + 1),
    }
}

/// Parses the class whose opening `[` is at `pattern[start]`.
///
/// Returns `None` when the class never closes.
fn parse_class(pattern: &[char], start: usize) -> Option<CharacterClass> {
    let mut index = start + 1;
    let negate = matches!(pattern.get(index), Some('!') | Some('^'));
    if negate {
        index += 1;
    }
    let mut members = Vec::new();
    let mut first = true;
    while index < pattern.len() {
        // A `]` in first position is a literal member.
        if pattern[index] == ']' && !first {
            return Some(CharacterClass {
                members,
                negate,
                end: index + 1,
            });
        }
        first = false;
        if index + 2 < pattern.len() && pattern[index + 1] == '-' && pattern[index + 2] != ']' {
            members.push((pattern[index], pattern[index + 2]));
            index += 3;
        } else {
            members.push((pattern[index], pattern[index]));
            index += 1;
        }
    }
    None
}

impl CharacterClass {
    /// Whether `ch` is inside (or, when negating, outside) the member
    /// ranges.
    fn matches(&self, ch: char) -> bool {
        let contained = self.members.iter().any(|(lo, hi)| ch >= *lo && ch <= *hi);
        contained != self.negate
    }
}

#[cfg(test)]
mod tests {
    use super::glob_match;

    #[test]
    fn stars_and_questions_match() {
        assert!(glob_match("hello", "h*o"));
        assert!(glob_match("hello", "h?llo"));
        assert!(!glob_match("hello", "h?lo"));
        assert!(glob_match("", "*"));
        assert!(glob_match("anything", "*"));
    }

    #[test]
    fn classes_match_members_ranges_and_negation() {
        assert!(glob_match("a", "[abc]"));
        assert!(!glob_match("d", "[abc]"));
        assert!(glob_match("m", "[a-z]"));
        assert!(glob_match("file1.txt", "file[0-9].txt"));
        assert!(!glob_match("file12.txt", "file[0-9].txt"));
        assert!(glob_match("d", "[!abc]"));
        assert!(glob_match("q", "[^abc]"));
        assert!(!glob_match("a", "[!abc]"));
    }

    #[test]
    fn class_edge_cases_follow_posix() {
        // `]` in first position is a literal member.
        assert!(glob_match("]", "[]]"));
        // `-` at either edge is a literal.
        assert!(glob_match("-", "[a-]"));
        assert!(glob_match("+", "[+-/]"));
        // An unterminated `[` matches a literal `[`.
        assert!(glob_match("[", "["));
        assert!(!glob_match("[x", "["));
        // Classes compose with stars.
        assert!(glob_match("abc", "*[bc]"));
    }
}
