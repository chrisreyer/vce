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
            let value = self.environment().get(&body).unwrap_or("").to_owned();
            return Some((value, consumed));
        }
        // Single-character special parameters like `$?` and `$$`.
        if let Some(second) = chars.get(1)
            && matches!(second, '?' | '$' | '!' | '#' | '*' | '@' | '-' | '0'..='9')
        {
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

/// Simple glob matching for `*` and `?` (shared with the core's
/// filesystem globbing).
pub(crate) fn glob_match(text: &str, pattern: &str) -> bool {
    let text: Vec<char> = text.chars().collect();
    let pattern: Vec<char> = pattern.chars().collect();
    let (mut t, mut p) = (0, 0);
    let (mut star, mut match_pos) = (None, 0);
    while t < text.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == text[t]) {
            t += 1;
            p += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            match_pos = t;
            p += 1;
        } else if let Some(s) = star {
            p = s + 1;
            match_pos += 1;
            t = match_pos;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}
