//! The `grep` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::pattern::{self, Dialect};

const GREP_USAGE: &str =
    "Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n";

/// Searches for a pattern in files or stdin.
pub struct Grep;

impl Command for Grep {
    fn name(&self) -> &'static str {
        "grep"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut patterns: Vec<String> = Vec::new();
        let mut files: Vec<String> = Vec::new();
        let mut dialect = Dialect::Basic;
        let mut ignore_case = false;
        let mut recursive = false;
        let mut line_numbers = false;
        let mut invert = false;
        let mut count_only = false;
        let mut files_with_matches = false;
        let mut quiet = false;
        let mut whole_word = false;
        let mut whole_line = false;
        let mut only_matching = false;
        let mut with_filename: Option<bool> = None;
        let mut before = 0usize;
        let mut after = 0usize;

        let args: Vec<String> = context.argv.iter().skip(1).cloned().collect();
        let mut index = 0;
        let mut options_done = false;
        let mut positional: Vec<String> = Vec::new();
        while index < args.len() {
            let argument = &args[index];
            index += 1;
            if options_done || argument == "-" || !argument.starts_with('-') {
                positional.push(argument.clone());
                continue;
            }
            if argument == "--" {
                options_done = true;
                continue;
            }
            if let Some(long) = argument.strip_prefix("--") {
                match long {
                    "ignore-case" => ignore_case = true,
                    "recursive" => recursive = true,
                    "line-number" => line_numbers = true,
                    "invert-match" => invert = true,
                    "count" => count_only = true,
                    "files-with-matches" => files_with_matches = true,
                    "quiet" | "silent" => quiet = true,
                    "extended-regexp" => dialect = Dialect::Extended,
                    "fixed-strings" => dialect = Dialect::Fixed,
                    "word-regexp" => whole_word = true,
                    "line-regexp" => whole_line = true,
                    "only-matching" => only_matching = true,
                    "with-filename" => with_filename = Some(true),
                    "no-filename" => with_filename = Some(false),
                    other
                        if other.starts_with("after-context=")
                            || other.starts_with("before-context=")
                            || other.starts_with("context=") =>
                    {
                        let (name, value) = other.split_once('=').unwrap_or_default();
                        let Ok(lines) = value.parse::<usize>() else {
                            let _ = context.stderr.write(
                                format!("grep: {value}: invalid context length argument\n")
                                    .as_bytes(),
                            );
                            return Ok(ExitStatus::USAGE);
                        };
                        match name {
                            "after-context" => after = lines,
                            "before-context" => before = lines,
                            _ => (before, after) = (lines, lines),
                        }
                    }
                    other if other.starts_with("color") || other.starts_with("colour") => {}
                    other => {
                        if let Some(pattern) = other.strip_prefix("regexp=") {
                            patterns.push(pattern.to_owned());
                            continue;
                        }
                        let _ = context.stderr.write(
                            format!("grep: unrecognized option '{argument}'\n{GREP_USAGE}")
                                .as_bytes(),
                        );
                        return Ok(ExitStatus::USAGE);
                    }
                }
                continue;
            }
            let flags: Vec<char> = argument[1..].chars().collect();
            // `-NUM` is `-C NUM`.
            if let Ok(lines) = argument[1..].parse::<usize>() {
                (before, after) = (lines, lines);
                continue;
            }
            for (position, flag) in flags.iter().enumerate() {
                match flag {
                    'A' | 'B' | 'C' => {
                        let rest: String = flags[position + 1..].iter().collect();
                        let value = if rest.is_empty() {
                            index += 1;
                            args.get(index - 1).cloned().unwrap_or_default()
                        } else {
                            rest
                        };
                        let Ok(lines) = value.parse::<usize>() else {
                            let _ = context.stderr.write(
                                format!("grep: {value}: invalid context length argument\n")
                                    .as_bytes(),
                            );
                            return Ok(ExitStatus::USAGE);
                        };
                        match flag {
                            'A' => after = lines,
                            'B' => before = lines,
                            _ => (before, after) = (lines, lines),
                        }
                        break;
                    }
                    'i' | 'y' => ignore_case = true,
                    'r' | 'R' => recursive = true,
                    'n' => line_numbers = true,
                    'v' => invert = true,
                    'c' => count_only = true,
                    'l' => files_with_matches = true,
                    'q' | 's' => quiet = quiet || *flag == 'q',
                    'E' => dialect = Dialect::Extended,
                    'F' => dialect = Dialect::Fixed,
                    'G' => dialect = Dialect::Basic,
                    'w' => whole_word = true,
                    'x' => whole_line = true,
                    'o' => only_matching = true,
                    'H' => with_filename = Some(true),
                    'h' => with_filename = Some(false),
                    'e' => {
                        let rest: String = flags[position + 1..].iter().collect();
                        if !rest.is_empty() {
                            patterns.push(rest);
                        } else if let Some(pattern) = args.get(index) {
                            patterns.push(pattern.clone());
                            index += 1;
                        } else {
                            let _ = context.stderr.write(
                                format!("grep: option requires an argument -- 'e'\n{GREP_USAGE}")
                                    .as_bytes(),
                            );
                            return Ok(ExitStatus::USAGE);
                        }
                        break;
                    }
                    other => {
                        let _ = context.stderr.write(
                            format!("grep: invalid option -- '{other}'\n{GREP_USAGE}").as_bytes(),
                        );
                        return Ok(ExitStatus::USAGE);
                    }
                }
            }
        }
        let mut positional = positional.into_iter();
        if patterns.is_empty() {
            match positional.next() {
                Some(pattern) => patterns.push(pattern),
                None => {
                    let _ = context.stderr.write(GREP_USAGE.as_bytes());
                    return Ok(ExitStatus::USAGE);
                }
            }
        }
        files.extend(positional);

        // One program for every `-e` pattern: alternatives of the
        // translated expressions, wrapped for `-w`/`-x`.
        let mut sources = Vec::new();
        for pattern in patterns.iter().flat_map(|pattern| pattern.split('\n')) {
            match pattern::compile(pattern, dialect, false) {
                Ok(regex) => sources.push(format!("(?:{})", regex.as_str())),
                Err(message) => {
                    let _ = context
                        .stderr
                        .write(format!("grep: {message}\n").as_bytes());
                    return Ok(ExitStatus::USAGE);
                }
            }
        }
        let mut source = sources.join("|");
        if whole_line {
            source = format!("^(?:{source})$");
        } else if whole_word {
            source = format!("(?:^|\\b)(?:{source})(?:\\b|$)");
        }
        if ignore_case {
            source = format!("(?i){source}");
        }
        let Ok(regex) = regex::Regex::new(&source) else {
            let _ = context.stderr.write(b"grep: Invalid regular expression\n");
            return Ok(ExitStatus::USAGE);
        };
        // The text a line contributes: the line itself, or each match
        // under `-o`; `None` when the line is not selected.
        let select = |line: &str| -> Option<Vec<String>> {
            if regex.is_match(line) == invert {
                return None;
            }
            Some(if only_matching && !invert {
                regex
                    .find_iter(line)
                    .filter(|found| !found.as_str().is_empty())
                    .map(|found| found.as_str().to_owned())
                    .collect()
            } else {
                vec![line.to_owned()]
            })
        };

        // Every source as (display name, text); unreadable files report
        // and are skipped, like real grep (exit status 2).
        let mut sources: Vec<(String, String)> = Vec::new();
        let mut trouble = false;
        if files.is_empty() {
            files.push("-".to_owned());
        }
        let mut expanded = 0usize;
        for file in &files {
            if file == "-" {
                let mut input = Vec::new();
                let _ = context.stdin.read_to_end(&mut input);
                sources.push((
                    "(standard input)".to_owned(),
                    String::from_utf8_lossy(&input).into_owned(),
                ));
                expanded += 1;
                continue;
            }
            let path = context.resolve_path(file)?;
            let actor = Some(context.credentials.actor());
            let entries = if recursive {
                let mut found = Vec::new();
                if let Err(error) = self.collect_files(context, &path, &mut found) {
                    let _ = context
                        .stderr
                        .write(format!("grep: {file}: {error}\n").as_bytes());
                    trouble = true;
                }
                found
            } else {
                vec![path]
            };
            expanded += entries.len();
            for path in entries {
                let display = if recursive {
                    let shown = path.to_string();
                    let base = context.resolve_path(file).map(|base| base.to_string());
                    match base {
                        Ok(_) if file.starts_with('/') => shown,
                        Ok(base) => {
                            format!("{file}{}", shown.strip_prefix(&base).unwrap_or(&shown))
                        }
                        Err(_) => shown,
                    }
                } else {
                    file.clone()
                };
                let content = context
                    .os
                    .engine()
                    .lookup(actor, &path)
                    .and_then(|object| context.os.engine().read(actor, object));
                match content {
                    Ok(Some(bytes)) => {
                        sources.push((display, String::from_utf8_lossy(&bytes).into_owned()));
                    }
                    Ok(None) => {
                        let _ = context
                            .stderr
                            .write(format!("grep: {display}: Is a directory\n").as_bytes());
                    }
                    Err(error) => {
                        let error = OsError::from(error);
                        let _ = context
                            .stderr
                            .write(format!("grep: {display}: {error}\n").as_bytes());
                        trouble = true;
                    }
                }
            }
        }
        let prefix = with_filename.unwrap_or(expanded > 1 || recursive);

        let mut any_match = false;
        let context_lines = before > 0 || after > 0;
        // The last line printed, as (source, line index), for `--` group
        // separators between non-adjacent context groups.
        let mut last: Option<(usize, usize)> = None;
        for (source, (name, text)) in sources.iter().enumerate() {
            let mut count = 0usize;
            let lines: Vec<&str> = text.lines().collect();
            let mut after_left = 0usize;
            let emit = |stdout: &mut dyn engine::Output,
                        index: usize,
                        separator: char,
                        piece: &str,
                        last: &mut Option<(usize, usize)>| {
                if context_lines
                    && last.is_some_and(|(file, line)| file != source || index > line + 1)
                {
                    let _ = stdout.write(b"--\n");
                }
                *last = Some((source, index));
                let mut out = String::new();
                if prefix {
                    out.push_str(name);
                    out.push(separator);
                }
                if line_numbers {
                    out.push_str(&(index + 1).to_string());
                    out.push(separator);
                }
                out.push_str(piece);
                out.push('\n');
                let _ = stdout.write(out.as_bytes());
            };
            for (index, line) in lines.iter().enumerate() {
                let Some(pieces) = select(line) else {
                    if after_left > 0 && !(quiet || count_only || files_with_matches) {
                        after_left -= 1;
                        emit(&mut *context.stdout, index, '-', line, &mut last);
                    }
                    continue;
                };
                count += 1;
                if quiet {
                    break;
                }
                if count_only || files_with_matches {
                    continue;
                }
                let printed = last
                    .filter(|(file, _)| *file == source)
                    .map_or(0, |(_, line)| line + 1);
                let start = index.saturating_sub(before).max(printed);
                for (context_index, context_line) in
                    lines.iter().enumerate().take(index).skip(start)
                {
                    emit(
                        &mut *context.stdout,
                        context_index,
                        '-',
                        context_line,
                        &mut last,
                    );
                }
                for piece in pieces {
                    emit(&mut *context.stdout, index, ':', &piece, &mut last);
                }
                after_left = after;
            }
            if count > 0 {
                any_match = true;
                if quiet {
                    break;
                }
            }
            if files_with_matches && count > 0 && !quiet {
                let _ = context.stdout.write(format!("{name}\n").as_bytes());
            } else if count_only && !quiet && !files_with_matches {
                let out = if prefix {
                    format!("{name}:{count}\n")
                } else {
                    format!("{count}\n")
                };
                let _ = context.stdout.write(out.as_bytes());
            }
        }

        if trouble && !(quiet && any_match) {
            return Ok(ExitStatus::USAGE);
        }
        Ok(if any_match {
            ExitStatus::SUCCESS
        } else {
            ExitStatus::FAILURE
        })
    }
}

impl Grep {
    /// Collects regular files under a path (recursive search).
    fn collect_files(
        &self,
        context: &mut CommandContext<'_, '_, '_, '_>,
        path: &engine::VirtualPath,
        out: &mut Vec<engine::VirtualPath>,
    ) -> Result<(), OsError> {
        let actor = Some(context.credentials.actor());
        let object = context.os.engine().lookup(actor, path)?;
        if context.os.engine().children(actor, object).is_err() {
            out.push(path.clone());
            return Ok(());
        }
        for (name, _) in context.os.engine().list(actor, object)? {
            let child = path.join(&name);
            self.collect_files(context, &child, out)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    /// The matcher is a closure inside `execute`; test its anchor rules
    /// through the same semantics by re-deriving them here would drift.
    /// Instead drive the real command through a tiny OS session.
    use super::Grep;
    use crate::runtime::Command;

    fn run_grep(args: &[&str], stdin_text: &str) -> (String, i32) {
        let linux: &'static crate::linux::Linux = Box::leak(Box::new(
            crate::linux::Linux::with_identity(
                &crate::HostIdentity::new("demo", "host"),
                engine::Timestamp::from_nanos(0),
            )
            .unwrap(),
        ));
        let unix = linux.unix();
        let credentials = unix
            .users()
            .authenticate("demo", "demo", unix.groups())
            .unwrap();
        let mut runtime = crate::runtime::CommandRuntime::new(linux.unix()).expect("runtime");
        let argv: Vec<String> = std::iter::once("grep".to_owned())
            .chain(args.iter().map(|a| (*a).to_owned()))
            .collect();
        let cwd = "/".parse().unwrap();
        let environment = unix.environment_for(&credentials);
        let mut stdin = engine::BytesInput::new(stdin_text.as_bytes().to_vec());
        let mut stdout = engine::BytesOutput::new();
        let mut stderr = engine::BytesOutput::new();
        let status = Grep.execute(&mut crate::runtime::CommandContext {
            os: linux.unix(),
            credentials: &credentials,
            argv: &argv,
            cwd: &cwd,
            environment: &environment,
            stdin: &mut stdin,
            stdout: &mut stdout,
            stderr: &mut stderr,
            terminal: None,
            launcher: Some(&mut runtime),
        });
        (
            String::from_utf8_lossy(&stdout.into_bytes()).into_owned(),
            status.unwrap().code() as i32,
        )
    }

    #[test]
    fn start_anchor_matches_only_line_starts() {
        let (out, code) = run_grep(&["^b"], "ab\nb\nbc\n");
        assert_eq!(out, "b\nbc\n");
        assert_eq!(code, 0);
    }

    #[test]
    fn end_anchor_matches_only_line_ends() {
        let (_, code) = run_grep(&["b$"], "ab\nb\nbc\n");
        assert_eq!(code, 0);
        let (out, _) = run_grep(&["^b$"], "ab\nb\nbc\n");
        assert_eq!(out, "b\n");
    }

    #[test]
    fn invert_counts_and_quiet_modes() {
        let (out, code) = run_grep(&["-v", "x"], "x\ny\n");
        assert_eq!(out, "y\n");
        assert_eq!(code, 0);
        let (out, _) = run_grep(&["-c", "x"], "x\nx\ny\n");
        assert_eq!(out, "2\n");
        let (out, code) = run_grep(&["-q", "zzz"], "y\n");
        assert_eq!(out, "");
        assert_eq!(code, 1);
    }

    #[test]
    fn regular_expressions_and_combined_flags() {
        let text = "PermitRootLogin yes\n#PermitRootLogin no\nPort 22\n";
        let (out, _) = run_grep(&["^[^#]*Root"], text);
        assert_eq!(out, "PermitRootLogin yes\n");
        let (out, _) = run_grep(&["-in", "port"], text);
        assert_eq!(out, "3:Port 22\n");
        let (out, _) = run_grep(&["-E", "yes|no$"], text);
        assert_eq!(out, "PermitRootLogin yes\n#PermitRootLogin no\n");
        let (out, _) = run_grep(&["-o", "[0-9]\\+"], text);
        assert_eq!(out, "22\n");
        let (out, _) = run_grep(&["-w", "no"], "no\nnobody\n");
        assert_eq!(out, "no\n");
        let (out, _) = run_grep(&["-e", "a", "-e", "c"], "a\nb\nc\n");
        assert_eq!(out, "a\nc\n");
        let (out, _) = run_grep(&["-F", "a.b"], "a.b\naxb\n");
        assert_eq!(out, "a.b\n");
    }

    #[test]
    fn context_lines_and_group_separators() {
        let text = "a\nhit1\nb\nc\nd\nhit2\ne\n";
        assert_eq!(run_grep(&["-A1", "hit"], text).0, "hit1\nb\n--\nhit2\ne\n");
        assert_eq!(
            run_grep(&["-n", "-B", "1", "hit2"], text).0,
            "5-d\n6:hit2\n"
        );
        assert_eq!(run_grep(&["-C3", "hit"], text).0, text);
    }
}
