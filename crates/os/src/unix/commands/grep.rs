//! The `grep` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Searches for a pattern in files or stdin.
pub struct Grep;

impl Command for Grep {
    fn name(&self) -> &'static str {
        "grep"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if context.argv.len() < 2 {
            let _ = context.stderr.write(b"grep: missing pattern\n");
            let _ = context.stderr.write(
                b"usage: grep [-abcdDEFGHhIiJLlMmnOopqRSsUVvwXxZz] [-A num] [-B num] [-C[num]]\n\t[-e pattern] [-f file] [--binary-files=value] [--color=when]\n\t[--context[=num]] [--directories=action] [--label] [--line-buffered]\n\t[--null] [pattern] [file ...]\n",
            );
            return Ok(ExitStatus::USAGE);
        }

        let mut pattern = String::new();
        let mut files: Vec<String> = Vec::new();
        let mut ignore_case = false;
        let mut recursive = false;
        let mut line_numbers = false;
        let mut invert = false;
        let mut count_only = false;
        let mut files_with_matches = false;
        let mut quiet = false;

        for argument in context.argv.iter().skip(1) {
            if argument == "-i" {
                ignore_case = true;
            } else if argument == "-r" || argument == "-R" {
                recursive = true;
            } else if argument == "-n" {
                line_numbers = true;
            } else if argument == "-v" {
                invert = true;
            } else if argument == "-c" {
                count_only = true;
            } else if argument == "-l" {
                files_with_matches = true;
            } else if argument == "-q" || argument == "--quiet" {
                quiet = true;
            } else if argument == "-E" || argument == "-F" {
                // Extended/fixed patterns: the virtual grep matches plain
                // substrings, so both are accepted and equivalent.
            } else if let Some(stripped) = argument.strip_prefix('-') {
                let _ = context
                    .stderr
                    .write(format!("grep: invalid option -- {}\n", stripped).as_bytes());
                let _ = context.stderr.write(b"usage: grep [-abcdDEFGHhIiJLlMmnOopqRSsUVvwXxZz] [-A num] [-B num] [-C[num]]\n\t[-e pattern] [-f file] [--binary-files=value] [--color=when]\n\t[--context[=num]] [--directories=action] [--label] [--line-buffered]\n\t[--null] [pattern] [file ...]\n");
                return Ok(ExitStatus::FAILURE);
            } else if pattern.is_empty() {
                pattern = argument.clone();
            } else {
                files.push(argument.clone());
            }
        }

        // Whether a line matches under `-i` and `-v`. Patterns honor the
        // two basic anchors (`^` start, `$` end), the same honest subset
        // as `sed`; everything else is a literal substring.
        let matches = |line: &str| {
            let anchored_start = pattern.starts_with('^');
            let anchored_end = pattern.len() > 1 && pattern.ends_with('$');
            let body = pattern.strip_prefix('^').unwrap_or(pattern.as_str());
            let body = if anchored_end {
                body.strip_suffix('$').unwrap_or(body)
            } else {
                body
            };
            let found = if body.is_empty() {
                // `^$` names the empty line; a bare empty pattern is not
                // expressible here.
                line.is_empty()
            } else {
                let (haystack, needle) = if ignore_case {
                    (line.to_lowercase(), body.to_lowercase())
                } else {
                    (line.to_owned(), body.to_owned())
                };
                haystack.contains(&needle)
                    && (!anchored_start || haystack.starts_with(&needle))
                    && (!anchored_end || haystack.ends_with(&needle))
            };
            found != invert
        };

        let mut any_match = false;

        if files.is_empty() {
            // Read from stdin.
            let mut input = Vec::new();
            let _ = context.stdin.read_to_end(&mut input);
            let text = String::from_utf8_lossy(&input);
            let mut count = 0usize;
            for line in text.lines() {
                if matches(line) {
                    count += 1;
                    if !quiet && !count_only {
                        let _ = context.stdout.write(format!("{line}\n").as_bytes());
                    }
                }
            }
            if count_only && !quiet {
                let _ = context.stdout.write(format!("{count}\n").as_bytes());
            }
            any_match = count > 0;
        } else {
            let mut total_entries = 0usize;
            let mut pending: Vec<(String, engine::VirtualPath)> = Vec::new();
            for file in files {
                let path = context.resolve_path(&file)?;
                let entries = if recursive {
                    let mut found = Vec::new();
                    self.collect_files(context, &path, &mut found)?;
                    found
                } else {
                    vec![path]
                };
                total_entries += entries.len();
                for path in entries {
                    pending.push((file.clone(), path));
                }
            }
            // A filename prefix appears when several files are searched, or
            // when the search recursed (like real grep).
            let prefix = total_entries > 1 || recursive;
            for (file, path) in pending {
                let object = match context
                    .os
                    .engine()
                    .lookup(Some(context.credentials.actor()), &path)
                {
                    Ok(object) => object,
                    Err(error) => {
                        let _ = context
                            .stderr
                            .write(format!("grep: {file}: {error}\n").as_bytes());
                        continue;
                    }
                };
                let content = match context
                    .os
                    .engine()
                    .read(Some(context.credentials.actor()), object)
                {
                    Ok(Some(bytes)) => bytes,
                    Ok(None) => Vec::new(),
                    Err(error) => {
                        let _ = context
                            .stderr
                            .write(format!("grep: {file}: {error}\n").as_bytes());
                        continue;
                    }
                };
                let text = String::from_utf8_lossy(&content);
                let mut count = 0usize;
                let mut listed = false;
                for (number, line) in text.lines().enumerate() {
                    if !matches(line) {
                        continue;
                    }
                    count += 1;
                    if quiet || count_only {
                        continue;
                    }
                    if files_with_matches {
                        // One mention per file, like real grep -l.
                        if !listed {
                            listed = true;
                            let _ = context.stdout.write(format!("{path}\n").as_bytes());
                        }
                        continue;
                    }
                    match (line_numbers, prefix) {
                        (true, true) => {
                            let _ = context
                                .stdout
                                .write(format!("{path}:{}:{line}\n", number + 1).as_bytes());
                        }
                        (true, false) => {
                            let _ = context
                                .stdout
                                .write(format!("{}:{line}\n", number + 1).as_bytes());
                        }
                        (false, true) => {
                            let _ = context.stdout.write(format!("{path}:{line}\n").as_bytes());
                        }
                        (false, false) => {
                            let _ = context.stdout.write(format!("{line}\n").as_bytes());
                        }
                    }
                }
                if count_only && !quiet {
                    if prefix {
                        let _ = context.stdout.write(format!("{path}:{count}\n").as_bytes());
                    } else {
                        let _ = context.stdout.write(format!("{count}\n").as_bytes());
                    }
                }
                if count > 0 {
                    any_match = true;
                }
            }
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
}
