//! The `grep` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Searches for a pattern in files or stdin (spec §28).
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

        for argument in context.argv.iter().skip(1) {
            if argument == "-i" {
                ignore_case = true;
            } else if argument == "-r" || argument == "-R" {
                recursive = true;
            } else if argument == "-n" {
                line_numbers = true;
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

        let pattern_cmp = if ignore_case {
            pattern.to_lowercase()
        } else {
            pattern.clone()
        };

        let mut matched = false;
        let mut exit_status = ExitStatus::FAILURE;

        if files.is_empty() {
            // Read from stdin
            let mut input = Vec::new();
            let _ = context.stdin.read_to_end(&mut input);
            let text = String::from_utf8_lossy(&input);
            for line in text.lines() {
                let haystack = if ignore_case {
                    line.to_lowercase()
                } else {
                    line.to_owned()
                };
                if haystack.contains(&pattern_cmp) {
                    let _ = context.stdout.write(format!("{line}\n").as_bytes());
                    matched = true;
                }
            }
            if matched {
                exit_status = ExitStatus::SUCCESS;
            }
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
                for (number, line) in text.lines().enumerate() {
                    let haystack = if ignore_case {
                        line.to_lowercase()
                    } else {
                        line.to_owned()
                    };
                    if haystack.contains(&pattern_cmp) {
                        if line_numbers {
                            if prefix {
                                let _ = context
                                    .stdout
                                    .write(format!("{path}:{}:{line}\n", number + 1).as_bytes());
                            } else {
                                let _ = context
                                    .stdout
                                    .write(format!("{}:{line}\n", number + 1).as_bytes());
                            }
                        } else if prefix {
                            let _ = context.stdout.write(format!("{path}:{line}\n").as_bytes());
                        } else {
                            let _ = context.stdout.write(format!("{line}\n").as_bytes());
                        }
                        matched = true;
                    }
                }
            }
            if matched {
                exit_status = ExitStatus::SUCCESS;
            }
        }

        Ok(exit_status)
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
