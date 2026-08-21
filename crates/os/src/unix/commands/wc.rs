//! The `wc` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Counts lines, words, and characters.
pub struct Wc;

impl Command for Wc {
    fn name(&self) -> &'static str {
        "wc"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut count_lines = false;
        let mut count_words = false;
        let mut count_chars = false;
        let mut files: Vec<String> = Vec::new();
        for argument in context.argv.iter().skip(1) {
            match argument.as_str() {
                "-l" => count_lines = true,
                "-w" => count_words = true,
                "-c" => count_chars = true,
                _ if argument.starts_with('-') => {
                    let _ = context
                        .stderr
                        .write(format!("wc: invalid option -- {argument}\n").as_bytes());
                    let _ = context.stderr.write(b"usage: wc [-Lclmw] [file ...]\n");
                    return Ok(ExitStatus::USAGE);
                }
                _ => files.push(argument.clone()),
            }
        }
        // With no counting flags, everything is counted (like real wc).
        if !count_lines && !count_words && !count_chars {
            count_lines = true;
            count_words = true;
            count_chars = true;
        }

        let mut total_lines = 0usize;
        let mut total_words = 0usize;
        let mut total_chars = 0usize;

        fn render_count(
            context: &mut CommandContext<'_, '_, '_, '_>,
            text: &str,
            name: &str,
            count_lines: bool,
            count_words: bool,
            count_chars: bool,
        ) -> Result<(usize, usize, usize), OsError> {
            let lines = text.lines().count();
            let words = text.split_whitespace().count();
            let chars = text.chars().count();
            let mut out = String::new();
            if count_lines {
                out.push_str(&format!("{lines:8} "));
            }
            if count_words {
                out.push_str(&format!("{words:8} "));
            }
            if count_chars {
                out.push_str(&format!("{chars:8} "));
            }
            let _ = context.stdout.write(format!("{out}{name}\n").as_bytes());
            Ok((lines, words, chars))
        }

        if files.is_empty() {
            let mut content = Vec::new();
            let _ = context.stdin.read_to_end(&mut content);
            let (_, _, _) = render_count(
                context,
                &String::from_utf8_lossy(&content),
                "",
                count_lines,
                count_words,
                count_chars,
            )?;
            return Ok(ExitStatus::SUCCESS);
        }

        let mut exit_status = ExitStatus::SUCCESS;
        for file in &files {
            let path = context.resolve_path(file)?;
            let object = match context
                .os
                .engine()
                .lookup(Some(context.credentials.actor()), &path)
            {
                Ok(object) => object,
                Err(error) => {
                    let _ = context
                        .stderr
                        .write(format!("wc: {file}: {error}\n").as_bytes());
                    exit_status = ExitStatus::FAILURE;
                    continue;
                }
            };
            let Some(bytes) = context
                .os
                .engine()
                .read(Some(context.credentials.actor()), object)?
            else {
                let (lines, words, chars) =
                    render_count(context, "", file, count_lines, count_words, count_chars)?;
                total_lines += lines;
                total_words += words;
                total_chars += chars;
                continue;
            };
            let (lines, words, chars) = render_count(
                context,
                &String::from_utf8_lossy(&bytes),
                file,
                count_lines,
                count_words,
                count_chars,
            )?;
            total_lines += lines;
            total_words += words;
            total_chars += chars;
        }
        if files.len() > 1 {
            let mut out = String::new();
            if count_lines {
                out.push_str(&format!("{total_lines:8} "));
            }
            if count_words {
                out.push_str(&format!("{total_words:8} "));
            }
            if count_chars {
                out.push_str(&format!("{total_chars:8} "));
            }
            let _ = context.stdout.write(format!("{out}total\n").as_bytes());
        }
        Ok(exit_status)
    }
}
