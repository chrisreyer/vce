//! The `tr` and `cut` text-processing commands: the everyday
//! transforms pipelines reach for, reading stdin and writing stdout.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The `tr` command: character translation (`a-z A-Z`) or deletion
/// (`-d SET`).
pub struct Tr;

impl Command for Tr {
    fn name(&self) -> &'static str {
        "tr"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut delete = false;
        let mut sets: Vec<String> = Vec::new();
        for argument in context.argv.iter().skip(1) {
            match argument.as_str() {
                "-d" => delete = true,
                other => sets.push(other.to_owned()),
            }
        }
        if sets.is_empty() || (delete && sets.len() != 1) || (!delete && sets.len() != 2) {
            let _ = context.stderr.write(b"usage: tr [-d] SET1 [SET2]\n");
            return Ok(ExitStatus::USAGE);
        }

        let mut input = Vec::new();
        let _ = context.stdin.read_to_end(&mut input);
        let text = String::from_utf8_lossy(&input);

        if delete {
            let remove = expand_set(&sets[0]);
            let output: String = text.chars().filter(|ch| !remove.contains(ch)).collect();
            let _ = context.stdout.write(output.as_bytes());
            return Ok(ExitStatus::SUCCESS);
        }

        let from = expand_set(&sets[0]);
        let to = expand_set(&sets[1]);
        let output: String = text
            .chars()
            .map(
                |ch| match from.iter().position(|candidate| *candidate == ch) {
                    Some(index) => to.get(index).copied().unwrap_or(*to.last().unwrap_or(&ch)),
                    None => ch,
                },
            )
            .collect();
        let _ = context.stdout.write(output.as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}

/// The `cut` command: field selection (`-d DELIM -f LIST`, default
/// delimiter tab) or byte selection.
pub struct Cut;

impl Command for Cut {
    fn name(&self) -> &'static str {
        "cut"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut delimiter = "\t".to_owned();
        let mut fields: Option<Vec<usize>> = None;
        let mut characters: Option<Vec<usize>> = None;
        let mut files: Vec<String> = Vec::new();

        let mut arguments = context.argv.iter().skip(1);
        while let Some(argument) = arguments.next() {
            match argument.as_str() {
                "-d" | "--delimiter" => {
                    delimiter = arguments.next().unwrap_or(&delimiter.to_owned()).clone();
                }
                "-f" | "--fields" => {
                    fields = Some(arguments.next().cloned().and_then(parse_list).ok_or(
                        OsError::MissingArgument {
                            command: "cut".to_owned(),
                            index: 0,
                        },
                    )?);
                }
                "-c" => {
                    characters = Some(arguments.next().cloned().and_then(parse_list).ok_or(
                        OsError::MissingArgument {
                            command: "cut".to_owned(),
                            index: 0,
                        },
                    )?);
                }
                other if other.starts_with('-') => {
                    let _ = context
                        .stderr
                        .write(format!("cut: invalid option -- '{other}'\n").as_bytes());
                    return Ok(ExitStatus::USAGE);
                }
                other => files.push(other.to_owned()),
            }
        }
        if fields.is_none() && characters.is_none() {
            let _ = context
                .stderr
                .write(b"usage: cut -d DELIM -f LIST [FILE...]\n");
            return Ok(ExitStatus::USAGE);
        }

        let lines: Vec<String> = if files.is_empty() {
            let mut input = Vec::new();
            let _ = context.stdin.read_to_end(&mut input);
            String::from_utf8_lossy(&input)
                .lines()
                .map(ToOwned::to_owned)
                .collect()
        } else {
            let mut collected = Vec::new();
            for file in &files {
                let path = context.resolve_path(file)?;
                let object = context
                    .os
                    .engine()
                    .lookup(Some(context.credentials.actor()), &path)?;
                if let Some(bytes) = context
                    .os
                    .engine()
                    .read(Some(context.credentials.actor()), object)?
                {
                    collected.extend(
                        String::from_utf8_lossy(&bytes)
                            .lines()
                            .map(ToOwned::to_owned),
                    );
                }
            }
            collected
        };

        // Field selection keeps whole lines when no delimiter is present,
        // like real cut.
        for line in lines {
            if fields
                .as_ref()
                .is_some_and(|_| !line.contains(delimiter.as_str()))
            {
                let _ = context.stdout.write(format!("{line}\n").as_bytes());
                continue;
            }
            let output = match (&fields, &characters) {
                (Some(list), _) => line
                    .split(delimiter.as_str())
                    .enumerate()
                    .filter(|(index, _)| list.contains(&(index + 1)))
                    .map(|(_, part)| part)
                    .collect::<Vec<_>>()
                    .join(&delimiter),
                (None, Some(list)) => line
                    .chars()
                    .enumerate()
                    .filter(|(index, _)| list.contains(&(index + 1)))
                    .map(|(_, ch)| ch)
                    .collect(),
                (None, None) => unreachable!("usage was rejected above"),
            };
            let _ = context.stdout.write(format!("{output}\n").as_bytes());
        }
        Ok(ExitStatus::SUCCESS)
    }
}

/// Parses an `-f`/`-c` list like `2`, `1-3`, `1,3-4`.
fn parse_list(text: String) -> Option<Vec<usize>> {
    let mut selected = Vec::new();
    for part in text.split(',') {
        if let Some((start_text, end_text)) = part.split_once('-') {
            let start: usize = start_text.parse().ok()?;
            let end: usize = end_text.parse().ok()?;
            selected.extend(start..=end);
        } else {
            selected.push(part.parse().ok()?);
        }
    }
    Some(selected)
}

/// Expands a set with `a-z` ranges into the characters it names.
fn expand_set(spec: &str) -> Vec<char> {
    let mut out = Vec::new();
    let chars: Vec<char> = spec.chars().collect();
    let mut index = 0;
    while index < chars.len() {
        if index + 2 < chars.len() && chars[index + 1] == '-' {
            let (start, end) = (chars[index], chars[index + 2]);
            if start <= end {
                out.extend(start..=end);
                index += 3;
                continue;
            }
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}
