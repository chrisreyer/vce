//! The `ls` command (spec §18).

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Lists directory entries (spec §20, §52).
///
/// `ls` reads directory state through the Engine and writes names to stdout.
/// Hidden entries (names starting with `.`) are omitted unless `-a` is
/// present. When invoked with no path, the current working directory is
/// listed. Multiple paths are listed with headers when more than one is
/// given.
pub struct Ls;

impl Command for Ls {
    fn name(&self) -> &'static str {
        "ls"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut show_all = false;
        let mut long_format = false;
        let mut paths: Vec<String> = Vec::new();

        for argument in context.argv.iter().skip(1) {
            if argument.starts_with('-') && argument.len() > 1 {
                for ch in argument.chars().skip(1) {
                    match ch {
                        'a' => show_all = true,
                        'l' => long_format = true,
                        _ => {
                            let message = format!("ls: invalid option -- '{ch}'\n");
                            let _ = context.stderr.write(message.as_bytes());
                            return Ok(ExitStatus::FAILURE);
                        }
                    }
                }
            } else {
                paths.push(argument.clone());
            }
        }

        if paths.is_empty() {
            paths.push(context.cwd.to_string());
        }

        let multiple = paths.len() > 1;
        let mut exit_status = ExitStatus::SUCCESS;

        for (index, path_str) in paths.iter().enumerate() {
            let path = context.resolve_path(path_str)?;
            let object = match context
                .os
                .engine()
                .lookup(Some(context.credentials.actor()), &path)
            {
                Ok(object) => object,
                Err(error) => {
                    let message = format!("ls: cannot access '{path_str}': {error}\n");
                    let _ = context.stderr.write(message.as_bytes());
                    exit_status = ExitStatus::FAILURE;
                    continue;
                }
            };

            // Try to list as directory; if it is a file, just print its name.
            let listed = context
                .os
                .engine()
                .list(Some(context.credentials.actor()), object);

            match listed {
                Ok(entries) => {
                    if multiple {
                        if index > 0 {
                            let _ = context.stdout.write(b"\n");
                        }
                        let header = format!("{path}:\n");
                        let _ = context.stdout.write(header.as_bytes());
                    }

                    let mut names: Vec<String> = entries
                        .into_iter()
                        .filter_map(|(name, child)| {
                            let display = name.as_str().to_owned();
                            if !show_all && display.starts_with('.') {
                                return None;
                            }
                            if long_format {
                                // Long format: we need metadata for each child to render mode.
                                let attrs = context.os.attrs(child).ok();
                                let line = if let Some(attrs) = attrs {
                                    format!(
                                        "{} {} {}\n",
                                        attrs.mode.to_symbolic(),
                                        attrs.gid.get(),
                                        display
                                    )
                                } else {
                                    format!("{display}\n")
                                };
                                Some(line)
                            } else {
                                Some(display)
                            }
                        })
                        .collect();
                    names.sort();
                    if long_format {
                        for line in names {
                            let _ = context.stdout.write(line.as_bytes());
                        }
                    } else {
                        // Columnar output, like real `ls`: sorted names
                        // filled column-major with a two-space gap.
                        let columns = column_width(context);
                        for line in columnar(&names, columns) {
                            let _ = context.stdout.write(line.as_bytes());
                        }
                    }
                }
                Err(engine::Error::NotADirectory(_)) => {
                    // It is a file: print its name.
                    let name = path.name().unwrap_or(path_str.as_str()).to_owned();
                    let _ = context.stdout.write(format!("{name}\n").as_bytes());
                }
                Err(error) => {
                    let message = format!("ls: cannot access '{path_str}': {error}\n");
                    let _ = context.stderr.write(message.as_bytes());
                    exit_status = ExitStatus::FAILURE;
                }
            }
        }

        Ok(exit_status)
    }
}

/// The output width used for columnar layout: `COLUMNS` from the
/// environment, falling back to 80.
fn column_width(context: &CommandContext<'_, '_, '_, '_>) -> usize {
    context
        .environment
        .get("COLUMNS")
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|columns| *columns > 0)
        .unwrap_or(80)
}

/// Arranges names into column-major rows, like real `ls`.
///
/// The column count is the largest that fits the width, and each column is
/// sized to its own widest entry (not a single global maximum), exactly as
/// real `ls` does — so rows pack densely and only wrap when a name would
/// cross the right edge.
fn columnar(names: &[String], width: usize) -> Vec<String> {
    if names.is_empty() {
        return Vec::new();
    }
    if width < 20 {
        // A very narrow output: one per line.
        return names.iter().map(|name| format!("{name}\n")).collect();
    }
    let gap = 2;
    // Try the densest column count first; column widths are per-column.
    let columns = (1..=names.len())
        .rev()
        .find(|columns| fits_width(names, *columns, width, gap))
        .unwrap_or(1);
    let rows = names.len().div_ceil(columns);
    // Per-column widths (column-major order).
    let mut col_widths = vec![0usize; columns];
    for (column, width) in col_widths.iter_mut().enumerate() {
        for row in 0..rows {
            let index = column * rows + row;
            if let Some(name) = names.get(index) {
                *width = (*width).max(name.chars().count());
            }
        }
    }
    let mut lines = Vec::new();
    for row in 0..rows {
        let mut line = String::new();
        for (column, col_width) in col_widths.iter().enumerate() {
            let index = column * rows + row;
            let Some(name) = names.get(index) else {
                continue;
            };
            line.push_str(name);
            if column + 1 < columns && index + rows < names.len() {
                line.push_str(&" ".repeat(*col_width + gap - name.chars().count()));
            }
        }
        line.push('\n');
        lines.push(line);
    }
    lines
}

/// Whether `columns` columns of `names` fit within `width`.
fn fits_width(names: &[String], columns: usize, width: usize, gap: usize) -> bool {
    let rows = names.len().div_ceil(columns);
    let mut total = 0usize;
    let mut non_empty = 0usize;
    for column in 0..columns {
        let mut col_max = 0usize;
        for row in 0..rows {
            let index = column * rows + row;
            if let Some(name) = names.get(index) {
                col_max = col_max.max(name.chars().count());
            }
        }
        if col_max > 0 {
            total += col_max;
            non_empty += 1;
        }
    }
    total + gap * non_empty.saturating_sub(1) <= width
}
