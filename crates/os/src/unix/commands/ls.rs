//! The `ls` command (spec §20, §24).
//!
//! Lists directory contents with the common BSD/macOS options: `-a`/`-A`
//! hidden entries, `-l` long format (mode, owner, group, size, mtime),
//! `-G` colorized output, `-F` classification markers, `-h` human sizes,
//! `-t`/`-S` sorting with `-r` reversal, `-R` recursion, `-d` directories
//! themselves, and `--color`.
//!
//! Hidden entries (names starting with `.`) are omitted unless `-a` is
//! given; `-A` includes them too (the virtual listings have no `.`/`..`
//! entries, so the two differ only there, as on real systems).

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The flags of one invocation.
#[derive(Clone, Copy, Default)]
struct LsFlags {
    show_all: bool,
    long_format: bool,
    color: bool,
    classify: bool,
    human: bool,
    by_time: bool,
    by_size: bool,
    reverse: bool,
    recursive: bool,
    directories_only: bool,
}

/// A real `ls` implementation.
pub struct Ls;

impl Command for Ls {
    fn name(&self) -> &'static str {
        "ls"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut flags = LsFlags::default();
        let mut paths: Vec<String> = Vec::new();
        let mut after_double_dash = false;
        for argument in context.argv.iter().skip(1) {
            if !after_double_dash && argument == "--" {
                after_double_dash = true;
            } else if !after_double_dash && argument.starts_with("--color") {
                flags.color = true;
            } else if !after_double_dash && argument.starts_with('-') && argument.len() > 1 {
                for ch in argument.chars().skip(1) {
                    match parse_flag(ch) {
                        Some(apply) => flags = apply(flags),
                        None => {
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
        let mut first = true;
        for path_str in paths {
            let path = match context.resolve_path(&path_str) {
                Ok(path) => path,
                Err(error) => {
                    let message = format!("ls: cannot access '{path_str}': {error}\n");
                    let _ = context.stderr.write(message.as_bytes());
                    exit_status = ExitStatus::FAILURE;
                    continue;
                }
            };
            let status = self.list_path(context, &flags, &path, &mut first, multiple)?;
            if !status.is_success() {
                exit_status = status;
            }
        }
        Ok(exit_status)
    }
}

impl Ls {
    /// Lists one path (recursing when `-R` asks): a file prints its name,
    /// a directory prints its entries, with a header only when the listing
    /// is one of several (like real `ls`).
    fn list_path(
        &self,
        context: &mut CommandContext<'_, '_, '_, '_>,
        flags: &LsFlags,
        path: &engine::VirtualPath,
        first: &mut bool,
        header: bool,
    ) -> Result<ExitStatus, OsError> {
        let actor = Some(context.credentials.actor());
        let engine = context.os.engine();
        let object = match engine.lookup(actor, path) {
            Ok(object) => object,
            Err(error) => {
                let message = format!("ls: cannot access '{}': {error}\n", path);
                let _ = context.stderr.write(message.as_bytes());
                return Ok(ExitStatus::FAILURE);
            }
        };
        let listed = engine.list(actor, object);
        let Ok(entries) = listed else {
            // A file: print its name (unless `-d` was asked).
            if !flags.directories_only {
                if !*first {
                    let _ = context.stdout.write(b"\n");
                }
                *first = false;
                let name = path.name().unwrap_or("").to_owned();
                let display = styled_name(context, flags, object, &name);
                let _ = context.stdout.write(format!("{display}\n").as_bytes());
            }
            return Ok(ExitStatus::SUCCESS);
        };

        if header && !*first {
            let _ = context.stdout.write(b"\n");
        }
        *first = false;
        if header {
            let _ = context.stdout.write(format!("{}:\n", path).as_bytes());
        }

        if !flags.directories_only {
            let children = render_entries(context, flags, path, entries)?;
            if flags.recursive {
                for (name, _) in children {
                    let child_path = path.join(&engine::Name::new(&name).expect("valid name"));
                    if let Ok(child) = engine.lookup(actor, &child_path)
                        && engine.list(actor, child).is_ok()
                    {
                        self.list_path(context, flags, &child_path, first, true)?;
                    }
                }
            }
        }
        Ok(ExitStatus::SUCCESS)
    }
}

/// Parses one short option into a flags transformation, or `None` when the
/// option is invalid.
fn parse_flag(ch: char) -> Option<fn(LsFlags) -> LsFlags> {
    match ch {
        'a' | 'A' => Some(|mut flags| {
            flags.show_all = true;
            flags
        }),
        'l' => Some(|mut flags| {
            flags.long_format = true;
            flags
        }),
        'G' => Some(|mut flags| {
            flags.color = true;
            flags
        }),
        'F' => Some(|mut flags| {
            flags.classify = true;
            flags
        }),
        'h' => Some(|mut flags| {
            flags.human = true;
            flags
        }),
        't' => Some(|mut flags| {
            flags.by_time = true;
            flags
        }),
        'S' => Some(|mut flags| {
            flags.by_size = true;
            flags
        }),
        'r' => Some(|mut flags| {
            flags.reverse = true;
            flags
        }),
        'R' => Some(|mut flags| {
            flags.recursive = true;
            flags
        }),
        'd' => Some(|mut flags| {
            flags.directories_only = true;
            flags
        }),
        '1' => Some(|flags| flags),
        _ => None,
    }
}

/// Renders the entries of a directory into the output, honoring the flags,
/// and returns the rendered names with their objects (for recursion).
fn render_entries(
    context: &mut CommandContext<'_, '_, '_, '_>,
    flags: &LsFlags,
    path: &engine::VirtualPath,
    entries: Vec<(engine::Name, engine::ObjectId)>,
) -> Result<Vec<(String, engine::ObjectId)>, OsError> {
    let actor = Some(context.credentials.actor());
    let engine = context.os.engine();
    let mut collected: Vec<(String, engine::ObjectId)> = entries
        .into_iter()
        .filter(|(name, _)| flags.show_all || !name.as_str().starts_with('.'))
        .map(|(name, object)| (name.as_str().to_owned(), object))
        .collect();
    if flags.by_time {
        collected.sort_by(|a, b| {
            let ma = engine
                .metadata(actor, a.1)
                .map(|metadata| metadata.modified().as_nanos())
                .unwrap_or(0);
            let mb = engine
                .metadata(actor, b.1)
                .map(|metadata| metadata.modified().as_nanos())
                .unwrap_or(0);
            mb.cmp(&ma)
        });
    } else if flags.by_size {
        collected.sort_by(|a, b| {
            let sa = engine.size(actor, a.1).unwrap_or(0);
            let sb = engine.size(actor, b.1).unwrap_or(0);
            sb.cmp(&sa)
        });
    } else {
        collected.sort_by(|a, b| a.0.cmp(&b.0));
    }
    if flags.reverse {
        collected.reverse();
    }

    if flags.long_format {
        for (name, object) in &collected {
            let line = long_line(context, flags, name, *object);
            let _ = context.stdout.write(line.as_bytes());
        }
    } else {
        let names: Vec<String> = collected
            .iter()
            .map(|(name, object)| styled_name(context, flags, *object, name))
            .collect();
        let width = context
            .environment
            .get("COLUMNS")
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|width| *width > 20)
            .unwrap_or(80);
        for line in columnar(&names, width) {
            let _ = context.stdout.write(format!("{line}\n").as_bytes());
        }
    }
    let _ = path;
    Ok(collected)
}

/// The classification marker for `-F`, if any.
fn classification_marker(
    context: &CommandContext<'_, '_, '_, '_>,
    object: engine::ObjectId,
) -> Option<char> {
    let actor = Some(context.credentials.actor());
    let engine = context.os.engine();
    if engine.list(actor, object).is_ok() {
        Some('/')
    } else if engine
        .check(actor, engine::Operation::Execute, object)
        .is_ok()
    {
        Some('*')
    } else {
        None
    }
}

/// The display form of a name: classification marker, then color.
fn styled_name(
    context: &CommandContext<'_, '_, '_, '_>,
    flags: &LsFlags,
    object: engine::ObjectId,
    name: &str,
) -> String {
    let mut display = name.to_owned();
    if flags.classify
        && let Some(marker) = classification_marker(context, object)
    {
        display.push(marker);
    }
    if flags.color {
        let actor = Some(context.credentials.actor());
        let engine = context.os.engine();
        if engine.list(actor, object).is_ok() {
            return format!("\x1b[34m{display}\x1b[0m");
        }
        if engine
            .check(actor, engine::Operation::Execute, object)
            .is_ok()
        {
            return format!("\x1b[32m{display}\x1b[0m");
        }
    }
    display
}

/// One long-format line: mode, links, owner, group, size, mtime, name.
fn long_line(
    context: &CommandContext<'_, '_, '_, '_>,
    flags: &LsFlags,
    name: &str,
    object: engine::ObjectId,
) -> String {
    let actor = Some(context.credentials.actor());
    let engine = context.os.engine();
    let attrs = context.os.attrs(object).ok();
    let metadata = engine.metadata(actor, object).ok();
    let size = engine.size(actor, object).unwrap_or(0);
    let owner = metadata
        .as_ref()
        .and_then(|metadata| metadata.owner())
        .and_then(|owner| {
            crate::unix::user::UserId::from_actor(owner).and_then(|uid| {
                context
                    .os
                    .users()
                    .get(uid)
                    .map(|user| user.name().to_owned())
            })
        })
        .unwrap_or_else(|| "?".to_owned());
    let gid = attrs
        .map(|attrs| attrs.gid)
        .unwrap_or(crate::unix::group::GroupId::ROOT);
    let group = context
        .os
        .groups()
        .get(gid)
        .map(|group| group.name().to_owned())
        .unwrap_or_else(|| "?".to_owned());
    let size_text = if flags.human {
        human_size(size)
    } else {
        size.to_string()
    };
    let mtime = metadata
        .as_ref()
        .map(|metadata| render_time(metadata.modified().as_nanos() / 1_000_000_000))
        .unwrap_or_default();
    let mode = attrs
        .map(|attrs| attrs.mode.to_symbolic())
        .unwrap_or_else(|| "----------".to_owned());
    format!("{mode} 1 {owner} {group} {size_text:>8} {mtime} {name}\n")
}

/// Renders a modification time like `ls`: `Aug 21 03:02`.
fn render_time(seconds: u64) -> String {
    let days = seconds / 86_400;
    let (_, month, day) = civil_from_days(days as i64);
    let hours = (seconds % 86_400) / 3_600;
    let minutes = (seconds % 3_600) / 60;
    let month_name = match month {
        1 => "Jan",
        2 => "Feb",
        3 => "Mar",
        4 => "Apr",
        5 => "May",
        6 => "Jun",
        7 => "Jul",
        8 => "Aug",
        9 => "Sep",
        10 => "Oct",
        11 => "Nov",
        _ => "Dec",
    };
    format!("{month_name} {day:2} {hours:02}:{minutes:02}")
}

/// Days since the Unix epoch to `(year, month, day)`.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { year + 1 } else { year };
    (year, month, day)
}

/// Human-readable sizes (`-h`): `1K`, `1.5M`, ...
fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "K", "M", "G", "T"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes}B")
    } else {
        format!("{value:.1}{}", UNITS[unit])
    }
}

/// Renders columnar output like real `ls`: names filled column-major with
/// a two-space gap, as many columns as fit the width.
fn columnar(names: &[String], width: usize) -> Vec<String> {
    let max_name = names.iter().map(String::len).max().unwrap_or(0);
    let gap = 2;
    let columns = ((width + gap) / (max_name + gap)).max(1);
    let rows = names.len().div_ceil(columns).max(1);
    let mut lines = Vec::new();
    for row in 0..rows {
        let mut line = String::new();
        for column in 0..columns {
            let index = row + column * rows;
            if index < names.len() {
                if !line.is_empty() {
                    line.push_str(&" ".repeat(gap));
                }
                line.push_str(&names[index]);
            }
        }
        lines.push(line);
    }
    lines
}
