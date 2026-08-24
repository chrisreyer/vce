//! The `find` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Recursively searches the virtual filesystem for paths matching a
/// predicate.
pub struct Find;

impl Command for Find {
    fn name(&self) -> &'static str {
        "find"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut name_pattern: Option<String> = None;
        let mut type_filter: Option<String> = None;
        let mut roots: Vec<String> = Vec::new();
        let mut index = 1;
        while index < context.argv.len() {
            match context.argv[index].as_str() {
                "-name" => {
                    index += 1;
                    name_pattern = context.argv.get(index).cloned();
                }
                "-type" => {
                    index += 1;
                    type_filter = context.argv.get(index).cloned();
                }
                "-print" => {}
                argument if argument.starts_with('-') => {
                    let _ = context
                        .stderr
                        .write(format!("find: invalid option -- {argument}\n").as_bytes());
                    let _ = context.stderr.write(
                        b"usage: find [-H | -L | -P] [-EXdsx] [-f path] path ... [expression]\n",
                    );
                    return Ok(ExitStatus::USAGE);
                }
                root => roots.push(root.to_owned()),
            }
            index += 1;
        }
        if roots.is_empty() {
            roots.push(".".to_owned());
        }

        let actor = Some(context.credentials.actor());
        let mut exit_status = ExitStatus::SUCCESS;
        for root in &roots {
            let path = context.resolve_path(root)?;
            if context.os.engine().lookup(actor, &path).is_err() {
                let _ = context
                    .stderr
                    .write(format!("find: '{root}': No such file or directory\n").as_bytes());
                exit_status = ExitStatus::FAILURE;
                continue;
            }
            // Paths print as given, relative to the working directory, not
            // as the absolute form they resolve to.
            let display = if root.starts_with('/') {
                root.clone()
            } else {
                root.trim_end_matches('/').to_owned()
            };
            self.walk(context, &path, &display, &name_pattern, &type_filter)?;
        }
        Ok(exit_status)
    }
}

impl Find {
    /// Walks one path, reporting per-entry errors instead of aborting the
    /// whole traversal (a single unreadable directory must not hide the
    /// rest of the tree).
    fn walk(
        &self,
        context: &mut CommandContext<'_, '_, '_, '_>,
        path: &engine::VirtualPath,
        display: &str,
        name_pattern: &Option<String>,
        type_filter: &Option<String>,
    ) -> Result<(), OsError> {
        let actor = Some(context.credentials.actor());
        let object = match context.os.engine().lookup(actor, path) {
            Ok(object) => object,
            Err(_) => {
                let _ = context
                    .stderr
                    .write(format!("find: '{display}': Permission denied\n").as_bytes());
                return Ok(());
            }
        };
        let is_directory = context.os.engine().children(actor, object).is_ok();

        let name = path
            .name()
            .map(str::to_owned)
            .unwrap_or_else(|| "/".to_owned());
        let matches = name_pattern
            .as_ref()
            .is_none_or(|pattern| glob_match(&name, pattern));
        let type_ok = match type_filter.as_deref() {
            None => true,
            Some("f") => !is_directory,
            Some("d") => is_directory,
            Some(other) => {
                let _ = context
                    .stderr
                    .write(format!("find: Unknown argument to -type: {other}\n").as_bytes());
                return Ok(());
            }
        };
        if matches && type_ok {
            let _ = context.stdout.write(format!("{display}\n").as_bytes());
        }

        if is_directory {
            let children = match context.os.engine().list(actor, object) {
                Ok(children) => children,
                Err(_) => {
                    let _ = context
                        .stderr
                        .write(format!("find: '{display}': Permission denied\n").as_bytes());
                    return Ok(());
                }
            };
            for (child_name, _) in children {
                let child = path.join(&child_name);
                let child_display = if display == "/" {
                    format!("/{child_name}")
                } else {
                    format!("{display}/{child_name}")
                };
                self.walk(context, &child, &child_display, name_pattern, type_filter)?;
            }
        }
        Ok(())
    }
}

/// Simple glob matching for `*` and `?`.
fn glob_match(text: &str, pattern: &str) -> bool {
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
