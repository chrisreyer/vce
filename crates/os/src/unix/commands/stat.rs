//! The `stat` command: report authoritative file metadata.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::attrs::UnixAttrs;

/// Displays file status in GNU-compatible custom formats.
pub struct Stat;

impl Command for Stat {
    fn name(&self) -> &'static str {
        "stat"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut format: Option<&str> = None;
        let mut paths = Vec::new();
        let mut args = context.argv.iter().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-c" | "--format" => format = args.next().map(String::as_str),
                value if value.starts_with("--format=") => {
                    format = value.split_once('=').map(|(_, value)| value)
                }
                value if value.starts_with('-') => {
                    let _ = context
                        .stderr
                        .write(format!("stat: invalid option -- '{value}'\n").as_bytes());
                    return Ok(ExitStatus::USAGE);
                }
                value => paths.push(value),
            }
        }
        if paths.is_empty() {
            let _ = context.stderr.write(b"stat: missing operand\n");
            return Ok(ExitStatus::USAGE);
        }

        // File metadata is public independently of file contents on Unix.
        // The Engine's generic lookup operation is content-oriented, so the
        // OS performs this metadata lookup through its privileged view.
        let actor = Some(crate::unix::user::UserId::ROOT.actor_id());
        let mut status = ExitStatus::SUCCESS;
        for raw_path in paths {
            let path = context.resolve_path(raw_path)?;
            let object = match context.os.engine().lookup_no_follow(actor, &path) {
                Ok(object) => object,
                Err(_) => {
                    let _ = context.stderr.write(
                        format!("stat: cannot statx '{raw_path}': No such file or directory\n")
                            .as_bytes(),
                    );
                    status = ExitStatus::FAILURE;
                    continue;
                }
            };
            let metadata = context.os.engine().metadata(actor, object)?;
            let attrs = UnixAttrs::from_authorization(metadata.authorization())
                .map_err(|reason| OsError::InvalidUnixAttrs(object, reason))?;
            let size = context.os.engine().size(actor, object)?;
            let owner = metadata
                .owner()
                .and_then(crate::unix::user::UserId::from_actor)
                .and_then(|uid| context.os.users().get(uid));
            let group = context.os.groups().get(attrs.gid);
            let kind = if context.os.engine().list(actor, object).is_ok() {
                "directory"
            } else if context
                .os
                .engine()
                .read_link(actor, object)
                .ok()
                .flatten()
                .is_some()
            {
                "symbolic link"
            } else {
                "regular file"
            };
            let rendered = match format {
                Some(format) => StatView {
                    name: &path.to_string(),
                    size,
                    attrs,
                    owner_id: metadata.owner().map_or(0, |id| id.get()),
                    owner: owner.as_ref().map(|u| u.name()),
                    group: group.as_ref().map(|g| g.name()),
                    kind,
                }
                .render(format),
                None => format!(
                    "  File: {}\n  Size: {}\tType: {}\nAccess: ({:04o})  Uid: ({:5}/{:8})   Gid: ({:5}/{:8})\n",
                    path,
                    size,
                    kind,
                    attrs.mode.bits(),
                    metadata.owner().map_or(0, |id| id.get()),
                    owner.as_ref().map_or("UNKNOWN", |u| u.name()),
                    attrs.gid.get(),
                    group.as_ref().map_or("UNKNOWN", |g| g.name()),
                ),
            };
            let _ = context.stdout.write(rendered.as_bytes());
            if format.is_some() && !rendered.ends_with('\n') {
                let _ = context.stdout.write(b"\n");
            }
        }
        Ok(status)
    }
}

struct StatView<'a> {
    name: &'a str,
    size: u64,
    attrs: UnixAttrs,
    owner_id: u64,
    owner: Option<&'a str>,
    group: Option<&'a str>,
    kind: &'a str,
}

impl StatView<'_> {
    fn render(&self, format: &str) -> String {
        let type_char = match self.kind {
            "directory" => 'd',
            "symbolic link" => 'l',
            _ => '-',
        };
        let mut result = format.to_owned();
        for (token, value) in [
            ("%a", format!("{:o}", self.attrs.mode.bits())),
            (
                "%A",
                format!("{type_char}{}", self.attrs.mode.to_symbolic()),
            ),
            ("%u", self.owner_id.to_string()),
            ("%U", self.owner.unwrap_or("UNKNOWN").to_owned()),
            ("%g", self.attrs.gid.get().to_string()),
            ("%G", self.group.unwrap_or("UNKNOWN").to_owned()),
            ("%s", self.size.to_string()),
            ("%n", self.name.to_owned()),
            ("%F", self.kind.to_owned()),
        ] {
            result = result.replace(token, &value);
        }
        result.replace("%%", "%")
    }
}
