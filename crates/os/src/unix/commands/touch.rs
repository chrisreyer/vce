//! The `touch` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::mode::FileMode;

/// Updates timestamps, creating the file when it does not exist.
pub struct Touch;

impl Command for Touch {
    fn name(&self) -> &'static str {
        "touch"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if context.argv.len() < 2 {
            let _ = context.stderr.write(b"touch: missing file operand\n");
            return Ok(ExitStatus::USAGE);
        }

        let mut exit_status = ExitStatus::SUCCESS;
        for path_str in context.argv.iter().skip(1) {
            if path_str.starts_with('-') {
                let _ = context
                    .stderr
                    .write(format!("touch: invalid option -- {path_str}\n").as_bytes());
                let _ = context.stderr.write(b"usage: touch [-A [-][[hh]mm]SS] [-achm] [-r file] [-t [[CC]YY]MMDDhhmm[.SS]]\n       [-d YYYY-MM-DDThh:mm:SS[.frac][tz]] file ...\n");
                exit_status = ExitStatus::USAGE;
                continue;
            }
            let path = match context.resolve_path(path_str) {
                Ok(path) => path,
                Err(error) => {
                    let _ = context
                        .stderr
                        .write(format!("touch: cannot touch '{path_str}': {error}\n").as_bytes());
                    exit_status = ExitStatus::FAILURE;
                    continue;
                }
            };
            match context
                .os
                .engine()
                .lookup(Some(context.credentials.actor()), &path)
            {
                Ok(object) => {
                    if let Err(error) = context
                        .os
                        .engine()
                        .touch(Some(context.credentials.actor()), object)
                    {
                        let _ = context.stderr.write(
                            format!("touch: cannot touch '{path_str}': {error}\n").as_bytes(),
                        );
                        exit_status = ExitStatus::FAILURE;
                    }
                }
                Err(_) => {
                    // Create the file, empty, owned by the session.
                    let parent_path = match path.parent() {
                        Some(parent) => parent.clone(),
                        None => {
                            let _ = context
                                .stderr
                                .write(format!("touch: cannot touch '{path_str}'\n").as_bytes());
                            exit_status = ExitStatus::FAILURE;
                            continue;
                        }
                    };
                    let name_str = match path.name() {
                        Some(name) => name.to_owned(),
                        None => {
                            let _ = context
                                .stderr
                                .write(format!("touch: cannot touch '{path_str}'\n").as_bytes());
                            exit_status = ExitStatus::FAILURE;
                            continue;
                        }
                    };
                    let parent = match context
                        .os
                        .engine()
                        .lookup(Some(context.credentials.actor()), &parent_path)
                    {
                        Ok(parent) => parent,
                        Err(error) => {
                            let _ = context.stderr.write(
                                format!("touch: cannot touch '{path_str}': {error}\n").as_bytes(),
                            );
                            exit_status = ExitStatus::FAILURE;
                            continue;
                        }
                    };
                    let name = match engine::Name::new(&name_str) {
                        Ok(name) => name,
                        Err(error) => {
                            let _ = context.stderr.write(
                                format!("touch: cannot touch '{path_str}': {error}\n").as_bytes(),
                            );
                            exit_status = ExitStatus::FAILURE;
                            continue;
                        }
                    };
                    if let Err(error) = context.os.create_file(
                        context.credentials,
                        parent,
                        name,
                        Some(Vec::new()),
                        FileMode::FILE_644,
                    ) {
                        let _ = context.stderr.write(
                            format!("touch: cannot touch '{path_str}': {error}\n").as_bytes(),
                        );
                        exit_status = ExitStatus::FAILURE;
                    }
                }
            }
        }
        Ok(exit_status)
    }
}
