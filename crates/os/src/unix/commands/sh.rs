//! The `sh`/`bash` interpreter (spec §30).
//!
//! The base system ships a minimal POSIX-style interpreter as `/bin/sh` and
//! `/bin/bash`, so scripts execute through the same command runtime as
//! interactive commands (spec §30). It supports comments, quoting, `;`/`&&`/
//! `||` sequencing, and redirection; a full shell implementation from the
//! Shell layer can replace this binding later.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The minimal `sh` interpreter.
pub struct Sh;

impl Command for Sh {
    fn name(&self) -> &'static str {
        "sh"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let args = &context.argv[1..];
        if args.is_empty() {
            let _ = context.stderr.write(b"sh: missing script operand\n");
            return Ok(ExitStatus::FAILURE);
        }

        let (script, _script_args) = if args[0] == "-c" {
            let command = args.get(1).cloned().ok_or(OsError::MissingArgument {
                command: "sh".to_owned(),
                index: 2,
            })?;
            (command, &args[2..])
        } else {
            let path = context.resolve_path(&args[0])?;
            let object = context
                .os
                .engine()
                .lookup(Some(context.credentials.actor()), &path)?;
            let content = context
                .os
                .engine()
                .read(Some(context.credentials.actor()), object)?
                .unwrap_or_default();
            (String::from_utf8_lossy(&content).into_owned(), &args[1..])
        };

        let launcher = match context.launcher.as_mut() {
            Some(launcher) => &mut **launcher,
            None => {
                let _ = context.stderr.write(b"sh: no launcher available\n");
                return Ok(ExitStatus::FAILURE);
            }
        };
        crate::script::run_script(
            context.os,
            launcher,
            context.credentials,
            context.cwd,
            context.environment,
            context.stdin,
            context.stdout,
            context.stderr,
            &script,
        )
    }
}
