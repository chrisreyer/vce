//! The `true`, `false`, and `test`/`[` commands.
//!
//! These are the classic condition primitives scripts depend on: `true` and
//! `false` return fixed statuses (their only observable behavior), and
//! `test` evaluates file and string expressions against real virtual state.

use engine::Operation;

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Succeeds unconditionally.
pub struct True;

impl Command for True {
    fn name(&self) -> &'static str {
        "true"
    }

    fn execute(
        &self,
        _context: &mut CommandContext<'_, '_, '_, '_>,
    ) -> Result<ExitStatus, OsError> {
        Ok(ExitStatus::SUCCESS)
    }
}

/// Fails unconditionally.
pub struct False;

impl Command for False {
    fn name(&self) -> &'static str {
        "false"
    }

    fn execute(
        &self,
        _context: &mut CommandContext<'_, '_, '_, '_>,
    ) -> Result<ExitStatus, OsError> {
        Ok(ExitStatus::FAILURE)
    }
}

/// Evaluates a test expression (`test` and `[`).
pub struct Test;

impl Command for Test {
    fn name(&self) -> &'static str {
        "test"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut args: Vec<String> = context.argv.iter().skip(1).cloned().collect();
        if context.argv[0] == "[" {
            match args.pop() {
                Some(closing) if closing == "]" => {}
                _ => {
                    let _ = context.stderr.write(b"[: missing `]'\n");
                    return Ok(ExitStatus::USAGE);
                }
            }
        }
        let truth = evaluate(context, &args)?;
        Ok(if truth {
            ExitStatus::SUCCESS
        } else {
            ExitStatus::FAILURE
        })
    }
}

/// Evaluates a test expression against virtual state.
fn evaluate(
    context: &mut CommandContext<'_, '_, '_, '_>,
    args: &[String],
) -> Result<bool, OsError> {
    if args.is_empty() {
        return Ok(false);
    }
    if args[0] == "!" {
        if args.len() == 1 {
            return Ok(false);
        }
        return Ok(!evaluate(context, &args[1..])?);
    }
    if args.len() == 1 {
        // A bare string is true when non-empty.
        return Ok(!args[0].is_empty());
    }
    if args.len() == 2 {
        return match args[0].as_str() {
            "-z" => Ok(args[1].is_empty()),
            "-n" => Ok(!args[1].is_empty()),
            "-e" => exists(context, &args[1]),
            "-f" => file_test(context, &args[1], false),
            "-d" => file_test(context, &args[1], true),
            "-r" | "-w" | "-x" => permission_test(context, &args[1], &args[0]),
            _ => Ok(false),
        };
    }
    if args.len() == 3 {
        return match args[1].as_str() {
            "=" => Ok(args[0] == args[2]),
            "!=" => Ok(args[0] != args[2]),
            _ => Ok(false),
        };
    }
    Ok(false)
}

/// Whether a path exists in the virtual filesystem.
fn exists(context: &mut CommandContext<'_, '_, '_, '_>, path: &str) -> Result<bool, OsError> {
    let path = context.resolve_path(path)?;
    Ok(context
        .os
        .engine()
        .lookup(Some(context.credentials.actor()), &path)
        .is_ok())
}

/// Whether a path is a file (`-f`) or directory (`-d`).
fn file_test(
    context: &mut CommandContext<'_, '_, '_, '_>,
    path: &str,
    expect_directory: bool,
) -> Result<bool, OsError> {
    let path = context.resolve_path(path)?;
    let object = match context
        .os
        .engine()
        .lookup(Some(context.credentials.actor()), &path)
    {
        Ok(object) => object,
        Err(_) => return Ok(false),
    };
    let is_directory = context
        .os
        .engine()
        .children(Some(context.credentials.actor()), object)
        .is_ok();
    Ok(if expect_directory {
        is_directory
    } else {
        !is_directory
    })
}

/// Whether the actor may perform the operation on a path.
fn permission_test(
    context: &mut CommandContext<'_, '_, '_, '_>,
    path: &str,
    operation: &str,
) -> Result<bool, OsError> {
    let path = context.resolve_path(path)?;
    let object = match context
        .os
        .engine()
        .lookup(Some(context.credentials.actor()), &path)
    {
        Ok(object) => object,
        Err(_) => return Ok(false),
    };
    let operation = match operation {
        "-r" => Operation::Read,
        "-w" => Operation::Write,
        "-x" => Operation::Execute,
        _ => return Ok(false),
    };
    Ok(context
        .os
        .engine()
        .check(Some(context.credentials.actor()), operation, object)
        .is_ok())
}
