//! The `seq` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Prints a sequence of numbers.
pub struct Seq;

impl Command for Seq {
    fn name(&self) -> &'static str {
        "seq"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let args: Vec<&String> = context.argv.iter().skip(1).collect();
        if args
            .iter()
            .any(|argument| argument.starts_with('-') && argument.len() > 1)
        {
            let _ = context.stderr.write(
                b"usage: seq [-w] [-f format] [-s string] [-t string] [first [incr]] last\n",
            );
            return Ok(ExitStatus::USAGE);
        }
        let (first, last, step) = match args.as_slice() {
            [last] => (1i64, parse(last)?, 1i64),
            [first, last] => (parse(first)?, parse(last)?, 1i64),
            [first, step, last] => (parse(first)?, parse(last)?, parse(step)?),
            _ => {
                let _ = context
                    .stderr
                    .write(b"seq: usage: seq [FIRST [INCREMENT]] LAST\n");
                return Ok(ExitStatus::USAGE);
            }
        };
        if step == 0 {
            let _ = context.stderr.write(b"seq: increment must not be zero\n");
            return Ok(ExitStatus::USAGE);
        }
        let mut value = first;
        if step > 0 {
            while value <= last {
                let _ = context.stdout.write(format!("{value}\n").as_bytes());
                value = value.saturating_add(step);
            }
        } else {
            while value >= last {
                let _ = context.stdout.write(format!("{value}\n").as_bytes());
                value = value.saturating_sub(step.unsigned_abs() as i64);
            }
        }
        Ok(ExitStatus::SUCCESS)
    }
}

fn parse(value: &str) -> Result<i64, OsError> {
    value
        .parse::<i64>()
        .map_err(|_| OsError::InvalidPathArgument(value.to_owned()))
}
