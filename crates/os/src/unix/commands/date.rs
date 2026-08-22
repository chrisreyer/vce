//! The `date` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Prints the virtual time (the OS's boot time, since the virtual clock is
/// frozen until advanced).
pub struct Date;

impl Command for Date {
    fn name(&self) -> &'static str {
        "date"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        // The live virtual clock: `sleep` advances it, so `date` observes
        // the passage of virtual time.
        let timestamp = context.os.engine().time();
        let mut format_arg: Option<&str> = None;
        let mut saw_option = false;
        for argument in context.argv.iter().skip(1) {
            if let Some(format) = argument.strip_prefix('+') {
                format_arg = Some(format);
            } else if argument == "-u" || argument == "-n" {
                saw_option = true;
            } else {
                let _ = context.stderr.write(
                    format!(
                        "date: illegal option -- {}\n",
                        argument.trim_start_matches('-')
                    )
                    .as_bytes(),
                );
                let _ = context.stderr.write(b"usage: date [-jnRu] [-I[date|hours|minutes|seconds|ns]] [-f input_fmt]\n            [-z output_zone] [-r filename|seconds] [-v[+|-]val[y|m|w|d|H|M|S]]\n            [+output_fmt]\n");
                return Ok(ExitStatus::USAGE);
            }
        }
        let _ = saw_option;
        let format = format_arg.unwrap_or("%a %b %d %H:%M:%S UTC %Y");
        let _ = context.stdout.write(
            format!("{}\n", crate::datetime::format_timestamp(timestamp, format)).as_bytes(),
        );
        Ok(ExitStatus::SUCCESS)
    }
}

#[cfg(test)]
mod tests {
    use crate::datetime::format_timestamp;
    use engine::Timestamp;

    #[test]
    fn formats_a_known_instant() {
        // 2026-08-21 07:12:00 UTC
        let nanos = 1_787_296_320u64 * 1_000_000_000;
        assert_eq!(
            format_timestamp(Timestamp::from_nanos(nanos), "%a %b %d %H:%M:%S %Y"),
            "Fri Aug 21 07:12:00 2026"
        );
        assert_eq!(
            format_timestamp(Timestamp::from_nanos(nanos), "%s"),
            "1787296320"
        );
    }
}
