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
        let timestamp = context.os.boot_time();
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
        let _ = context
            .stdout
            .write(format!("{}\n", format_timestamp(timestamp, format)).as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}

/// The weekday names, indexed by `(days_since_epoch + 4) mod 7`.
const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

/// The month names.
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Formats a timestamp with a `strftime`-style format supporting the common
/// directives: `%Y` `%m` `%d` `%H` `%M` `%S` `%a` `%b` `%s` `%%`.
pub fn format_timestamp(timestamp: engine::Timestamp, format: &str) -> String {
    let seconds = timestamp.as_nanos() / 1_000_000_000;
    let days = seconds / 86_400;
    let seconds_of_day = seconds % 86_400;

    let z = i64::try_from(days).unwrap_or(0);
    let (year, month, day) = civil_from_days(z);
    let weekday = WEEKDAYS[usize::try_from((z + 4).rem_euclid(7)).unwrap_or(0)];
    let month_name = MONTHS[(month - 1) as usize];

    let hour = seconds_of_day / 3600;
    let minute = (seconds_of_day % 3600) / 60;
    let second = seconds_of_day % 60;

    let mut out = String::new();
    let mut chars = format.chars();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('Y') => out.push_str(&year.to_string()),
            Some('m') => out.push_str(&format!("{month:02}")),
            Some('d') => out.push_str(&format!("{day:02}")),
            Some('H') => out.push_str(&format!("{hour:02}")),
            Some('M') => out.push_str(&format!("{minute:02}")),
            Some('S') => out.push_str(&format!("{second:02}")),
            Some('a') => out.push_str(weekday),
            Some('b') => out.push_str(month_name),
            Some('s') => out.push_str(&seconds.to_string()),
            Some('%') => out.push('%'),
            Some('Z') => out.push_str("UTC"),
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    out
}

/// Converts days since the Unix epoch to `(year, month, day)`.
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

#[cfg(test)]
mod tests {
    use super::*;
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
