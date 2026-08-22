//! The `sleep` command: advances the virtual clock.
//!
//! Real `sleep` waits for wall time; a virtual machine has none, so the
//! observable effect is the clock itself: every later timestamp (`date`,
//! file mtimes, process start times) reflects the elapsed interval.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The `sleep` command.
pub struct Sleep;

impl Command for Sleep {
    fn name(&self) -> &'static str {
        "sleep"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let Some(argument) = context.argv.get(1) else {
            let _ = context
                .stderr
                .write(b"sleep: missing operand\nusage: sleep NUMBER[SUFFIX]\n");
            return Ok(ExitStatus::FAILURE);
        };
        let Some(seconds) = parse_duration(argument) else {
            let _ = context.stderr.write(
                format!(
                    "sleep: invalid time interval '{argument}'
"
                )
                .as_bytes(),
            );
            return Ok(ExitStatus::FAILURE);
        };
        context
            .os
            .engine()
            .advance_time(std::time::Duration::from_secs_f64(seconds));
        Ok(ExitStatus::SUCCESS)
    }
}

/// Parses `NUMBER[SUFFIX]` (s/m/h/d) into seconds; fractional seconds are
/// accepted (`sleep 0.5`), like the real tool.
fn parse_duration(argument: &str) -> Option<f64> {
    let (number, multiplier) = match argument.chars().last() {
        Some('s') => (&argument[..argument.len() - 1], 1.0),
        Some('m') => (&argument[..argument.len() - 1], 60.0),
        Some('h') => (&argument[..argument.len() - 1], 3600.0),
        Some('d') => (&argument[..argument.len() - 1], 86_400.0),
        _ => (argument, 1.0),
    };
    let value = number.trim().parse::<f64>().ok()?;
    if value < 0.0 {
        return None;
    }
    Some(value * multiplier)
}

#[cfg(test)]
mod tests {
    use super::parse_duration;

    #[test]
    fn parses_plain_and_suffixed_durations() {
        assert_eq!(parse_duration("5"), Some(5.0));
        assert_eq!(parse_duration("5s"), Some(5.0));
        assert_eq!(parse_duration("2m"), Some(120.0));
        assert_eq!(parse_duration("1h"), Some(3600.0));
        assert_eq!(parse_duration("1d"), Some(86_400.0));
        assert_eq!(parse_duration("0.5"), Some(0.5));
        assert_eq!(parse_duration("0"), Some(0.0));
        assert_eq!(parse_duration("fast"), None);
        assert_eq!(parse_duration("-1"), None);
    }
}
