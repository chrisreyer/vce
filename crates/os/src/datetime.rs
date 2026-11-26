//! Virtual time formatting (shared by `date`, the login banner, and
//! Windows `systeminfo`).
//!
//! Time formatting is OS-layer utility, not Unix- or Windows-specific: the
//! same civil-calendar math serves every flavor, so it lives here rather
//! than inside any one command or OS family.

use engine::Timestamp;

/// The weekday names, indexed by `(days_since_epoch + 4) mod 7`.
const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

/// The month names.
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Formats a timestamp with a `strftime`-style format supporting the common
/// directives: `%Y` `%m` `%d` `%H` `%I` `%M` `%S` `%p` `%a` `%b` `%s` `%Z`
/// `%%`, and GNU's `-` flag (`%-d`: no padding).
pub fn format_timestamp(timestamp: Timestamp, format: &str) -> String {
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
        let mut next = chars.next();
        let pad = next != Some('-');
        if !pad {
            next = chars.next();
        }
        let number = |value: u64| {
            if pad {
                format!("{value:02}")
            } else {
                value.to_string()
            }
        };
        match next {
            Some('Y') => out.push_str(&year.to_string()),
            Some('m') => out.push_str(&number(u64::from(month))),
            Some('d') => out.push_str(&number(u64::from(day))),
            Some('H') => out.push_str(&number(hour)),
            Some('I') => out.push_str(&number((hour + 11) % 12 + 1)),
            Some('p') => out.push_str(if hour < 12 { "AM" } else { "PM" }),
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

/// Days since the epoch of a civil date (the inverse of
/// [`civil_from_days`]; Howard Hinnant's algorithm).
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month = i64::from(month);
    let day_of_year =
        (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Parses `YYYY-MM-DD` to days since the epoch.
pub fn parse_date(text: &str) -> Option<i64> {
    let mut parts = text.split('-');
    let year = parts.next()?.parse().ok()?;
    let month = parts
        .next()?
        .parse()
        .ok()
        .filter(|m| (1..=12).contains(m))?;
    let day = parts
        .next()?
        .parse()
        .ok()
        .filter(|d| (1..=31).contains(d))?;
    parts
        .next()
        .is_none()
        .then(|| days_from_civil(year, month, day))
}

/// Formats days since the epoch with `format` (see [`format_timestamp`]).
pub fn format_day(day: i64, format: &str) -> String {
    format_timestamp(
        Timestamp::from_nanos(u64::try_from(day).unwrap_or(0) * 86_400_000_000_000),
        format,
    )
}

/// Converts days since the Unix epoch to `(year, month, day)`.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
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
        let nanos = 1_787_296_320_000_000_000u64;
        let formatted = format_timestamp(Timestamp::from_nanos(nanos), "%a %b %d %H:%M:%S %Y");
        assert_eq!(formatted, "Fri Aug 21 07:12:00 2026");
    }

    #[test]
    fn unix_epoch_seconds_directive() {
        let nanos = 1_000_000_000_000_000_000u64;
        assert_eq!(
            format_timestamp(Timestamp::from_nanos(nanos), "%s"),
            "1000000000"
        );
    }

    #[test]
    fn dates_parse_to_day_numbers() {
        assert_eq!(parse_date("1970-01-01"), Some(0));
        assert_eq!(parse_date("2026-08-20"), Some(20_685));
        assert_eq!(civil_from_days(20_685), (2026, 8, 20));
        assert_eq!(parse_date("2026-13-01"), None);
    }

    #[test]
    fn civil_days_round_trip() {
        // Day zero is 1970-01-01.
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        // A leap day: 2024-02-29.
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
    }
}
