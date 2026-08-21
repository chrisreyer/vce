//! The `printf` command.
//!
//! Formats and prints data like the real tool: escape sequences in the
//! format string (`\n`, `\t`, `\x41`, octal, ...), and conversions
//! `%s`, `%d`/`%i`, `%u`, `%o`, `%x`/`%X`, `%c`, `%b`, `%f`, and `%%`,
//! with flags, field widths, and precisions. The format is replayed once
//! per surplus argument, as in the C library.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Formats and prints data, like real `printf`.
pub struct Printf;

impl Command for Printf {
    fn name(&self) -> &'static str {
        "printf"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let Some(format) = context.argv.get(1) else {
            let _ = context.stderr.write(b"printf: missing format\n");
            return Ok(ExitStatus::USAGE);
        };
        let args: Vec<String> = context.argv[2..].to_vec();
        let mut output = String::new();
        if args.is_empty() {
            output.push_str(&render_format(format, &[]).0);
        } else {
            // The format replays, advancing by the conversions each pass
            // consumed, as the C library does.
            let mut start = 0usize;
            while start < args.len() {
                let (rendered, consumed) = render_format(format, &args[start..]);
                output.push_str(&rendered);
                start += consumed.max(1);
            }
        }
        let _ = context.stdout.write(output.as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}

/// Renders the format string once, consuming conversion arguments from
/// `args` (taken from the front, as the C library does). Returns the
/// rendered text and the number of arguments consumed.
fn render_format(format: &str, args: &[String]) -> (String, usize) {
    let mut out = String::new();
    let mut arg_index = 0usize;
    let chars: Vec<char> = format.chars().collect();
    let mut index = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        if ch == '\\' {
            index += 1;
            if index >= chars.len() {
                break;
            }
            out.push_str(&render_escape(&chars, &mut index));
            continue;
        }
        if ch != '%' {
            out.push(ch);
            index += 1;
            continue;
        }
        index += 1;
        // A `%%` is a literal percent.
        if index < chars.len() && chars[index] == '%' {
            out.push('%');
            index += 1;
            continue;
        }
        let conversion = parse_conversion(&chars, &mut index);
        let value = args.get(arg_index).map(String::as_str).unwrap_or("");
        arg_index += 1;
        out.push_str(&render_conversion(&conversion, value));
    }
    (out, arg_index)
}

/// Renders a backslash escape starting after the `\`.
fn render_escape(chars: &[char], index: &mut usize) -> String {
    let ch = chars[*index];
    *index += 1;
    let simple = match ch {
        'a' => Some('\u{7}'),
        'b' => Some('\u{8}'),
        'f' => Some('\u{c}'),
        'n' => Some('\n'),
        'r' => Some('\r'),
        't' => Some('\t'),
        'v' => Some('\u{b}'),
        '\\' => Some('\\'),
        '\'' => Some('\''),
        '"' => Some('"'),
        _ => None,
    };
    if let Some(character) = simple {
        return character.to_string();
    }
    if ch == 'x' {
        let mut hex = String::new();
        while *index < chars.len() && hex.len() < 2 && chars[*index].is_ascii_hexdigit() {
            hex.push(chars[*index]);
            *index += 1;
        }
        if !hex.is_empty() {
            return u8::from_str_radix(&hex, 16)
                .map(|byte| (byte as char).to_string())
                .unwrap_or_default();
        }
        return "\\x".to_owned();
    }
    if ch.is_ascii_digit() && ch != '0' || ch == '0' {
        // Octal, up to three digits.
        let mut octal = String::new();
        octal.push(ch);
        while *index < chars.len() && octal.len() < 3 && ('0'..='7').contains(&chars[*index]) {
            octal.push(chars[*index]);
            *index += 1;
        }
        return u8::from_str_radix(&octal, 8)
            .map(|byte| (byte as char).to_string())
            .unwrap_or_default();
    }
    format!("\\{ch}")
}

/// The parsed pieces of one `%` conversion.
struct Conversion {
    /// The flags (`-`, `+`, ` `, `0`, `#`).
    flags: String,
    /// The field width, or `None` when absent.
    width: Option<usize>,
    /// The precision, or `None` when absent.
    precision: Option<usize>,
    /// The conversion character.
    spec: char,
}

/// Parses one conversion starting at `index` (positioned just after `%`),
/// advancing `index` past the conversion character.
fn parse_conversion(chars: &[char], index: &mut usize) -> Conversion {
    let mut flags = String::new();
    while *index < chars.len() && "-+ #0".contains(chars[*index]) {
        flags.push(chars[*index]);
        *index += 1;
    }
    let mut width: Option<usize> = None;
    while *index < chars.len() && chars[*index].is_ascii_digit() {
        width = Some(width.unwrap_or(0) * 10 + chars[*index].to_digit(10).unwrap_or(0) as usize);
        *index += 1;
    }
    let mut precision: Option<usize> = None;
    if *index < chars.len() && chars[*index] == '.' {
        *index += 1;
        let mut digits = String::new();
        while *index < chars.len() && chars[*index].is_ascii_digit() {
            digits.push(chars[*index]);
            *index += 1;
        }
        precision = digits.parse().ok();
    }
    let spec = chars.get(*index).copied().unwrap_or('%');
    if spec != '%' {
        *index += 1;
    }
    Conversion {
        flags,
        width,
        precision,
        spec,
    }
}

/// Renders one conversion against one argument value.
fn render_conversion(conversion: &Conversion, value: &str) -> String {
    let rendered = match conversion.spec {
        's' => apply_precision(value, conversion.precision),
        'c' => value.chars().next().map(String::from).unwrap_or_default(),
        'b' => {
            // `%b` interprets escapes in the argument itself.
            let chars: Vec<char> = value.chars().collect();
            let mut out = String::new();
            let mut index = 0usize;
            while index < chars.len() {
                if chars[index] == '\\' && index + 1 < chars.len() {
                    index += 1;
                    out.push_str(&render_escape(&chars, &mut index));
                } else {
                    out.push(chars[index]);
                    index += 1;
                }
            }
            out
        }
        'd' | 'i' => {
            let number = value.parse::<i64>().unwrap_or(0);
            format_integer(number, 10, false, false, &conversion.flags)
        }
        'u' => {
            let number = value.parse::<u64>().unwrap_or(0);
            format_integer(number as i64, 10, false, true, &conversion.flags)
        }
        'o' => {
            let number = value.parse::<u64>().unwrap_or(0);
            format_integer(
                number as i64,
                8,
                conversion.flags.contains('#'),
                true,
                &conversion.flags,
            )
        }
        'x' => {
            let number = value.parse::<u64>().unwrap_or(0);
            format_integer(
                number as i64,
                16,
                conversion.flags.contains('#'),
                true,
                &conversion.flags,
            )
        }
        'X' => {
            let number = value.parse::<u64>().unwrap_or(0);
            format_integer(
                number as i64,
                16,
                conversion.flags.contains('#'),
                true,
                &conversion.flags,
            )
            .to_uppercase()
        }
        'f' => {
            let number = value.parse::<f64>().unwrap_or(0.0);
            let precision = conversion.precision.unwrap_or(6);
            format!("{number:.precision$}")
        }
        '%' => "%".to_owned(),
        other => format!("%{other}"),
    };
    apply_width(&rendered, conversion)
}

/// Applies the precision for `%s`: truncation.
fn apply_precision(value: &str, precision: Option<usize>) -> String {
    match precision {
        Some(limit) => value.chars().take(limit).collect(),
        None => value.to_owned(),
    }
}

/// Renders an integer in a base, with optional `0` prefix, sign handling,
/// and the `+`/space flags.
fn format_integer(
    number: i64,
    base: u32,
    zero_prefix: bool,
    unsigned: bool,
    flags: &str,
) -> String {
    let value = if unsigned {
        number as u64
    } else {
        number.unsigned_abs()
    };
    let mut body = match base {
        8 => format!("{value:o}"),
        16 => format!("{value:x}"),
        _ => value.to_string(),
    };
    if zero_prefix && body != "0" {
        body = format!("0{body}");
    }
    let mut out = String::new();
    if !unsigned && number < 0 {
        out.push('-');
    } else if !unsigned && flags.contains('+') {
        out.push('+');
    } else if !unsigned && flags.contains(' ') {
        out.push(' ');
    }
    out.push_str(&body);
    out
}

/// Applies the field width and flags to a rendered conversion.
fn apply_width(rendered: &str, conversion: &Conversion) -> String {
    let Some(width) = conversion.width else {
        return rendered.to_owned();
    };
    let len = rendered.chars().count();
    if len >= width {
        return rendered.to_owned();
    }
    let padding = " ".repeat(width - len);
    if conversion.flags.contains('-') {
        format!("{rendered}{padding}")
    } else if conversion.flags.contains('0') && !conversion.flags.contains('-') {
        // Zero padding goes after any sign character.
        let sign = rendered
            .chars()
            .next()
            .filter(|ch| matches!(ch, '+' | '-' | ' '))
            .map(String::from)
            .unwrap_or_default();
        let rest = &rendered[sign.len()..];
        format!("{sign}{}{rest}", "0".repeat(width - len))
    } else {
        format!("{padding}{rendered}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_are_interpreted() {
        assert_eq!(render_format("a\\nb\\t\\\\", &[]).0, "a\nb\t\\");
        assert_eq!(render_format("\\x41\\x42", &[]).0, "AB");
        assert_eq!(render_format("\\101\\102", &[]).0, "AB");
        assert_eq!(render_format("\\0", &[]).0, "\0");
    }

    #[test]
    fn conversions_match_c_library() {
        assert_eq!(
            render_format("a=%s b=%d", &["x".to_owned(), "42".to_owned()]).0,
            "a=x b=42"
        );
        assert_eq!(render_format("%05.2f", &["3.14159".to_owned()]).0, "03.14");
        assert_eq!(
            render_format("%x|%o", &["255".to_owned(), "8".to_owned()]).0,
            "ff|10"
        );
        assert_eq!(
            render_format("%u|%X", &["255".to_owned(), "255".to_owned()]).0,
            "255|FF"
        );
        assert_eq!(
            render_format(
                "%d|%+d|% d",
                &["7".to_owned(), "7".to_owned(), "7".to_owned()]
            )
            .0,
            "7|+7| 7"
        );
        assert_eq!(
            render_format("%4d|%-4d|", &["7".to_owned(), "7".to_owned()]).0,
            "   7|7   |"
        );
        assert_eq!(render_format("%s", &["hello".to_owned()]).0, "hello");
        assert_eq!(render_format("%.3s", &["hello".to_owned()]).0, "hel");
        assert_eq!(render_format("%%", &[]).0, "%");
        assert_eq!(render_format("%c", &["abc".to_owned()]).0, "a");
        assert_eq!(render_format("%b", &["a\\nb".to_owned()]).0, "a\nb");
    }

    #[test]
    fn format_replays_for_each_argument() {
        // One pass consumes one argument; the execute loop replays.
        let (rendered, consumed) = render_format("%s\n", &["a".to_owned(), "b".to_owned()]);
        assert_eq!(rendered, "a\n");
        assert_eq!(consumed, 1);
        // Two conversions consume two arguments in one pass.
        let (rendered, consumed) = render_format("%s %s\n", &["a".to_owned(), "b".to_owned()]);
        assert_eq!(rendered, "a b\n");
        assert_eq!(consumed, 2);
    }
}
