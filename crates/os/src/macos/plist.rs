//! A minimal XML property-list reader and writer.
//!
//! On macOS, plists are where preference and policy state lives:
//! `~/Library/Preferences/*.plist`, `/Library/Preferences/*.plist`,
//! `/System/Library/CoreServices/SystemVersion.plist`. The real files are
//! the XML plist form shown here; commands like `defaults`,
//! `socketfilterfw`, and `fdesetup` read and write them through this
//! helper, so the file a player can `cat` is the truth the command
//! reports.
//!
//! The supported value set — strings, integers, booleans, and
//! dictionaries — covers the state these commands carry.

use std::collections::BTreeMap;

/// One plist value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlistValue {
    /// A string value.
    String(String),
    /// An integer value.
    Integer(i64),
    /// A boolean value.
    Boolean(bool),
}

/// A plist dictionary: keys to values.
pub type PlistDict = BTreeMap<String, PlistValue>;

/// Parses a plist dictionary from its XML text.
///
/// Returns `None` when the text is not the plist shape this helper
/// writes (a `<dict>` of `<key>`/scalar pairs).
pub fn parse(text: &str) -> Option<PlistDict> {
    let mut dict = PlistDict::new();
    let mut keys = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '<' {
            continue;
        }
        let tag = read_tag(&mut chars);
        match tag.as_str() {
            "dict" | "/dict" | "plist" | "/plist" | "?xml" | "!DOCTYPE" | "/string" => {}
            "key" => {
                let value = read_content(&mut chars, "/key")?;
                keys.push(unescape_text(&value));
            }
            "string" => {
                let value = read_content(&mut chars, "/string")?;
                dict.insert(keys.pop()?, PlistValue::String(unescape_text(&value)));
            }
            "integer" => {
                let value = read_content(&mut chars, "/integer")?;
                dict.insert(keys.pop()?, PlistValue::Integer(value.parse().ok()?));
            }
            "true" | "true/" => {
                dict.insert(keys.pop()?, PlistValue::Boolean(true));
            }
            "false" | "false/" => {
                dict.insert(keys.pop()?, PlistValue::Boolean(false));
            }
            _ => {}
        }
    }
    Some(dict)
}

/// Renders a plist dictionary as XML text, in the standard plist shape.
pub fn render(dict: &PlistDict) -> String {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n");
    out.push_str("<plist version=\"1.0\">\n<dict>\n");
    for (key, value) in dict {
        out.push_str(&format!("\t<key>{}</key>\n", escape_text(key)));
        match value {
            PlistValue::String(text) => {
                out.push_str(&format!("\t<string>{}</string>\n", escape_text(text)));
            }
            PlistValue::Integer(number) => {
                out.push_str(&format!("\t<integer>{number}</integer>\n"))
            }
            PlistValue::Boolean(value) => out.push_str(if *value {
                "\t<true/>\n"
            } else {
                "\t<false/>\n"
            }),
        }
    }
    out.push_str("</dict>\n</plist>\n");
    out
}

fn escape_text(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn unescape_text(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Reads the raw text of the current `<tag ...>`.
fn read_tag(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> String {
    let mut tag = String::new();
    while let Some(ch) = chars.next() {
        match ch {
            '>' => break,
            ' ' => {
                // Attribute name="value" forms: skip to the closing `>`.
                for ch in chars.by_ref() {
                    if ch == '>' {
                        break;
                    }
                }
                break;
            }
            _ => tag.push(ch),
        }
    }
    tag.trim().to_owned()
}

/// Reads text content up to a closing tag (`/string`, `/key`, ...).
fn read_content(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    closing: &str,
) -> Option<String> {
    let mut content = String::new();
    while let Some(ch) = chars.next() {
        if ch == '<' {
            let tag = read_tag(chars);
            if tag == closing {
                return Some(content);
            }
        }
        content.push(ch);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_metacharacters_round_trip_in_keys_and_strings() {
        let expected = PlistDict::from([(
            "A&B <key>".to_owned(),
            PlistValue::String("VCE & API <smoke> \"quoted\" 'value'".to_owned()),
        )]);

        let rendered = render(&expected);
        assert!(rendered.contains("<key>A&amp;B &lt;key&gt;</key>"));
        assert!(
            rendered.contains("VCE &amp; API &lt;smoke&gt; &quot;quoted&quot; &apos;value&apos;")
        );
        assert_eq!(parse(&rendered), Some(expected));
    }
}
