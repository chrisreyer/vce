//! Windows path conventions.
//!
//! Windows paths use backslashes and drive prefixes; the engine's internal
//! form uses `/` with no drive. This module is the single translation
//! between the two, shared by the commands and the PowerShell shell.

/// Normalizes a Windows path (`C:\Windows\...`) into the engine's internal
/// form (`/Windows/...`): backslashes become slashes, a drive prefix is
/// dropped, and trailing separators are trimmed.
pub fn normalize(path: &str) -> String {
    let mut normalized = path.replace('\\', "/");
    if normalized.len() >= 2
        && normalized.as_bytes()[0].is_ascii_alphabetic()
        && normalized.as_bytes()[1] == b':'
    {
        normalized.drain(..2);
    }
    if normalized.is_empty() {
        return "/".to_owned();
    }
    let trimmed = normalized.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// The display form of an engine path: `C:\Users\Rey`.
pub fn display(path: &engine::VirtualPath) -> String {
    let mut display = "C:".to_owned();
    for segment in path.segments() {
        display.push('\\');
        display.push_str(segment);
    }
    display
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_backslashes_and_drive_prefixes() {
        assert_eq!(normalize("C:\\Windows\\System32"), "/Windows/System32");
        assert_eq!(normalize("C:/Windows/System32"), "/Windows/System32");
        assert_eq!(normalize("\\Windows\\System32\\"), "/Windows/System32");
        assert_eq!(normalize("Windows\\System32"), "Windows/System32");
    }

    #[test]
    fn displays_with_a_drive_prefix() {
        let path: engine::VirtualPath = "/Users/Rey".parse().unwrap();
        assert_eq!(display(&path), "C:\\Users\\Rey");
    }
}
