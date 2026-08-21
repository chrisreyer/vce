//! The `nano` editor (spec §32, §52).
//!
//! A nano-flavored editor with the real nano chrome: the title bar
//! (`GNU nano 2.0.6  File: <name>` with a `Modified` marker after edits),
//! the edit window, the status bar (`[ Line 1/1 Col 1/1 Char: 1/1 ]`,
//! `[ Wrote N lines ]`, and the `^C` position report), and the two-line
//! help bar with all ten shortcuts, shortcut keys highlighted in reverse
//! video — the same layout as the nano 2.x macOS ships.
//!
//! Keys edit the buffer (characters, Enter, Backspace, arrows), `^O` writes
//! the file, `^X` exits, and `^C` reports the cursor position. When no
//! terminal is present, it falls back to reading stdin until EOF and
//! writing that content to the file.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The editor's reported version.
const NANO_VERSION: &str = "2.0.6";

/// The shortcut pairs of the first help line, like real nano.
const HELP_FIRST: [(&str, &str); 5] = [
    ("^G", "Get Help"),
    ("^O", "WriteOut"),
    ("^R", "Read File"),
    ("^Y", "Prev Page"),
    ("^X", "Exit"),
];

/// The shortcut pairs of the second help line, like real nano.
const HELP_SECOND: [(&str, &str); 5] = [
    ("^K", "Cut Text"),
    ("^J", "Justify"),
    ("^W", "Where Is"),
    ("^V", "Next Page"),
    ("^\\", "Replace"),
];

/// The `nano` editor command.
pub struct Nano;

impl Command for Nano {
    fn name(&self) -> &'static str {
        "nano"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let path_str = match context.argv.get(1) {
            Some(path) => path.clone(),
            None => {
                let _ = context.stderr.write(b"nano: missing file operand\n");
                return Ok(ExitStatus::FAILURE);
            }
        };

        let path = context.resolve_path(&path_str)?;
        let engine = context.os.engine();
        let actor = Some(context.credentials.actor());

        // Load existing content if the file exists.
        let content = engine
            .lookup(actor, &path)
            .ok()
            .and_then(|object| engine.read(actor, object).ok().flatten())
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_default();

        if let Some(terminal) = context.terminal.as_mut() {
            let mut lines: Vec<String> = if content.is_empty() {
                vec![String::new()]
            } else {
                content.lines().map(ToOwned::to_owned).collect()
            };
            let mut cursor_line = 0usize;
            let mut cursor_col = 0usize;
            let mut modified = false;
            let mut status = String::new();
            // Whether the exit confirmation prompt is showing, and whether
            // the buffer should be written once it resolves.
            let mut confirming_exit = false;
            let mut save_on_exit = false;

            terminal.enter_alternate_screen();
            loop {
                let status_text = if status.is_empty() {
                    line_column_status(&lines, cursor_line, cursor_col)
                } else {
                    status.clone()
                };
                let (cursor_row, cursor_screen_col) = render_nano(
                    &mut **terminal,
                    &lines,
                    (cursor_line, cursor_col),
                    &status_text,
                    &path_str,
                    modified,
                );
                terminal.write(format!("\x1b[{};{}H", cursor_row, cursor_screen_col).as_bytes());
                let Some(event) = terminal.next_key() else {
                    continue;
                };
                // The exit prompt answers first: Y writes and exits, N
                // discards, ^C cancels back to editing.
                if confirming_exit {
                    if event.character == Some('y') || event.character == Some('Y') {
                        save_on_exit = true;
                        break;
                    }
                    if event.character == Some('n') || event.character == Some('N') {
                        break;
                    }
                    if event.is_ctrl_c() {
                        confirming_exit = false;
                        status.clear();
                        continue;
                    }
                    continue;
                }
                if event.is_ctrl_c() {
                    status = format!(
                        "Char: {}/{} ({}%)  Line: {}/{}  Col: {}",
                        cursor_col + 1,
                        lines[cursor_line].chars().count() + 1,
                        percent(cursor_col, lines[cursor_line].chars().count()),
                        cursor_line + 1,
                        lines.len(),
                        cursor_col + 1
                    );
                    continue;
                }
                if event.ctrl && event.character == Some('o') {
                    if save(
                        engine,
                        actor,
                        &path,
                        &buffer_text(&lines),
                        context.credentials.effective_gid(),
                    )
                    .is_ok()
                    {
                        modified = false;
                        status = format!("[ Wrote {} lines ]", lines.len());
                    } else {
                        status = "[ Error writing file ]".to_owned();
                    }
                    continue;
                }
                if event.ctrl && event.character == Some('x') {
                    if !modified {
                        break;
                    }
                    confirming_exit = true;
                    status = "Save modified buffer?  Y  N  ^C".to_owned();
                    continue;
                }
                if event.ctrl && event.character == Some('g') {
                    status = format!("Nano {NANO_VERSION}  File: {path_str}");
                    continue;
                }
                match event.key {
                    terminal::Key::Character => {
                        if let Some(ch) = event.character
                            && !event.ctrl
                            && !event.alt
                        {
                            insert_char(&mut lines, cursor_line, &mut cursor_col, ch);
                            modified = true;
                            status.clear();
                        }
                    }
                    terminal::Key::Enter => {
                        split_line(&mut lines, &mut cursor_line, &mut cursor_col);
                        modified = true;
                        status.clear();
                    }
                    terminal::Key::Backspace => {
                        if backspace(&mut lines, &mut cursor_line, &mut cursor_col) {
                            modified = true;
                            status.clear();
                        }
                    }
                    terminal::Key::ArrowUp => {
                        cursor_line = cursor_line.saturating_sub(1);
                        cursor_col = cursor_col.min(lines[cursor_line].chars().count());
                    }
                    terminal::Key::ArrowDown => {
                        if cursor_line + 1 < lines.len() {
                            cursor_line += 1;
                        }
                        cursor_col = cursor_col.min(lines[cursor_line].chars().count());
                    }
                    terminal::Key::ArrowLeft => {
                        cursor_col = cursor_col.saturating_sub(1);
                    }
                    terminal::Key::ArrowRight => {
                        cursor_col = (cursor_col + 1).min(lines[cursor_line].chars().count());
                    }
                    _ => {}
                }
            }

            terminal.leave_alternate_screen();

            // Write the buffer back when the exit prompt confirmed it (spec
            // §52: key-by-key interaction is observable as file mutation).
            if save_on_exit {
                if let Ok(object) = engine.lookup(actor, &path) {
                    let _ = engine.write(actor, object, buffer_text(&lines));
                } else {
                    let _ = save(
                        engine,
                        actor,
                        &path,
                        &buffer_text(&lines),
                        context.credentials.effective_gid(),
                    );
                }
            }
        } else {
            // Non-interactive fallback: copy stdin to file.
            let mut stdin_bytes = Vec::new();
            let _ = context.stdin.read_to_end(&mut stdin_bytes);
            if !stdin_bytes.is_empty() {
                let _ = save(
                    engine,
                    actor,
                    &path,
                    &stdin_bytes,
                    context.credentials.effective_gid(),
                );
            }
        }

        Ok(ExitStatus::SUCCESS)
    }
}

/// The buffer's serialized text.
///
/// nano 2.x always ends the written file with a newline, so a buffer typed
/// without a final Enter still saves as a well-formed text file (and `cat`
/// output never glues to the next prompt).
fn buffer_text(lines: &[String]) -> Vec<u8> {
    let mut text = lines.join("\n");
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.into_bytes()
}

/// The percentage position within the line, 1-based like nano.
fn percent(col: usize, len: usize) -> usize {
    if len == 0 {
        0
    } else {
        ((col + 1) * 100 / (len + 1)).min(99)
    }
}

/// The default status line text: cursor position.
fn line_column_status(lines: &[String], cursor_line: usize, cursor_col: usize) -> String {
    format!(
        "[ Line {}/{} Col {}/{} Char: {}/{} ]",
        cursor_line + 1,
        lines.len(),
        cursor_col + 1,
        lines[cursor_line].chars().count() + 1,
        cursor_col + 1,
        lines[cursor_line].chars().count() + 1
    )
}

/// Inserts a character at the cursor.
fn insert_char(lines: &mut [String], line: usize, col: &mut usize, ch: char) {
    let index = char_index(&lines[line], *col);
    lines[line].insert(index, ch);
    *col += 1;
}

/// Splits the current line at the cursor.
fn split_line(lines: &mut Vec<String>, line: &mut usize, col: &mut usize) {
    let index = char_index(&lines[*line], *col);
    let tail = lines[*line][index..].to_owned();
    lines[*line].truncate(index);
    lines.insert(*line + 1, tail);
    *line += 1;
    *col = 0;
}

/// Deletes the character before the cursor; merges with the previous line
/// at the start of a line. Returns whether anything changed.
fn backspace(lines: &mut Vec<String>, line: &mut usize, col: &mut usize) -> bool {
    if *col > 0 {
        let index = char_index(&lines[*line], *col - 1);
        lines[*line].remove(index);
        *col -= 1;
        true
    } else if *line > 0 {
        let previous_len = lines[*line - 1].chars().count();
        let current = lines.remove(*line);
        lines[*line - 1].push_str(&current);
        *line -= 1;
        *col = previous_len;
        true
    } else {
        false
    }
}

/// The byte index of the `col`-th character in a line.
fn char_index(line: &str, col: usize) -> usize {
    line.char_indices()
        .nth(col)
        .map(|(index, _)| index)
        .unwrap_or(line.len())
}

/// Saves the buffer to the virtual file, creating it when needed.
fn save(
    engine: &engine::Engine,
    actor: Option<engine::ActorId>,
    path: &engine::VirtualPath,
    bytes: &[u8],
    gid: crate::unix::group::GroupId,
) -> Result<(), OsError> {
    if let Ok(object) = engine.lookup(actor, path) {
        engine.write(actor, object, bytes.to_vec())?;
        return Ok(());
    }
    let parent_path = path.parent().expect("file has parent").clone();
    let name_str = path.name().expect("file has name").to_owned();
    let parent = engine.lookup(actor, &parent_path)?;
    let name = engine::Name::new(&name_str)?;
    engine.create_file_with_options(
        actor,
        parent,
        name,
        Some(bytes.to_vec()),
        crate::unix::attrs::UnixAttrs {
            mode: crate::unix::mode::FileMode::FILE_644,
            gid,
        }
        .to_create_options(actor),
    )?;
    Ok(())
}

/// Draws the nano screen: title bar, edit window, status bar, help bar.
///
/// Returns the display cursor position `(row, col)` in screen coordinates
/// (0-based), so the caller can place the terminal cursor.
fn render_nano(
    terminal: &mut dyn terminal::Terminal,
    lines: &[String],
    cursor: (usize, usize),
    status: &str,
    file: &str,
    modified: bool,
) -> (u16, u16) {
    let (cursor_line, cursor_col) = cursor;
    let size = terminal.size();
    let width = usize::from(size.cols).max(1);
    let height = usize::from(size.rows);
    let edit_width = width - 1;
    // Title + status + two help lines.
    let content_rows = height.saturating_sub(4).max(1);

    // Wrap the buffer into display rows, tracking each row's origin.
    let mut display: Vec<(usize, usize, String)> = Vec::new();
    for (source_line, line) in lines.iter().enumerate() {
        let mut offset = 0usize;
        let chars: Vec<char> = line.chars().collect();
        loop {
            let segment: String = chars[offset..].iter().take(edit_width).collect();
            let segment_len = segment.chars().count();
            display.push((source_line, offset, segment));
            offset += segment_len;
            if offset >= chars.len() {
                break;
            }
        }
    }
    // Cursor's display row: its source line's wrapped segment.
    let cursor_display_row = display
        .iter()
        .position(|(source_line, offset, _)| {
            *source_line == cursor_line && cursor_col / edit_width == offset / edit_width.max(1)
        })
        .unwrap_or(0);

    // Show the tail of the buffer that fits the edit window.
    let start = display.len().saturating_sub(content_rows);
    let cursor_row = cursor_display_row
        .saturating_sub(start)
        .min(content_rows - 1);
    let cursor_col_display = (cursor_col % edit_width).min(width.saturating_sub(2));

    let mut frame = String::new();
    frame.push_str("\x1b[2J\x1b[H");

    // Title bar (reverse video), with the Modified marker like real nano.
    let title = format!(
        " GNU nano {NANO_VERSION}                 File: {file}{} ",
        if modified { "          Modified" } else { "" }
    );
    frame.push_str("\x1b[7m");
    frame.push_str(&pad(&title, width));
    frame.push_str("\x1b[0m\n");

    // Edit window.
    for (_, _, text) in &display[start..] {
        let mut row = pad(text, edit_width);
        row.push_str("\x1b[K\n");
        frame.push_str(&row);
    }
    // Pad only the rows the buffer does not fill, so the window is exactly
    // `content_rows` tall (one too many would scroll the title off).
    for _ in display.len()..content_rows {
        frame.push_str(&" ".repeat(edit_width));
        frame.push_str("\x1b[K\n");
    }

    // Status bar (reverse video).
    frame.push_str("\x1b[7m");
    frame.push_str(&pad(status, width));
    frame.push_str("\x1b[0m\n");

    // Help bar, shortcut keys in reverse video. The final line ends without
    // a newline: one would scroll the screen and push the title bar off.
    for (index, shortcuts) in [HELP_FIRST.as_slice(), HELP_SECOND.as_slice()]
        .into_iter()
        .enumerate()
    {
        for (key, label) in shortcuts {
            frame.push_str("\x1b[7m");
            frame.push_str(key);
            frame.push_str("\x1b[0m ");
            frame.push_str(label);
            frame.push_str("  ");
        }
        if index == 0 {
            frame.push_str("\x1b[K\n");
        } else {
            frame.push_str("\x1b[K");
        }
    }

    terminal.write(frame.as_bytes());
    // The edit window starts on the model's second row (below the title
    // bar), so a cursor at edit-window offset `d` sits on 1-based screen
    // row `d + 2`.
    (
        u16::try_from(cursor_row + 2).unwrap_or(1),
        u16::try_from(cursor_col_display + 1).unwrap_or(0),
    )
}

/// Pads a string to a width with trailing spaces.
fn pad(text: &str, width: usize) -> String {
    let mut out = text.to_owned();
    let count = out.chars().count();
    if count < width {
        out.push_str(&" ".repeat(width - count));
    }
    out
}
