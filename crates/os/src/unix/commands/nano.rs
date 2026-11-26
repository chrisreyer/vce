//! The `nano` editor (and `pico`), with each OS's own chrome: GNU nano 7.2
//! on Ubuntu 24.04, and UW PICO 5.09 on macOS, where `nano` has been pico
//! since macOS 12.3.
//!
//! Keys edit the buffer (characters, Enter, Backspace, Delete, arrows,
//! Home/End), `^K`/`^U` cut and paste lines, `^O` asks for the file name
//! and writes it, `^X` exits (asking to save a modified buffer, then for
//! the name), `^C` reports the cursor position and cancels prompts. When
//! no terminal is present, the file receives standard input instead.

use engine::{Key, KeyEvent, Terminal};

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Which editor the OS ships.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Flavor {
    /// GNU nano 7.2 (Ubuntu).
    Gnu,
    /// UW PICO 5.09 (macOS).
    Pico,
}

type Shortcuts = [(&'static str, &'static str); 6];

impl Flavor {
    fn help(self) -> [Shortcuts; 2] {
        match self {
            Flavor::Gnu => [
                [
                    ("^G", "Help"),
                    ("^O", "Write Out"),
                    ("^W", "Where Is"),
                    ("^K", "Cut"),
                    ("^T", "Execute"),
                    ("^C", "Location"),
                ],
                [
                    ("^X", "Exit"),
                    ("^R", "Read File"),
                    ("^\\", "Replace"),
                    ("^U", "Paste"),
                    ("^J", "Justify"),
                    ("^/", "Go To Line"),
                ],
            ],
            Flavor::Pico => [
                [
                    ("^G", "Get Help"),
                    ("^O", "WriteOut"),
                    ("^R", "Read File"),
                    ("^Y", "Prev Pg"),
                    ("^K", "Cut Text"),
                    ("^C", "Cur Pos"),
                ],
                [
                    ("^X", "Exit"),
                    ("^J", "Justify"),
                    ("^W", "Where is"),
                    ("^V", "Next Pg"),
                    ("^U", "UnCut Text"),
                    ("^T", "To Spell"),
                ],
            ],
        }
    }

    /// The title bar: version left, file centered, `Modified` right.
    fn title(self, file: &str, modified: bool, width: usize) -> String {
        let (left, middle) = match self {
            Flavor::Gnu => ("  GNU nano 7.2", file.to_owned()),
            Flavor::Pico => ("  UW PICO 5.09", format!("File: {file}")),
        };
        let mut cells: Vec<char> = format!("{left:<width$}").chars().collect();
        let start = width.saturating_sub(middle.chars().count()) / 2;
        for (index, character) in middle.chars().enumerate() {
            if let Some(cell) = cells.get_mut(start + index) {
                *cell = character;
            }
        }
        if modified {
            let right = "Modified  ";
            let right_start = width.saturating_sub(right.len());
            if right_start > start + middle.chars().count() {
                for (index, character) in right.chars().enumerate() {
                    cells[right_start + index] = character;
                }
            }
        }
        cells.into_iter().collect()
    }

    fn write_prompt(self) -> &'static str {
        match self {
            Flavor::Gnu => "File Name to Write: ",
            Flavor::Pico => "File Name to write : ",
        }
    }

    fn save_prompt(self) -> &'static str {
        match self {
            Flavor::Gnu => "Save modified buffer? ",
            Flavor::Pico => "Save modified buffer (ANSWERING \"No\" WILL DESTROY CHANGES) ? ",
        }
    }

    /// The two help rows a prompt shows instead of the shortcuts.
    fn prompt_help(self, mode: &Mode) -> [&'static str; 2] {
        match (self, mode) {
            (Flavor::Gnu, Mode::Confirm) => [" Y Yes", " N No           ^C Cancel"],
            (Flavor::Pico, Mode::Confirm) => [" Y Yes", "^C Cancel    N No"],
            (Flavor::Gnu, _) => [
                "^G Help             M-D DOS Format       M-A Append           M-B Backup File",
                "^C Cancel           M-M Mac Format       M-P Prepend          ^T Browse",
            ],
            (Flavor::Pico, _) => ["^G Get Help  ^T To Files", "^C Cancel    TAB Complete"],
        }
    }

    fn wrote(self, lines: usize) -> String {
        match (self, lines) {
            (Flavor::Gnu, 1) => "[ Wrote 1 line ]".to_owned(),
            _ => format!("[ Wrote {lines} lines ]"),
        }
    }

    fn location(self, lines: &[String], line: usize, col: usize) -> String {
        let total: usize = lines
            .iter()
            .map(|text| text.chars().count() + 1)
            .sum::<usize>()
            .saturating_sub(1);
        let offset: usize = lines[..line]
            .iter()
            .map(|text| text.chars().count() + 1)
            .sum::<usize>()
            + col;
        let percent = |part: usize, whole: usize| (part * 100).checked_div(whole).unwrap_or(0);
        let length = lines[line].chars().count();
        match self {
            Flavor::Gnu => format!(
                "[ line {}/{} ({}%), col {}/{} ({}%), char {offset}/{total} ({}%) ]",
                line + 1,
                lines.len(),
                percent(line + 1, lines.len()),
                col + 1,
                length + 1,
                percent(col + 1, length + 1),
                percent(offset, total)
            ),
            Flavor::Pico => format!(
                "[line {} of {} ({}%), character {offset} of {total} ({}%)]",
                line + 1,
                lines.len(),
                percent(line + 1, lines.len()),
                percent(offset, total)
            ),
        }
    }
}

/// What the keyboard is driving.
enum Mode {
    /// The buffer.
    Edit,
    /// "Save modified buffer?"
    Confirm,
    /// "File Name to Write:", with the name being typed.
    FileName { name: String, exit_after: bool },
}

/// The `nano` command.
pub struct Nano;

impl Command for Nano {
    fn name(&self) -> &'static str {
        "nano"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let flavor = if context.os.name() == "macOS" {
            Flavor::Pico
        } else {
            Flavor::Gnu
        };
        let Some(file) = context
            .argv
            .iter()
            .skip(1)
            .find(|a| !a.starts_with('-') || a.len() == 1)
            .cloned()
        else {
            let _ = context.stderr.write(b"nano: no file name given\n");
            return Ok(ExitStatus::FAILURE);
        };
        let path = context.resolve_path(&file)?;
        let os = context.os;
        let credentials = context.credentials;
        let engine = os.engine();
        let actor = Some(credentials.actor());
        let existing = engine.lookup(actor, &path).ok();
        if existing.is_some_and(|object| engine.list(actor, object).is_ok()) {
            let _ = context
                .stderr
                .write(format!("\"{file}\" is a directory\n").as_bytes());
            return Ok(ExitStatus::FAILURE);
        }
        let content = existing
            .and_then(|object| engine.read(actor, object).ok().flatten())
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());

        let Some(terminal) = context.terminal.as_mut() else {
            // Non-interactive: the file receives standard input.
            let mut input = Vec::new();
            let _ = context.stdin.read_to_end(&mut input);
            if !input.is_empty() {
                write_file(os, credentials, &path, &input)?;
            }
            return Ok(ExitStatus::SUCCESS);
        };

        let mut lines: Vec<String> = match &content {
            Some(text) if !text.is_empty() => text.lines().map(ToOwned::to_owned).collect(),
            _ => vec![String::new()],
        };
        let mut status = match (&content, flavor) {
            (Some(_), Flavor::Gnu) => format!(
                "[ Read {} line{} ]",
                lines.len(),
                if lines.len() == 1 { "" } else { "s" }
            ),
            (None, Flavor::Gnu) => "[ New File ]".to_owned(),
            (_, Flavor::Pico) => String::new(),
        };
        let cwd = context.cwd.clone();
        let (mut line, mut col, mut top) = (0usize, 0usize, 0usize);
        let mut modified = false;
        let mut cut: Vec<String> = Vec::new();
        let mut mode = Mode::Edit;
        terminal.enter_alternate_screen();
        loop {
            let (row, screen_col) = render(
                &mut **terminal,
                flavor,
                &lines,
                (line, col),
                &mut top,
                &status,
                &mode,
                &file,
                modified,
            );
            terminal.write(format!("\x1b[{row};{screen_col}H").as_bytes());
            let Some(event) = terminal.next_key() else {
                continue;
            };
            match &mut mode {
                Mode::Confirm => match event.character.map(|c| c.to_ascii_lowercase()) {
                    _ if event.is_ctrl_c() => {
                        mode = Mode::Edit;
                        status = "[ Cancelled ]".to_owned();
                    }
                    Some('y') if !event.ctrl => {
                        mode = Mode::FileName {
                            name: file.clone(),
                            exit_after: true,
                        }
                    }
                    Some('n') if !event.ctrl => break,
                    _ => {}
                },
                Mode::FileName { name, exit_after } => {
                    if event.is_ctrl_c() {
                        mode = Mode::Edit;
                        status = "[ Cancelled ]".to_owned();
                        continue;
                    }
                    match event.key {
                        Key::Enter => {
                            let exit = *exit_after;
                            let target = name.clone();
                            let written =
                                crate::runtime::resolution::resolve_path_name(&target, &cwd)
                                    .and_then(|target_path| {
                                        write_file(
                                            os,
                                            credentials,
                                            &target_path,
                                            &buffer_text(&lines),
                                        )
                                    });
                            mode = Mode::Edit;
                            match written {
                                Ok(()) => {
                                    modified = false;
                                    status = flavor.wrote(lines.len());
                                    if exit {
                                        break;
                                    }
                                }
                                Err(error) => {
                                    status = format!("[ Error writing {target}: {error} ]")
                                }
                            }
                        }
                        Key::Backspace => {
                            name.pop();
                        }
                        Key::Character if !event.ctrl => name.extend(event.character),
                        _ => {}
                    }
                }
                Mode::Edit => {
                    if event.ctrl {
                        match event.character {
                            Some('o') => {
                                mode = Mode::FileName {
                                    name: file.clone(),
                                    exit_after: false,
                                }
                            }
                            Some('x') if modified => mode = Mode::Confirm,
                            Some('x') => break,
                            Some('c') => status = flavor.location(&lines, line, col),
                            Some('k') => {
                                cut = vec![lines.remove(line)];
                                if lines.is_empty() {
                                    lines.push(String::new());
                                }
                                line = line.min(lines.len() - 1);
                                col = 0;
                                modified = true;
                            }
                            Some('u') if !cut.is_empty() => {
                                for (offset, text) in cut.iter().enumerate() {
                                    lines.insert(line + offset, text.clone());
                                }
                                line += cut.len();
                                col = 0;
                                modified = true;
                            }
                            _ => {}
                        }
                        continue;
                    }
                    status.clear();
                    edit(&event, &mut lines, &mut line, &mut col, &mut modified);
                }
            }
        }
        terminal.leave_alternate_screen();
        Ok(ExitStatus::SUCCESS)
    }
}

/// Applies an editing key to the buffer.
fn edit(
    event: &KeyEvent,
    lines: &mut Vec<String>,
    line: &mut usize,
    col: &mut usize,
    modified: &mut bool,
) {
    let length = |lines: &Vec<String>, line: usize| lines[line].chars().count();
    match event.key {
        Key::Character if !event.alt => {
            if let Some(character) = event.character {
                let index = char_index(&lines[*line], *col);
                lines[*line].insert(index, character);
                *col += 1;
                *modified = true;
            }
        }
        Key::Tab => {
            let index = char_index(&lines[*line], *col);
            lines[*line].insert(index, '\t');
            *col += 1;
            *modified = true;
        }
        Key::Enter => {
            let index = char_index(&lines[*line], *col);
            let tail = lines[*line].split_off(index);
            lines.insert(*line + 1, tail);
            *line += 1;
            *col = 0;
            *modified = true;
        }
        Key::Backspace if *col > 0 => {
            let index = char_index(&lines[*line], *col - 1);
            lines[*line].remove(index);
            *col -= 1;
            *modified = true;
        }
        Key::Backspace if *line > 0 => {
            let current = lines.remove(*line);
            *line -= 1;
            *col = length(lines, *line);
            lines[*line].push_str(&current);
            *modified = true;
        }
        Key::Delete if *col < length(lines, *line) => {
            let index = char_index(&lines[*line], *col);
            lines[*line].remove(index);
            *modified = true;
        }
        Key::Delete if *line + 1 < lines.len() => {
            let next = lines.remove(*line + 1);
            lines[*line].push_str(&next);
            *modified = true;
        }
        Key::ArrowUp => {
            *line = line.saturating_sub(1);
            *col = (*col).min(length(lines, *line));
        }
        Key::ArrowDown => {
            *line = (*line + 1).min(lines.len() - 1);
            *col = (*col).min(length(lines, *line));
        }
        Key::ArrowLeft if *col > 0 => *col -= 1,
        Key::ArrowLeft if *line > 0 => {
            *line -= 1;
            *col = length(lines, *line);
        }
        Key::ArrowRight if *col < length(lines, *line) => *col += 1,
        Key::ArrowRight if *line + 1 < lines.len() => {
            *line += 1;
            *col = 0;
        }
        Key::Home => *col = 0,
        Key::End => *col = length(lines, *line),
        _ => {}
    }
}

/// The buffer as saved: nano ends a non-empty file with a newline.
fn buffer_text(lines: &[String]) -> Vec<u8> {
    let mut text = lines.join("\n");
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.into_bytes()
}

/// The byte index of the `col`-th character in a line.
fn char_index(line: &str, col: usize) -> usize {
    line.char_indices()
        .nth(col)
        .map_or(line.len(), |(index, _)| index)
}

/// Writes the file as the editing user: an existing file keeps its owner
/// and mode; a new one is created 0644.
fn write_file(
    os: &crate::unix::unix_os::UnixOs,
    credentials: &crate::Credentials,
    path: &engine::VirtualPath,
    bytes: &[u8],
) -> Result<(), OsError> {
    let engine = os.engine();
    let actor = Some(credentials.actor());
    if let Ok(object) = engine.lookup(actor, path) {
        engine.write(actor, object, bytes.to_vec())?;
        return Ok(());
    }
    let parent = engine.lookup(
        actor,
        &path.parent().unwrap_or_else(engine::VirtualPath::root),
    )?;
    let name = engine::Name::new(path.name().unwrap_or_default())?;
    os.create_file(
        credentials,
        parent,
        name,
        Some(bytes.to_vec()),
        crate::unix::mode::FileMode::FILE_644,
    )?;
    Ok(())
}

/// Draws the screen: title bar, edit window (scrolled to keep the cursor
/// visible), status or prompt row, and two help rows. Returns the 1-based
/// screen position of the cursor.
#[allow(clippy::too_many_arguments)]
fn render(
    terminal: &mut dyn Terminal,
    flavor: Flavor,
    lines: &[String],
    cursor: (usize, usize),
    top: &mut usize,
    status: &str,
    mode: &Mode,
    file: &str,
    modified: bool,
) -> (usize, usize) {
    let size = terminal.size();
    let width = usize::from(size.cols).max(10);
    let rows = usize::from(size.rows).saturating_sub(4).max(1);
    let (line, col) = cursor;
    // Tabs expand to 8-column stops; long lines scroll horizontally, as
    // nano does by default.
    let visible = width - 1;
    let screen_col = lines.get(line).map_or(0, |text| {
        expand(&text.chars().take(col).collect::<String>())
            .chars()
            .count()
    });
    let offset = screen_col / visible * visible;
    if line < *top {
        *top = line;
    } else if line >= *top + rows {
        *top = line + 1 - rows;
    }
    let mut frame = String::from("\x1b[2J\x1b[H\x1b[7m");
    frame.push_str(&flavor.title(file, modified, width));
    frame.push_str("\x1b[0m\r\n");
    for index in *top..*top + rows {
        if let Some(text) = lines.get(index) {
            let start = if index == line { offset } else { 0 };
            let shown: String = expand(text).chars().skip(start).take(visible).collect();
            frame.push_str(&shown);
        }
        frame.push_str("\x1b[K\r\n");
    }
    let (prompt, help) = match mode {
        Mode::Edit => (None, None),
        Mode::Confirm => (
            Some(flavor.save_prompt().to_owned()),
            Some(flavor.prompt_help(mode)),
        ),
        Mode::FileName { name, .. } => (
            Some(format!("{}{name}", flavor.write_prompt())),
            Some(flavor.prompt_help(mode)),
        ),
    };
    match &prompt {
        Some(text) => frame.push_str(&format!("\x1b[7m{text:<width$}\x1b[0m")),
        None if !status.is_empty() => {
            let pad = width.saturating_sub(status.chars().count()) / 2;
            frame.push_str(&format!("{}\x1b[7m{status}\x1b[0m", " ".repeat(pad)));
        }
        None => {}
    }
    frame.push_str("\x1b[K\r\n");
    match help {
        Some([first, second]) => frame.push_str(&format!("{first}\x1b[K\r\n{second}\x1b[K")),
        None => {
            let slot = width / 6;
            for (index, shortcuts) in flavor.help().iter().enumerate() {
                for (key, label) in shortcuts {
                    let label_width = slot.saturating_sub(key.len() + 1);
                    frame.push_str(&format!("\x1b[7m{key}\x1b[0m {label:<label_width$}"));
                }
                frame.push_str(if index == 0 { "\x1b[K\r\n" } else { "\x1b[K" });
            }
        }
    }
    terminal.write(frame.as_bytes());
    match &prompt {
        Some(text) => (rows + 2, text.chars().count() + 1),
        None => (line - *top + 2, screen_col - offset + 1),
    }
}

/// A line with tabs expanded to the next multiple of eight columns.
fn expand(text: &str) -> String {
    let mut out = String::new();
    for character in text.chars() {
        if character == '\t' {
            let spaces = 8 - out.chars().count() % 8;
            out.push_str(&" ".repeat(spaces));
        } else {
            out.push(character);
        }
    }
    out
}
