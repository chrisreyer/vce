//! The `vim` editor.
//!
//! A vi-flavored modal editor sharing the terminal-model machinery with
//! `nano`: the same key-event loop, alternate-screen rendering, and file
//! write path. The supported surface is the everyday core of vi — normal
//! mode (`h j k l w b 0 $ gg G x dd yy p P u`, counts, `/` search with
//! `n`), insert mode (`i a I A o O`, arrows, Backspace, Escape), and
//! command-line mode (`:w :q :q! :wq :x`) — with vim's chrome: tilde
//! filler, a status row carrying `-- INSERT --` and filename/position,
//! and a command line.
//!
//! When no terminal is present it falls back to reading stdin until EOF
//! and writing that content to the file, like `nano`.

use engine::{Key, KeyEvent, Terminal};

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The editor's reported version.
const VIM_VERSION: &str = "8.2";

/// How many undo snapshots are retained.
const UNDO_LIMIT: usize = 100;

/// The `vim` editor command (also bound as `vi`, like real systems that
/// ship both names for one editor).
pub struct Vim;

impl Command for Vim {
    fn name(&self) -> &'static str {
        "vim"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let path_str = match context.argv.get(1) {
            Some(path) => path.clone(),
            None => {
                let _ = context.stderr.write(b"vim: missing file operand\n");
                return Ok(ExitStatus::FAILURE);
            }
        };

        let path = context.resolve_path(&path_str)?;
        let engine = context.os.engine();
        let actor = Some(context.credentials.actor());

        let content = engine
            .lookup(actor, &path)
            .ok()
            .and_then(|object| engine.read(actor, object).ok().flatten())
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_default();

        if let Some(terminal) = context.terminal.as_mut() {
            let mut editor = Editor::new(split_lines(&content), &path_str);
            // The trailing newline is part of the file's observable
            // content: preserve it through the edit.
            editor.trailing_newline = content.ends_with('\n');
            let outcome = editor.run(&mut **terminal);
            if outcome.save {
                save(
                    engine,
                    actor,
                    &path,
                    &buffer_text(&editor.lines, editor.trailing_newline),
                    context.credentials.effective_gid(),
                )?;
            }
        } else {
            // Non-interactive fallback: copy stdin to file, like nano.
            let mut stdin_bytes = Vec::new();
            let _ = context.stdin.read_to_end(&mut stdin_bytes);
            if !stdin_bytes.is_empty() {
                save(
                    engine,
                    actor,
                    &path,
                    &stdin_bytes,
                    context.credentials.effective_gid(),
                )?;
            }
        }

        Ok(ExitStatus::SUCCESS)
    }
}

/// What the editing session decided at exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// Whether the buffer should be written back to the file.
    pub save: bool,
}

/// Which prompt the command line is currently collecting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Normal,
    Insert,
    /// A `:` or `/` prompt is open.
    Command {
        prompt: Prompt,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Prompt {
    /// An ex command (`:w`, `:q`, …).
    Ex,
    /// A forward search (`/term`).
    Search,
}

impl Prompt {
    fn prefix(self) -> char {
        match self {
            Prompt::Ex => ':',
            Prompt::Search => '/',
        }
    }
}

/// A pending operator (`d`/`y`/`g`) waiting for its second keystroke
/// (`dd`, `yy`, `gg`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Operator {
    Delete,
    Yank,
    Goto,
}

/// One undo snapshot: the whole buffer and cursor.
struct Snapshot {
    lines: Vec<String>,
    line: usize,
    col: usize,
}

/// The editing session state and key loop.
struct Editor {
    lines: Vec<String>,
    line: usize,
    col: usize,
    mode: Mode,
    cmdline: String,
    modified: bool,
    status: String,
    undo: Vec<Snapshot>,
    register: Option<String>,
    operator: Option<Operator>,
    count: usize,
    search: Option<String>,
    quit: bool,
    saved: bool,
    /// The file name shown on the status row.
    file_hint: String,
    /// Whether the loaded file ended with a trailing newline; preserved
    /// through the edit and restored on save.
    trailing_newline: bool,
}

impl Editor {
    /// Creates an editing session over a buffer.
    fn new(lines: Vec<String>, file: &str) -> Self {
        Self {
            lines,
            line: 0,
            col: 0,
            mode: Mode::Normal,
            cmdline: String::new(),
            modified: false,
            status: format!("Vim {VIM_VERSION}  {file}"),
            undo: Vec::new(),
            register: None,
            operator: None,
            count: 0,
            search: None,
            quit: false,
            saved: false,
            file_hint: file.to_owned(),
            trailing_newline: true,
        }
    }

    /// Runs the key loop until the session quits; the outcome reports
    /// whether the buffer should be written back.
    fn run(&mut self, terminal: &mut dyn Terminal) -> Outcome {
        terminal.enter_alternate_screen();
        while !self.quit {
            self.render(terminal);
            let Some(event) = terminal.next_key() else {
                continue;
            };
            self.step(event);
        }
        terminal.leave_alternate_screen();
        Outcome { save: self.saved }
    }

    /// Processes one key event in the current mode.
    fn step(&mut self, event: KeyEvent) {
        match self.mode {
            Mode::Normal => self.normal(event),
            Mode::Insert => self.insert(event),
            Mode::Command { prompt } => self.command_line(prompt, event),
        }
    }

    // ------------------------------------------------------------------
    // Normal mode
    // ------------------------------------------------------------------

    fn normal(&mut self, event: KeyEvent) {
        match event.key {
            Key::Escape => {
                self.count = 0;
                self.operator = None;
                return;
            }
            Key::ArrowLeft => return self.move_left(),
            Key::ArrowRight => return self.move_right(),
            Key::ArrowUp => return self.move_vertical_n(1, false),
            Key::ArrowDown | Key::Enter => return self.move_vertical_n(1, true),
            _ => {}
        }
        let Key::Character = event.key else {
            return;
        };
        let Some(ch) = event.character else {
            return;
        };
        if event.ctrl || event.alt {
            return;
        }
        // Digits build the count prefix; a bare `0` is start-of-line.
        if ch.is_ascii_digit() && (ch != '0' || self.count > 0) {
            self.count = self.count * 10 + usize::from(ch as u8 - b'0');
            return;
        }
        let count = std::mem::take(&mut self.count);
        if let Some(operator) = self.operator.take() {
            self.apply_operator(operator, ch, count);
            return;
        }
        match ch {
            'h' => self.repeat(count, Self::move_left),
            'l' | ' ' => self.repeat(count, Self::move_right),
            'j' => self.move_vertical_n(count.max(1), true),
            'k' => self.move_vertical_n(count.max(1), false),
            '0' => self.col = 0,
            '$' => {
                let length = self.lines[self.line].chars().count();
                self.col = length.saturating_sub(1);
            }
            'G' => {
                if count > 0 && count <= self.lines.len() {
                    self.line = count - 1;
                } else {
                    self.line = self.lines.len().saturating_sub(1);
                }
                self.clamp_col();
            }
            'w' => self.repeat(count.max(1), Self::word_forward),
            'b' => self.repeat(count.max(1), Self::word_back),
            'i' => self.enter_insert(),
            'a' => {
                self.move_right();
                self.enter_insert();
            }
            'I' => {
                self.col = self.first_nonspace();
                self.enter_insert();
            }
            'A' => {
                self.col = self.lines[self.line].chars().count();
                self.enter_insert();
            }
            'o' => {
                self.snapshot();
                self.lines.insert(self.line + 1, String::new());
                self.line += 1;
                self.col = 0;
                self.modified = true;
                self.enter_insert();
            }
            'O' => {
                self.snapshot();
                self.lines.insert(self.line, String::new());
                self.col = 0;
                self.modified = true;
                self.enter_insert();
            }
            'x' => self.repeat(count.max(1), Self::delete_under_cursor),
            'p' | 'P' => {
                if let Some(text) = self.register.clone() {
                    self.snapshot();
                    let at = if ch == 'p' { self.line + 1 } else { self.line };
                    self.lines.insert(at, text);
                    self.line = at;
                    self.col = 0;
                    self.modified = true;
                }
            }
            'u' => self.undo(),
            'n' => {
                self.search_next();
            }
            ':' | '/' => {
                self.mode = Mode::Command {
                    prompt: if ch == ':' {
                        Prompt::Ex
                    } else {
                        Prompt::Search
                    },
                };
                self.cmdline.clear();
            }
            'd' | 'y' | 'g' => {
                self.operator = Some(match ch {
                    'd' => Operator::Delete,
                    'y' => Operator::Yank,
                    _ => Operator::Goto,
                });
            }
            _ => {}
        }
    }

    /// Applies the operator's second keystroke: `dd` deletes `count` lines
    /// into the register, `yy` yanks them without change, `gg` jumps top.
    fn apply_operator(&mut self, operator: Operator, ch: char, count: usize) {
        match (operator, ch) {
            (Operator::Goto, 'g') => {
                self.line = 0;
                self.clamp_col();
            }
            (Operator::Delete | Operator::Yank, 'd') => {
                self.snapshot();
                let last = self.line.saturating_add(count.max(1)).min(self.lines.len());
                let removed: Vec<String> = self.lines.drain(self.line..last).collect();
                self.register = Some(removed.join("\n"));
                if self.lines.is_empty() {
                    self.lines.push(String::new());
                }
                if self.line >= self.lines.len() {
                    self.line = self.lines.len() - 1;
                }
                self.col = 0;
                if operator == Operator::Yank {
                    // yy observes without changing anything: undo the snapshot.
                    let snapshot = self.undo.pop().expect("snapshot just pushed");
                    self.lines = snapshot.lines;
                    self.line = snapshot.line;
                    self.col = snapshot.col;
                } else {
                    self.modified = true;
                }
            }
            _ => {}
        }
    }

    // ------------------------------------------------------------------
    // Insert mode
    // ------------------------------------------------------------------

    fn insert(&mut self, event: KeyEvent) {
        match event.key {
            Key::Escape => {
                self.mode = Mode::Normal;
                self.status.clear();
            }
            Key::Character if !event.ctrl && !event.alt => {
                if let Some(ch) = event.character {
                    self.insert_char(ch);
                }
            }
            Key::Enter => self.split_line(),
            Key::Backspace => self.backspace(),
            Key::ArrowUp => self.move_vertical_n(1, false),
            Key::ArrowDown => self.move_vertical_n(1, true),
            Key::ArrowLeft => self.move_left(),
            Key::ArrowRight => self.move_right(),
            _ => {}
        }
    }

    fn enter_insert(&mut self) {
        self.snapshot();
        self.mode = Mode::Insert;
        self.status = "-- INSERT --".to_owned();
    }

    // ------------------------------------------------------------------
    // Command-line and search prompts
    // ------------------------------------------------------------------

    fn command_line(&mut self, prompt: Prompt, event: KeyEvent) {
        match event.key {
            Key::Escape => {
                self.mode = Mode::Normal;
                self.cmdline.clear();
                self.status.clear();
            }
            Key::Backspace => {
                self.cmdline.pop();
            }
            Key::Enter => {
                let input = std::mem::take(&mut self.cmdline);
                self.mode = Mode::Normal;
                match prompt {
                    Prompt::Ex => self.execute_ex_command(input.trim()),
                    Prompt::Search => {
                        if !input.is_empty() {
                            self.search = Some(input);
                        }
                        self.search_next();
                    }
                }
            }
            Key::Character if !event.ctrl && !event.alt => {
                if let Some(ch) = event.character {
                    self.cmdline.push(ch);
                }
            }
            _ => {}
        }
    }

    /// Executes one ex command (`w`, `q`, `q!`, `wq`, `x`).
    fn execute_ex_command(&mut self, input: &str) {
        self.status.clear();
        match input {
            // `:w` writes and stays in the editor, like real vim.
            "w" | "write" => {
                self.saved = true;
            }
            "q" | "quit" => {
                if self.modified {
                    self.status = "E37: No write since last change".to_owned();
                } else {
                    self.quit = true;
                }
            }
            "q!" | "quit!" => self.quit = true,
            "wq" | "x" => {
                self.quit = true;
                self.saved = true;
            }
            other => {
                self.status = format!("E492: Not an editor command: {other}");
            }
        }
    }

    // ------------------------------------------------------------------
    // Buffer operations
    // ------------------------------------------------------------------

    fn repeat(&mut self, count: usize, action: fn(&mut Self)) {
        for _ in 0..count.max(1) {
            action(self);
        }
    }

    fn move_left(&mut self) {
        self.col = self.col.saturating_sub(1);
    }

    fn move_right(&mut self) {
        let length = self.lines[self.line].chars().count();
        self.col = (self.col + 1).min(length);
    }

    fn move_vertical_n(&mut self, count: usize, down: bool) {
        for _ in 0..count.max(1) {
            if down && self.line + 1 < self.lines.len() {
                self.line += 1;
            } else if !down {
                self.line = self.line.saturating_sub(1);
            }
        }
        self.clamp_col();
    }

    fn clamp_col(&mut self) {
        let length = self.lines[self.line].chars().count();
        self.col = if length == 0 {
            0
        } else {
            self.col.min(length - 1)
        };
    }

    fn first_nonspace(&self) -> usize {
        self.lines[self.line]
            .chars()
            .take_while(|ch| *ch == ' ' || *ch == '\t')
            .count()
    }

    /// Word-forward motion: finish the current word, cross separators,
    /// and step across line ends like real `w`.
    fn word_forward(&mut self) {
        loop {
            loop {
                let ch = self.char_at(self.col);
                if is_word_char(ch) {
                    break;
                }
                if !self.advance_or_descend() {
                    return;
                }
            }
            while is_word_char(self.char_at(self.col)) && self.advance_or_descend() {}
            if self.col >= self.line_length() && self.line + 1 < self.lines.len() {
                continue;
            }
            return;
        }
    }

    /// Word-back motion: back over separators, then over word characters,
    /// stepping up across line starts like real `b`.
    fn word_back(&mut self) {
        loop {
            while self.col > 0 && !is_word_char(self.char_at(self.col - 1)) {
                self.col -= 1;
            }
            while self.col > 0 && is_word_char(self.char_at(self.col - 1)) {
                self.col -= 1;
            }
            if self.col == 0 && self.line > 0 {
                self.line -= 1;
                self.col = self.line_length().saturating_sub(1);
                continue;
            }
            return;
        }
    }

    /// Steps one column right, descending to the next line at the end.
    /// Returns `false` at the end of the buffer.
    fn advance_or_descend(&mut self) -> bool {
        if self.col + 1 < self.line_length().max(1) {
            self.col += 1;
            return true;
        }
        if self.line + 1 < self.lines.len() {
            self.line += 1;
            self.col = 0;
            return true;
        }
        self.col = self.line_length();
        false
    }

    fn line_length(&self) -> usize {
        self.lines[self.line].chars().count()
    }

    fn char_at(&self, col: usize) -> char {
        self.lines[self.line].chars().nth(col).unwrap_or(' ')
    }

    fn delete_under_cursor(&mut self) {
        let index = byte_index(&self.lines[self.line], self.col);
        if index < self.lines[self.line].len() {
            self.snapshot();
            self.lines[self.line].remove(index);
            self.modified = true;
            self.clamp_col();
        }
    }

    fn insert_char(&mut self, ch: char) {
        self.col = self.col.min(self.line_length());
        let index = byte_index(&self.lines[self.line], self.col);
        self.lines[self.line].insert(index, ch);
        self.col += 1;
        self.modified = true;
        self.status.clear();
    }

    fn split_line(&mut self) {
        let index = byte_index(&self.lines[self.line], self.col);
        let tail = self.lines[self.line][index..].to_owned();
        self.lines[self.line].truncate(index);
        self.lines.insert(self.line + 1, tail);
        self.line += 1;
        self.col = 0;
        self.modified = true;
    }

    fn backspace(&mut self) {
        if self.col > 0 {
            let index = byte_index(&self.lines[self.line], self.col - 1);
            self.lines[self.line].remove(index);
            self.col -= 1;
            self.modified = true;
        } else if self.line > 0 {
            let previous_len = self.lines[self.line - 1].chars().count();
            let current = self.lines.remove(self.line);
            self.line -= 1;
            self.lines[self.line].push_str(&current);
            self.col = previous_len;
            self.modified = true;
        }
    }

    fn snapshot(&mut self) {
        self.undo.push(Snapshot {
            lines: self.lines.clone(),
            line: self.line,
            col: self.col,
        });
        if self.undo.len() > UNDO_LIMIT {
            self.undo.remove(0);
        }
    }

    fn undo(&mut self) {
        if let Some(snapshot) = self.undo.pop() {
            self.lines = snapshot.lines;
            self.line = snapshot.line;
            self.col = snapshot.col;
            self.modified = true;
        }
    }

    /// Jumps to the next occurrence of the search term, wrapping like real
    /// vim. The current line is searched first (from the cursor column
    /// onward); only then does the scan continue on later lines. Reports
    /// failure in the status line.
    fn search_next(&mut self) -> bool {
        let Some(term) = self.search.as_ref() else {
            self.status = "E35: No previous regular expression".to_owned();
            return false;
        };
        if term.is_empty() || self.lines.iter().all(|line| line.is_empty()) {
            self.status = format!("E486: Pattern not found: {term}");
            return false;
        }
        // Search the current line from the cursor column onward first.
        let after_cursor: String = self.lines[self.line].chars().skip(self.col).collect();
        if let Some(at) = after_cursor.find(term.as_str()) {
            self.col += at;
            return true;
        }
        let total = self.lines.len();
        for offset in 1..=total {
            let candidate = (self.line + offset) % total;
            if self.lines[candidate].contains(term.as_str()) {
                self.line = candidate;
                if let Some(at) = self.lines[candidate].find(term.as_str()) {
                    self.col = self.lines[candidate][..at].chars().count();
                }
                return true;
            }
        }
        self.status = format!("E486: Pattern not found: {term}");
        false
    }

    // ------------------------------------------------------------------
    // Rendering
    // ------------------------------------------------------------------

    /// Draws the vim screen: buffer rows, tilde filler, status row, and
    /// command line. Returns the display cursor position `(row, col)`
    /// 1-based for the ANSI positioning sequence.
    fn render(&mut self, terminal: &mut dyn Terminal) -> (u16, u16) {
        let size = terminal.size();
        let width = usize::from(size.cols).max(1);
        let height = usize::from(size.rows).max(3);
        // Buffer rows, then one status row, then one command row.
        let content_rows = height - 2;

        let mut frame = String::from("\x1b[2J\x1b[H");
        for index in 0..content_rows {
            if let Some(line) = self.lines.get(index) {
                frame.push_str(line);
            } else {
                frame.push('~');
            }
            frame.push_str("\x1b[K\n");
        }

        // Status row: left indicator, right filename/position.
        let left = match self.mode {
            Mode::Insert => "-- INSERT --".to_owned(),
            _ => String::new(),
        };
        let right = format!(
            "{}{}  {},{}",
            self.file_hint,
            if self.modified { " [+] " } else { "  " },
            self.line + 1,
            self.col + 1
        );
        let padding = width.saturating_sub(left.chars().count() + right.chars().count());
        frame.push_str("\x1b[7m");
        frame.push_str(&left);
        frame.push_str(&" ".repeat(padding));
        frame.push_str(&right);
        frame.push_str("\x1b[0m\x1b[K\n");

        // Command row: an open prompt echoes itself; otherwise transient
        // status or blank.
        let command_line = match self.mode {
            Mode::Command { prompt } => format!("{}{}", prompt.prefix(), self.cmdline),
            _ => self.status.clone(),
        };
        frame.push_str("\x1b[7m");
        frame.push_str(&pad(&command_line, width));
        frame.push_str("\x1b[0m");

        terminal.write(frame.as_bytes());
        (
            u16::try_from(self.line.min(content_rows - 1) + 1).unwrap_or(1),
            u16::try_from((self.col % width) + 1).unwrap_or(1),
        )
    }
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

/// Splits file content into buffer lines; empty content is one empty line.
fn split_lines(content: &str) -> Vec<String> {
    if content.is_empty() {
        vec![String::new()]
    } else {
        content.lines().map(ToOwned::to_owned).collect()
    }
}

/// The buffer's serialized text.
///
/// A file that ended with a newline is written back with its trailing
/// newline; one that did not is written back without it. The trailing
/// newline is part of the file's observable content and is preserved
/// through an edit, like real vim.
fn buffer_text(lines: &[String], trailing_newline: bool) -> Vec<u8> {
    let mut text = lines.join("\n");
    if trailing_newline {
        text.push('\n');
    }
    text.into_bytes()
}

/// The byte index of the `col`-th character in a line.
fn byte_index(line: &str, col: usize) -> usize {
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

/// Pads a string to a width with trailing spaces.
fn pad(text: &str, width: usize) -> String {
    let mut out = text.to_owned();
    let count = out.chars().count();
    if count < width {
        out.push_str(&" ".repeat(width - count));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{Editor, Outcome};
    use engine::{Key, KeyEvent, Terminal};
    use terminal::TerminalModel;

    /// Drives an editor over a buffer with a key sequence queued up front;
    /// returns `(buffer lines, saved?)`.
    fn drive<const N: usize>(lines: [&str; N], keys: &[KeyEvent]) -> (Vec<String>, bool) {
        let mut model = TerminalModel::new(engine::Size::new(24, 80));
        model.push_keys(keys);
        let mut editor = Editor::new(
            lines.iter().map(|line| (*line).to_owned()).collect(),
            "test.txt",
        );
        let outcome = editor.run(&mut model);
        (editor.lines, outcome == Outcome { save: true })
    }

    fn k(ch: char) -> KeyEvent {
        KeyEvent::character(ch)
    }

    fn enter() -> KeyEvent {
        KeyEvent::special(Key::Enter)
    }

    fn escape() -> KeyEvent {
        KeyEvent::special(Key::Escape)
    }

    #[test]
    fn insert_and_write_saves_the_buffer() {
        let (lines, saved) = drive(
            [""],
            &[
                k('i'),
                k('h'),
                k('i'),
                escape(),
                k(':'),
                k('w'),
                k('q'),
                enter(),
            ],
        );
        assert_eq!(lines, ["hi"]);
        assert!(saved);
    }

    #[test]
    fn quit_refuses_modified_buffer_until_forced() {
        // After the refused `:q`, the session is still open; only `:q!`
        // ends it, without saving.
        let (_, saved) = drive(
            [""],
            &[
                k('i'),
                k('x'),
                escape(),
                k(':'),
                k('q'),
                enter(),
                k(':'),
                k('q'),
                k('!'),
                enter(),
            ],
        );
        assert!(!saved);
    }

    #[test]
    fn wq_saves_a_modified_buffer() {
        let (lines, saved) = drive(
            ["keep"],
            &[k('A'), k('!'), escape(), k(':'), k('w'), k('q'), enter()],
        );
        assert_eq!(lines, ["keep!"]);
        assert!(saved);
    }

    /// The tail every editing session ends with: force-quit, no save.
    fn quit_without_saving() -> Vec<KeyEvent> {
        vec![k(':'), k('q'), k('!'), enter()]
    }

    #[test]
    fn dd_then_p_moves_the_line_below() {
        let mut keys = vec![k('d'), k('d'), k('p')];
        keys.extend(quit_without_saving());
        let (lines, _) = drive(["one", "two", "three"], &keys);
        assert_eq!(lines, ["two", "one", "three"]);
    }

    #[test]
    fn u_undoes_the_last_change() {
        let mut keys = vec![k('x'), k('x'), k('u')];
        keys.extend(quit_without_saving());
        let (lines, _) = drive(["abc"], &keys);
        assert_eq!(lines, ["bc"]);
    }

    #[test]
    fn count_multiplies_x() {
        let mut keys = vec![k('3'), k('x')];
        keys.extend(quit_without_saving());
        let (lines, _) = drive(["abcdef"], &keys);
        assert_eq!(lines, ["def"]);
    }

    #[test]
    fn open_line_o_types_below() {
        let mut keys = vec![k('o'), k('s'), k('e'), k('c'), escape()];
        keys.extend(quit_without_saving());
        let (lines, _) = drive(["first"], &keys);
        assert_eq!(lines, ["first", "sec"]);
    }

    #[test]
    fn append_at_end_of_line_edits_there() {
        let mut keys = vec![k('$'), k('a'), escape()];
        keys.extend(quit_without_saving());
        let (lines, _) = drive(["PermitRootLogin yes"], &keys);
        assert_eq!(lines, ["PermitRootLogin yes"]);
    }

    #[test]
    fn search_jumps_to_the_match_and_edits_there() {
        // `/beta` lands on line two; `A!` proves it by appending there.
        let mut keys = vec![
            k('/'),
            k('b'),
            k('e'),
            k('t'),
            k('a'),
            enter(),
            k('$'),
            k('a'),
            k('!'),
            escape(),
        ];
        keys.extend(vec![k(':'), k('w'), k('q'), enter()]);
        let (lines, saved) = drive(["alpha", "beta", "gamma"], &keys);
        assert_eq!(lines, ["alpha", "beta!", "gamma"]);
        assert!(saved);
    }
}
