//! The interactive REPL and the scripted line mode.
//!
//! Interactive mode renders the prompt and typed input into the virtual
//! terminal model (so scrollback and the alternate screen behave like a real
//! terminal) and forwards host keys to the model while a command runs, so
//! `man`, `less`, and `nano` are actually interactive. Line mode reads
//! plain lines from piped stdin, for scripting and automated use.

use std::io::{BufRead, Read, Write};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, Sender};

use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use engine::{Input, VirtualPath};
use os::runtime::resolve_path_name;
use shell::Shell;
use terminal::{Key, KeyEvent, Terminal};

use crate::host::{HostTerminal, TerminalOutput, render, spawn_key_reader};

/// The interactive session: prompt, line editing, history, and command
/// execution against the shared virtual terminal.
pub struct InteractiveSession<'os> {
    shell: Box<dyn Shell + 'os>,
    /// The shared virtual terminal model (screen state).
    terminal: HostTerminal,
    /// Virtual output written by non-interactive commands.
    output: TerminalOutput,
    /// Prompt key events arriving while the shell is idle.
    keys: Receiver<KeyEvent>,
    /// Re-sends leftover command keys back to the prompt channel.
    keys_out: Sender<KeyEvent>,
    /// Whether a command is running and may consume model keys.
    in_command: Arc<std::sync::atomic::AtomicBool>,
    /// The last version the host screen was rendered at (shared with the
    /// render watcher).
    last_version: Arc<std::sync::Mutex<u64>>,
    /// The host stdout, shared between the main thread and the render
    /// watcher so frames never interleave.
    host_lock: Arc<std::sync::Mutex<std::io::Stdout>>,
    /// Stops the render watcher on exit.
    render_stop: Arc<std::sync::atomic::AtomicBool>,
    /// Prompt history.
    history: Vec<String>,
    /// Whether the next prompt is a continuation (`> `) prompt.
    continuing: bool,
    /// The last terminal size the session synced, in `(rows, cols)`.
    last_size: Option<(u16, u16)>,
}

impl<'os> InteractiveSession<'os> {
    /// Creates a session over a shell and a fresh virtual terminal.
    pub fn new(shell: Box<dyn Shell + 'os>) -> Self {
        // A host terminal may briefly report no size (fresh ptys do); clamp
        // to a sane minimum so the model is always well-defined. Note that
        // crossterm reports `(columns, rows)`.
        let (cols, rows) = crossterm::terminal::size()
            .map(|(cols, rows)| (rows.max(24), cols.max(80)))
            .unwrap_or((24, 80));
        let terminal = HostTerminal::new(terminal::Size::new(rows, cols));
        let output = TerminalOutput::new(&terminal);
        let (keys_out, keys, in_command) = spawn_key_reader(Arc::clone(terminal.model()));
        Self {
            shell,
            terminal,
            output,
            keys,
            keys_out,
            in_command,
            last_version: Arc::new(std::sync::Mutex::new(0)),
            host_lock: Arc::new(std::sync::Mutex::new(std::io::stdout())),
            render_stop: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            history: Vec::new(),
            continuing: false,
            last_size: None,
        }
    }

    /// Runs the interactive loop until `exit`.
    pub fn run(&mut self) -> i32 {
        enable_raw_mode().expect("raw mode");
        let _guard = RestoreTerminal;
        crate::host::spawn_render_watcher(
            Arc::clone(self.terminal.model()),
            Arc::clone(&self.in_command),
            Arc::clone(&self.host_lock),
            Arc::clone(&self.last_version),
            Arc::clone(&self.render_stop),
        );
        let mut history_index = self.history.len();
        let mut last_status = 0u8;

        // Re-sync the model to the host terminal's actual size before the
        // first frame. Terminals can report a default or intermediate size
        // for a moment after launch (a Ghostty split reports the settled
        // pane size only once the window finishes laying out), so poll until
        // two consecutive reads agree, then sync.
        let mut previous_size: Option<(u16, u16)> = None;
        for _ in 0..30 {
            self.sync_terminal_size();
            let current = crossterm::terminal::size().ok();
            if previous_size == current && current.is_some_and(|(cols, rows)| rows > 0 && cols > 0)
            {
                break;
            }
            previous_size = current;
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        self.sync_terminal_size();

        // The shell's banner (the `Last login` line on Unix, PowerShell's
        // copyright banner on Windows) before the first prompt.
        if let Some(banner) = self.shell.banner() {
            let banner = banner.replace('\n', "\r\n");
            self.terminal.write(banner.as_bytes());
        }
        self.render();

        loop {
            let mut pending = String::new();
            self.continuing = false;

            // Read the first line against the primary prompt. Keys typed
            // while the previous command ran are already in the model queue;
            // absorb them as type-ahead.
            self.render_prompt();
            let mut buffer: Vec<char> = Vec::new();
            self.drain_command_leftovers(&mut buffer);
            let line = match self.read_prompt_line(&mut buffer, &mut history_index) {
                Some(line) => line,
                None => break,
            };
            pending.push_str(&line);
            pending.push('\n');

            // Multi-line constructs (here documents, `if`/`while` spanning
            // lines) keep reading until the input parses (spec §30).
            while shell::core::needs_continuation(&pending) {
                self.render_continuation_prompt();
                let mut continuation: Vec<char> = Vec::new();
                let next = match self.read_prompt_line(&mut continuation, &mut history_index) {
                    Some(next) => next,
                    None => break,
                };
                pending.push_str(&next);
                pending.push('\n');
            }
            self.in_command.store(true, Ordering::Relaxed);
            let mut command_stdout = self.output.clone();
            let mut command_stderr = self.output.clone();
            // Commands read standard input from the virtual terminal: keys
            // typed during the command reach `cat`, `sh`, and friends as
            // the byte stream a real terminal would deliver.
            let mut command_stdin = crate::host::TerminalInput::new(&self.terminal);
            last_status = self
                .shell
                .execute_with_terminal(
                    &pending,
                    &mut command_stdin,
                    &mut command_stdout,
                    &mut command_stderr,
                    Some(&mut self.terminal),
                )
                .code();
            self.in_command.store(false, Ordering::Relaxed);
            // `exit [N]` ends the session with its status; the decision
            // belongs to the shell language, not to input matching.
            if let Some(status) = self.shell.take_exit_status() {
                last_status = status.code();
                break;
            }
            self.render();
        }
        // Restore the normal screen before leaving.
        self.terminal.leave_alternate_screen();
        self.terminal.write(b"\r\n");
        self.render();
        i32::from(last_status)
    }

    /// Reads one line with the prompt editor; returns `None` on exit.
    ///
    /// Character keys echo into the model as they are typed.
    fn read_prompt_line(
        &mut self,
        buffer: &mut Vec<char>,
        history_index: &mut usize,
    ) -> Option<String> {
        loop {
            // Waiting for a key doubles as a resize poll: `COLUMNS`/`LINES`
            // follow the host terminal, so `ls` and friends always lay out
            // against the live width (spec §36).
            let key = match self
                .keys
                .recv_timeout(std::time::Duration::from_millis(250))
            {
                Ok(key) => key,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    self.sync_terminal_size();
                    continue;
                }
                Err(_) => return None,
            };
            // Tab completion is a prompt-level feature (it needs the
            // shell's filesystem), handled here rather than in the
            // stateless key editor.
            if key.key == Key::Tab {
                self.complete(buffer);
                let text: String = buffer.iter().collect();
                self.redraw_prompt_line(&text);
                continue;
            }
            match edit_prompt_key(&key, buffer, &mut self.history, history_index) {
                EditAction::Echo => {
                    let text: String = buffer.iter().collect();
                    self.redraw_prompt_line(&text);
                }
                EditAction::Accept => {
                    // Sync the terminal size before the command runs, so
                    // `COLUMNS`/`LINES` are never stale for the command
                    // (for example `ls` layout after a resize).
                    self.sync_terminal_size();
                    let line: String = buffer.drain(..).collect();
                    if !line.trim().is_empty() {
                        self.history.push(line.clone());
                        *history_index = self.history.len();
                    }
                    self.terminal.write(b"\r\n");
                    self.render();
                    return Some(line);
                }
                EditAction::Exit => return None,
                EditAction::Ignore => {}
            }
        }
    }

    /// Moves keys left in the model queue (typed while a command ran but not
    /// consumed) back to the prompt editor, providing type-ahead.
    ///
    /// Routing keys into the model queue during a command means keys the
    /// command never consumed (for example a Ctrl+D typed during `man`)
    /// would otherwise be lost; they return to the prompt channel instead.
    fn drain_command_leftovers(&mut self, buffer: &mut Vec<char>) {
        let mut keys = Vec::new();
        {
            let mut model = self.terminal.model().lock().expect("model lock poisoned");
            while let Some(key) = model.next_key() {
                keys.push(key);
            }
        }
        for key in keys {
            if key.key == Key::Character && !key.ctrl && !key.alt {
                if let Some(ch) = key.character {
                    buffer.push(ch);
                }
            } else {
                let _ = self.keys_out.send(key);
            }
        }
    }

    /// Completes the word under the cursor (the last word of the buffer)
    /// against the virtual filesystem, replacing it in place. When the word
    /// is the first word and no file matches, command names from `PATH` are
    /// offered, like the real shells.
    fn complete(&self, buffer: &mut Vec<char>) {
        let text: String = buffer.iter().collect();
        let word_start = text
            .char_indices()
            .filter(|(_, ch)| matches!(ch, ' ' | '\t' | '=' | ':' | ';' | '&' | '|'))
            .map(|(index, _)| index + 1)
            .next_back()
            .unwrap_or(0);
        let word: String = text[word_start..].chars().collect();
        if word.is_empty() {
            return;
        }
        let separator = if self.shell.name() == "powershell" {
            "\\"
        } else {
            "/"
        };
        let (directory, prefix) = match word.rfind(separator) {
            Some(slash) => (word[..slash].to_owned(), word[slash + 1..].to_owned()),
            None => (String::new(), word.clone()),
        };
        let environment = self.shell.environment();
        let mut base: Option<VirtualPath> = None;
        if directory.is_empty() {
            base = Some(self.shell.cwd().clone());
        } else if let Some(rest) = directory.strip_prefix("~/") {
            if let Some(home) = environment.get("HOME")
                && let Ok(home_path) = home.parse::<VirtualPath>()
                && let Ok(joined) = resolve_path_name(rest, &home_path)
            {
                base = Some(joined);
            }
        } else if directory == "~" {
            base = environment
                .get("HOME")
                .and_then(|home| home.parse::<VirtualPath>().ok());
        } else if let Ok(resolved) = resolve_path_name(&directory, self.shell.cwd()) {
            base = Some(resolved);
        }
        let Some(base) = base else {
            return;
        };

        let actor = Some(self.shell.actor());
        let engine = self.shell.engine();
        let Ok(base_object) = engine.lookup(actor, &base) else {
            return;
        };
        let Ok(entries) = engine.list(actor, base_object) else {
            return;
        };
        let mut matches: Vec<String> = entries
            .into_iter()
            .filter(|(name, _)| name.as_str().starts_with(&prefix))
            .map(|(name, _)| name.as_str().to_owned())
            .collect();
        matches.sort();
        if matches.is_empty() {
            // No file matches; for the first word, offer command names.
            if word_start == 0
                && let Some(command) = self.complete_command(&prefix)
            {
                buffer.extend(command.chars());
            }
            return;
        }

        // A unique match completes fully, with a trailing slash when it is
        // a directory; several matches complete to their common prefix.
        let completed = if matches.len() == 1 {
            let name = matches[0].clone();
            let is_directory = engine::Name::new(&name)
                .ok()
                .and_then(|entry| {
                    let object = engine.lookup(actor, &base.join(&entry)).ok()?;
                    Some(engine.children(actor, object).is_ok())
                })
                .unwrap_or(false);
            if is_directory {
                format!("{name}{separator}")
            } else {
                name
            }
        } else {
            common_prefix(&matches)
        };
        let replacement = if directory.is_empty() {
            completed
        } else {
            format!("{directory}{separator}{completed}")
        };
        buffer.truncate(word_start);
        buffer.extend(replacement.chars());
    }

    /// Completes the first word as a command name from `PATH`, returning
    /// the longest common prefix of the candidates (or `None` when nothing
    /// matches).
    fn complete_command(&self, prefix: &str) -> Option<String> {
        let actor = Some(self.shell.actor());
        let engine = self.shell.engine();
        let mut candidates: Vec<String> = Vec::new();
        for directory in self.shell.environment().path_entries() {
            let Ok(object) = engine.lookup(actor, &directory) else {
                continue;
            };
            let Ok(entries) = engine.list(actor, object) else {
                continue;
            };
            for (name, _) in entries {
                if name.as_str().starts_with(prefix) {
                    candidates.push(name.as_str().to_owned());
                }
            }
        }
        if candidates.is_empty() {
            return None;
        }
        candidates.sort();
        candidates.dedup();
        if candidates.len() == 1 {
            return Some(candidates[0].clone());
        }
        let shared = common_prefix(&candidates);
        if shared.len() > prefix.len() {
            Some(shared)
        } else {
            None
        }
    }

    /// The virtual host name, from the shell's OS.
    fn hostname(&self) -> String {
        self.shell.hostname()
    }

    /// Syncs the model and the shell's `COLUMNS`/`LINES` to the host
    /// terminal's actual size.
    ///
    /// The size is tracked here rather than via the model, so `COLUMNS` is
    /// exported on every real change even if the render watcher already
    /// resized the model.
    fn sync_terminal_size(&mut self) {
        let Ok((cols, rows)) = crossterm::terminal::size() else {
            return;
        };
        if rows == 0 || cols == 0 {
            return;
        }
        if self.last_size == Some((rows, cols)) {
            return;
        }
        self.last_size = Some((rows, cols));
        self.terminal
            .model()
            .lock()
            .expect("model lock poisoned")
            .resize(terminal::Size::new(rows, cols));
        self.shell.set_terminal_size(rows, cols);
        self.render();
    }

    /// Writes the prompt and current input into the model and repaints.
    fn render_prompt(&mut self) {
        let prompt = self.shell.prompt(&self.hostname());
        self.terminal.write(prompt.as_bytes());
        self.render();
    }

    /// Repaints the prompt line after an edit.
    fn redraw_prompt_line(&mut self, text: &str) {
        // Erase the whole prompt region — including rows the prompt text
        // wrapped across — then re-write it, so wide input never leaves
        // stale fragments behind (spec §31: screen state stays coherent).
        let model = self.terminal.model();
        let mut model = model.lock().expect("model lock poisoned");
        let prompt = if self.continuing {
            "> ".to_owned()
        } else {
            self.shell.prompt(&self.hostname())
        };
        let full = format!("{prompt}{text}");
        let cols = usize::from(model.visible_screen().size().cols).max(1);
        let rows = full.chars().count().div_ceil(cols).max(1);
        let (cursor_row, _) = model.visible_screen().cursor();
        let first_row = (usize::from(cursor_row) + 1).saturating_sub(rows) as u16;
        for offset in 0..rows {
            let clear_row = first_row + u16::try_from(offset).unwrap_or(0);
            model.visible_screen_mut().move_cursor(clear_row, 0);
            model
                .visible_screen_mut()
                .erase(terminal::screen::EraseMode::WholeLine);
        }
        model.visible_screen_mut().move_cursor(first_row, 0);
        model.write(full.as_bytes());
        drop(model);
        self.render();
    }

    /// Renders the secondary (`> `) continuation prompt.
    fn render_continuation_prompt(&mut self) {
        self.continuing = true;
        self.terminal.write(b"> ");
        self.render();
    }

    /// Repaints the host screen if the model changed.
    ///
    /// Painting happens through the shared host lock, so frames from the
    /// main thread and the render watcher never interleave.
    fn render(&mut self) {
        let model = self.terminal.model().lock().expect("model lock poisoned");
        let mut version = self.last_version.lock().expect("version lock poisoned");
        if let Ok(mut host) = self.host_lock.try_lock() {
            let _ = render(&mut host, &model, &mut version);
        }
    }
}

/// What the prompt editor did with a key.
enum EditAction {
    /// The input changed; redraw it.
    Echo,
    /// Accept the line.
    Accept,
    /// Leave the shell.
    Exit,
    /// Nothing to do.
    Ignore,
}

/// Edits the prompt input buffer from a virtual key event.
fn edit_prompt_key(
    key: &KeyEvent,
    buffer: &mut Vec<char>,
    history: &mut [String],
    history_index: &mut usize,
) -> EditAction {
    if key.ctrl && key.character == Some('c') {
        // Ctrl+C: cancel the current line.
        buffer.clear();
        return EditAction::Echo;
    }
    if key.ctrl && key.character == Some('d') && buffer.is_empty() {
        return EditAction::Exit;
    }
    match key.key {
        Key::Character => {
            if let Some(ch) = key.character {
                if !key.ctrl && !key.alt {
                    buffer.push(ch);
                    EditAction::Echo
                } else {
                    EditAction::Ignore
                }
            } else {
                EditAction::Ignore
            }
        }
        Key::Enter => EditAction::Accept,
        Key::Backspace => {
            buffer.pop();
            EditAction::Echo
        }
        Key::ArrowUp => {
            if *history_index > 0 {
                *history_index -= 1;
                buffer.clear();
                buffer.extend(history[*history_index].chars());
                EditAction::Echo
            } else {
                EditAction::Ignore
            }
        }
        Key::ArrowDown => {
            if *history_index + 1 < history.len() {
                *history_index += 1;
                buffer.clear();
                buffer.extend(history[*history_index].chars());
                EditAction::Echo
            } else {
                buffer.clear();
                EditAction::Echo
            }
        }
        _ => EditAction::Ignore,
    }
}

/// Restores the host terminal on drop.
struct RestoreTerminal;

impl Drop for RestoreTerminal {
    fn drop(&mut self) {
        let _ = crossterm::execute!(std::io::stdout(), crossterm::cursor::Show);
        let _ = disable_raw_mode();
    }
}

/// Runs the scripted line mode: one line per host input line.
///
/// Output is plain bytes to the host streams; commands that need a terminal
/// fall back to their non-interactive behavior. Incomplete constructs (here
/// documents, multi-line `if`/`while`) buffer until they parse, so piped
/// scripts behave like scripts. Returns the exit status of the last command.
pub fn run_line_mode<R: Read + Send + Sync>(shell: &mut dyn Shell, input: &mut R) -> i32 {
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    run_lines(
        shell,
        input,
        &mut StdoutWriter(&mut stdout),
        &mut StdoutWriter(&mut stderr),
    )
}

/// The line-mode core, over generic streams (testable).
fn run_lines<R: Read + Send + Sync>(
    shell: &mut dyn Shell,
    input: &mut R,
    stdout: &mut dyn engine::Output,
    stderr: &mut dyn engine::Output,
) -> i32 {
    let mut reader = std::io::BufReader::new(input);
    let mut last_status = 0u8;
    let mut pending = String::new();
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        pending.push_str(&line);
        if shell::core::needs_continuation(&pending) {
            continue;
        }
        let trimmed = pending.trim();
        // Commands share the script's reader, so stdin-driven tools read
        // the script itself: `sudo -S` takes the following line as its
        // password, like a real scripted shell.
        let status = shell.execute(trimmed, &mut ReadInput(&mut reader), stdout, stderr);
        last_status = status.code();
        pending.clear();
        // `exit [N]` ends the session with its status.
        if let Some(exit_status) = shell.take_exit_status() {
            last_status = exit_status.code();
            break;
        }
    }
    if !pending.trim().is_empty() {
        let _ = stderr.write(b"bash: syntax error: incomplete input\n");
    }
    i32::from(last_status)
}

/// Adapts a host writer to an [`engine::Output`].
struct StdoutWriter<'a, W: Write + Send + Sync>(&'a mut W);

impl<W: Write + Send + Sync> engine::Output for StdoutWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> Result<(), engine::OutputError> {
        self.0.write_all(bytes).map_err(engine::OutputError::Io)
    }
}
/// The longest common character prefix of the candidates.
fn common_prefix(candidates: &[String]) -> String {
    let Some(first) = candidates.first() else {
        return String::new();
    };
    let mut prefix = first.clone();
    for candidate in candidates.iter().skip(1) {
        while !candidate.starts_with(&prefix) {
            prefix.pop();
        }
        if prefix.is_empty() {
            break;
        }
    }
    prefix
}

/// An [`engine::Input`] over a byte reader (line mode, scripts, tests).
///
/// Commands receive the session's own reader, so stdin-driven commands
/// read the script's remaining input — the real behavior of a scripted
/// shell. Commands that never read stdin are unaffected.
struct ReadInput<'a, R: std::io::Read + Send + Sync>(&'a mut R);

impl<R: std::io::Read + Send + Sync> Input for ReadInput<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize, engine::InputError> {
        self.0.read(buffer).map_err(engine::InputError::Io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine::{BytesOutput, Timestamp};
    use os::HostIdentity;
    use os::linux::Linux;

    fn shell() -> Box<dyn Shell + 'static> {
        let linux = Box::leak(Box::new(
            Linux::with_identity(
                &HostIdentity::new("demo", "demo-host"),
                Timestamp::from_nanos(1_000_000),
            )
            .unwrap(),
        ));
        let credentials = linux
            .unix()
            .users()
            .authenticate("demo", "demo", linux.unix().groups())
            .unwrap();
        Box::new(shell::bash::Bash::new(linux.unix(), credentials).unwrap())
    }

    #[test]
    fn line_mode_runs_commands_and_reports_status() {
        let mut shell = shell();
        let input = "ls /tmp\necho hi > /tmp/lm.txt && cat /tmp/lm.txt\nexit\n";
        let mut stdout = BytesOutput::new();
        let mut stderr = BytesOutput::new();
        let status = run_lines(
            &mut *shell,
            &mut std::io::Cursor::new(input),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(status, 0);
        let output = String::from_utf8(stdout.into_bytes()).unwrap();
        assert!(
            output.contains("hi\n"),
            "redirection output flows: {output:?}"
        );
    }

    #[test]
    fn line_mode_buffers_heredocs_across_lines() {
        let mut shell = shell();
        let input = "cat <<EOF > /tmp/heredoc.txt\nbody line\nEOF\ncat /tmp/heredoc.txt\nexit\n";
        let mut stdout = BytesOutput::new();
        let mut stderr = BytesOutput::new();
        let status = run_lines(
            &mut *shell,
            &mut std::io::Cursor::new(input),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(status, 0);
        let output = String::from_utf8(stdout.into_bytes()).unwrap();
        assert!(output.contains("body line"), "heredoc content: {output:?}");
    }

    #[test]
    fn line_mode_propagates_failure_status() {
        let mut shell = shell();
        let input = "false\n";
        let mut stdout = BytesOutput::new();
        let mut stderr = BytesOutput::new();
        let status = run_lines(
            &mut *shell,
            &mut std::io::Cursor::new(input),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(status, 1);
    }

    #[test]
    fn common_prefix_of_candidates() {
        assert_eq!(
            common_prefix(&["fruits.txt".to_owned(), "fruits.log".to_owned()]),
            "fruits."
        );
        assert_eq!(common_prefix(&["a.txt".to_owned(), "b.txt".to_owned()]), "");
        assert_eq!(common_prefix(&["only".to_owned()]), "only");
    }
}
