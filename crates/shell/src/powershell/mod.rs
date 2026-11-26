//! The PowerShell shell for Windows.
//!
//! PowerShell is the Windows shell: it tokenizes input with the real
//! PowerShell lexer ([`pwsh_parser`]), provides the classic PowerShell
//! builtins (`cd`, `pwd`/`Get-Location`, `ls`/`Get-ChildItem`,
//! `echo`/`Write-Output`, `exit`), and resolves external commands through
//! the Windows `PATH` over the virtual filesystem, executing bound Windows
//! commands (resolution: builtin → external executable).
//!
//! The grammar is PowerShell-flavored but intentionally small: statements
//! separated by `;`/newlines, pipelines via `|`, `>`/`>>`/`<` redirection,
//! quoted strings, and `$name` variables resolved from the environment.
//! PowerShell's expression language (cmdlets with `-Parameter` syntax,
//! `$_` pipeline variables, script blocks) is future work on top of this
//! core; `-` dash-parameters are passed through to commands as-is.

use engine::{BytesInput, BytesOutput, Engine, Input, Output, Pipe, Terminal, VirtualPath};
use os::runtime::ExitStatus;
use os::windows::Windows;
use os::{Environment, OperatingSystem};
use pwsh_parser::{Token, TokenKind};
mod accounts;
mod items;
mod network;
mod params;
mod registry;
mod services;
mod system;

/// The PowerShell shell.
pub struct PowerShell<'os> {
    /// The Windows OS this shell runs on.
    os: &'os Windows,
    /// The invoking account.
    actor: engine::ActorId,
    /// The current working directory.
    cwd: VirtualPath,
    /// The environment.
    environment: Environment,
    /// The session aliases (PowerShell's default alias set, plus any
    /// defined with `Set-Alias`). Aliases map a name to a cmdlet.
    aliases: std::collections::BTreeMap<String, String>,
    /// A pending `exit` request (`exit [N]`). When set, the application
    /// stops reading input; the value is the process exit status.
    exit_request: Option<ExitStatus>,
    /// The session's command history (`Get-History`), recorded by the
    /// application through [`Shell::record_history`] — one entry per
    /// completed line, exactly what the user typed.
    history: Vec<String>,
}

impl<'os> PowerShell<'os> {
    /// Creates a PowerShell shell for a session.
    ///
    /// Sessions start in the user's profile directory (or the filesystem
    /// root if the profile is not materialized).
    pub fn new(
        os: &'os Windows,
        actor: engine::ActorId,
        environment: Environment,
    ) -> Result<Self, os::OsError> {
        let user_name = os
            .users()
            .get(actor.get() as u32)
            .map(|user| user.name().to_owned())
            .unwrap_or_else(|| "Administrator".to_owned());
        let home: VirtualPath = format!("/Users/{user_name}").parse().expect("valid path");
        let cwd = if os.engine().lookup(Some(actor), &home).is_ok() {
            home
        } else {
            VirtualPath::root()
        };
        let aliases: std::collections::BTreeMap<String, String> = default_aliases()
            .into_iter()
            .map(|(name, target)| (name.to_owned(), target.to_owned()))
            .collect();
        Ok(Self {
            os,
            actor,
            cwd,
            environment,
            aliases,
            exit_request: None,
            history: Vec::new(),
        })
    }

    /// The invoking account.
    pub fn actor(&self) -> engine::ActorId {
        self.actor
    }

    /// The base environment.
    pub fn environment(&self) -> &Environment {
        &self.environment
    }

    /// Executes one line: statements on `;`/newlines, pipelines on `|`.
    fn run_line(
        &mut self,
        line: &str,
        stdin: &mut dyn Input,
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let lexed = pwsh_parser::tokenize(line);
        let mut last_status = ExitStatus::SUCCESS;
        for statement in split_statements(&lexed.tokens) {
            last_status = self.run_pipeline(&statement, line, stdin, stdout, stderr);
        }
        last_status
    }

    /// Executes one statement: a single stage, or stages joined by `|`.
    fn run_pipeline(
        &mut self,
        tokens: &[Token],
        source: &str,
        stdin: &mut dyn Input,
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let stages = split_pipeline(tokens);
        if stages.len() == 1 {
            return self.run_stage(&stages[0], source, stdin, stdout, stderr);
        }
        // Pipelines connect stages through engine pipes: each stage
        // reads its predecessor's pipe and writes the next one. Stage 0
        // reads the caller's stdin; the final stage writes the caller's
        // stdout.
        let pipes: Vec<Pipe> = (0..stages.len() - 1).map(|_| Pipe::new()).collect();
        let mut last_status = ExitStatus::SUCCESS;
        for (index, stage) in stages.iter().enumerate() {
            let is_last = index == stages.len() - 1;
            if is_last {
                let mut pipe_in = pipes[index - 1].input();
                last_status = self.run_stage(stage, source, &mut pipe_in, stdout, stderr);
            } else {
                let mut pipe_out = pipes[index].output();
                let pipe_in = if index == 0 {
                    &mut *stdin
                } else {
                    &mut pipes[index - 1].input()
                };
                last_status = self.run_stage(stage, source, pipe_in, &mut pipe_out, stderr);
            }
        }
        last_status
    }

    /// Executes one pipeline stage: a command with its arguments.
    fn run_stage(
        &mut self,
        tokens: &[Token],
        source: &str,
        stdin: &mut dyn Input,
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let mut argv = Vec::new();
        let mut stdin_source: Option<BytesInput> = None;
        let mut captured = BytesOutput::new();
        let mut stdout_redirect: Option<(String, bool)> = None;
        // Whether the stage is a bare string expression (for example
        // `"Hello, World!" > file.txt`), which PowerShell evaluates and
        // outputs rather than treating as a command.
        let mut string_expression = false;
        let mut first_word_seen = false;

        let mut index = 0;
        while index < tokens.len() {
            let token = &tokens[index];
            if !first_word_seen
                && matches!(
                    token.kind,
                    TokenKind::StringLiteral | TokenKind::StringExpandable
                )
            {
                string_expression = true;
            }
            match token.kind {
                TokenKind::Operator(_) if is_redirect(token, source) => {
                    // `>` / `>>` / `<` redirection.
                    let operator = token.text(source);
                    index += 1;
                    // Skip trivia (whitespace) before the target word.
                    while index < tokens.len()
                        && matches!(
                            tokens[index].kind,
                            TokenKind::Whitespace | TokenKind::Newline
                        )
                    {
                        index += 1;
                    }
                    let target = tokens
                        .get(index)
                        .map(|t| word_text(t, source, &self.environment).unwrap_or_default())
                        .unwrap_or_default();
                    if operator == "<" {
                        stdin_source = Some(read_file(self, &target));
                    } else {
                        stdout_redirect = Some((target, operator == ">>"));
                    }
                }
                _ => {
                    if let Some(word) = word_text(token, source, &self.environment) {
                        argv.push(word);
                        first_word_seen = true;
                    }
                }
            }
            index += 1;
        }

        if argv.is_empty() {
            return ExitStatus::SUCCESS;
        }

        // A bare string expression evaluates to its value: joined with
        // spaces and written to the output (or the redirect target).
        if string_expression {
            let value = params::unmarked(&argv).join(" ");
            if let Some((path, append)) = stdout_redirect {
                if let Err(error) =
                    self.write_redirect(&path, format!("{value}\n").as_bytes(), append)
                {
                    let _ = stderr.write(format!("{error}\n").as_bytes());
                    return ExitStatus::FAILURE;
                }
            } else {
                let _ = stdout.write(format!("{value}\n").as_bytes());
            }
            return ExitStatus::SUCCESS;
        }

        // Handle concatenated cd forms like `cd\` (cmd.exe allows `cd\` without
        // space) and `cd..`. PowerShell's aliases mean `cd\` is often typed
        // as one word; split it into command + path when needed.
        let argv = {
            let mut normalized_argv = argv;
            if normalized_argv.len() == 1 {
                let first = normalized_argv[0].clone();
                let lower = first.to_lowercase();
                for prefix in ["cd", "chdir", "sl"] {
                    if lower.starts_with(prefix) && lower.len() > prefix.len() {
                        let rest = first[prefix.len()..].to_owned();
                        if rest.starts_with('\\')
                            || rest.starts_with('/')
                            || rest.starts_with('.')
                            || rest.starts_with(':')
                        {
                            normalized_argv = vec![prefix.to_string(), rest];
                            break;
                        }
                    }
                }
            }
            normalized_argv
        };

        let command = argv[0].clone();
        // Aliases resolve to their cmdlets (PowerShell semantics: `cat`
        // is an alias for `Get-Content`, `ls` for `Get-ChildItem`, ...).
        let resolved = self
            .aliases
            .get(&command.to_lowercase())
            .cloned()
            .unwrap_or_else(|| command.clone());
        let effective_stdin: &mut dyn Input = match &mut stdin_source {
            Some(input) => input,
            None => stdin,
        };
        let effective_stdout: &mut dyn Output = if stdout_redirect.is_some() {
            &mut captured
        } else {
            stdout
        };

        // Builtins first.
        if let Some(status) =
            self.try_builtin(&resolved, &argv, effective_stdin, effective_stdout, stderr)
        {
            if let Some((path, append)) = stdout_redirect
                && let Err(error) = self.write_redirect(&path, &captured.into_bytes(), append)
            {
                let _ = stderr.write(format!("{command}: {error}\n").as_bytes());
                return ExitStatus::FAILURE;
            }
            return status;
        }

        // External resolution and execution through the shared Windows
        // machinery (resolve → record process → execute → finish); a miss
        // gets PowerShell's own phrasing.
        let argv = params::unmarked(&argv);
        let status = match crate::windows_core::run_external(
            self.os,
            self.actor,
            &self.cwd,
            &self.environment,
            &command,
            &argv,
            effective_stdin,
            effective_stdout,
            stderr,
        ) {
            Some(status) => status,
            None => {
                let _ = stderr.write(format!("{command}: The term '{command}' is not recognized as the name of a cmdlet, function, script file, or operable program.\n").as_bytes());
                ExitStatus::NOT_FOUND
            }
        };
        if let Some((path, append)) = stdout_redirect
            && let Err(error) = self.write_redirect(&path, &captured.into_bytes(), append)
        {
            let _ = stderr.write(format!("{command}: {error}\n").as_bytes());
            return ExitStatus::FAILURE;
        }
        status
    }

    /// Writes redirect output to the virtual filesystem, creating the file
    /// if needed.
    fn write_redirect(
        &self,
        path_str: &str,
        bytes: &[u8],
        append: bool,
    ) -> Result<(), os::OsError> {
        crate::windows_core::write_redirect(self.os, self.actor, &self.cwd, path_str, bytes, append)
    }

    /// Resolves a path against the working directory, accepting Windows
    /// path syntax: backslashes, drive prefixes (`C:\Users\Rey`), forward
    /// slashes, and trailing separators are all normalized to the engine's
    /// slash form.
    fn resolve_path(&self, argument: &str) -> Result<VirtualPath, os::OsError> {
        crate::windows_core::resolve_path(&self.cwd, argument)
    }

    /// The Windows display form of an engine path: `C:\Users\Rey`.
    fn display_path(&self, path: &engine::VirtualPath) -> String {
        crate::windows_core::display_path(path)
    }

    /// The display form of a raw path argument, for error messages.
    fn display_path_of(&self, argument: &str) -> String {
        match self.resolve_path(argument) {
            Ok(path) => self.display_path(&path),
            Err(_) => argument.to_owned(),
        }
    }

    /// Binds a cmdlet's arguments, reporting PowerShell's binding error on
    /// stderr when an argument fits no parameter.
    fn params(
        &self,
        argv: &[String],
        parameters: &[&'static str],
        switches: &[&'static str],
        stderr: &mut dyn Output,
    ) -> Option<params::Bound> {
        match params::bind(argv, parameters, switches) {
            Ok(bound) => Some(bound),
            Err(argument) => {
                let cmdlet = argv.first().map_or("", String::as_str);
                let _ = stderr.write(params::binding_error(cmdlet, &argument).as_bytes());
                None
            }
        }
    }

    /// Handles PowerShell builtins.
    fn try_builtin(
        &mut self,
        name: &str,
        argv: &[String],
        stdin: &mut dyn Input,
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> Option<ExitStatus> {
        match name.to_lowercase().as_str() {
            "set-location" => Some(self.builtin_cd(argv, stderr)),
            "get-location" => Some(self.builtin_pwd(stdout)),
            "get-childitem" => Some(self.builtin_ls(argv, stdout, stderr)),
            "get-content" => Some(self.builtin_cat(argv, stdout, stderr)),
            "select-string" => Some(self.builtin_select_string(argv, stdin, stdout, stderr)),
            "write-output" | "write-host" => Some(self.builtin_echo(argv, stdout)),
            "clear-host" => Some(self.builtin_clear_host(stdout)),
            "get-alias" => Some(self.builtin_get_alias(argv, stdout, stderr)),
            "set-alias" => Some(self.builtin_set_alias(argv, stderr)),
            "get-history" => Some(self.builtin_history(stdout)),
            "get-localuser" => Some(self.builtin_get_localuser(argv, stdout, stderr)),
            "new-localuser" => Some(self.builtin_new_localuser(argv, stdout, stderr)),
            "set-localuser" => Some(self.builtin_set_localuser(argv, stderr)),
            "remove-localuser" | "enable-localuser" | "disable-localuser" => {
                Some(self.builtin_change_localuser(argv, stderr))
            }
            "get-localgroup" => Some(self.builtin_get_localgroup(argv, stdout, stderr)),
            "get-localgroupmember" => Some(self.builtin_get_localgroupmember(argv, stdout, stderr)),
            "add-localgroupmember" => Some(self.builtin_edit_localgroupmember(argv, true, stderr)),
            "remove-localgroupmember" => {
                Some(self.builtin_edit_localgroupmember(argv, false, stderr))
            }
            "get-service" => Some(self.builtin_get_service(argv, stdout, stderr)),
            "start-service" | "stop-service" | "restart-service" => {
                Some(self.builtin_control_service(argv, stderr))
            }
            "set-service" => Some(self.builtin_set_service(argv, stderr)),
            "get-netfirewallprofile" => {
                Some(self.builtin_get_firewall_profile(argv, stdout, stderr))
            }
            "set-netfirewallprofile" => Some(self.builtin_set_firewall_profile(argv, stderr)),
            "get-smbshare" => Some(self.builtin_get_smbshare(argv, stdout, stderr)),
            "remove-smbshare" => Some(self.builtin_remove_smbshare(argv, stderr)),
            "get-item" => Some(self.builtin_get_item(argv, stdout, stderr)),
            "remove-item" => Some(self.builtin_remove_item(argv, stderr)),
            "set-content" => Some(self.builtin_set_content(argv, false, stderr)),
            "add-content" => Some(self.builtin_set_content(argv, true, stderr)),
            "copy-item" => Some(self.builtin_copy_item(argv, stderr)),
            "move-item" => Some(self.builtin_move_item(argv, stderr)),
            "new-item" => Some(self.builtin_new_item(argv, stdout, stderr)),
            "test-path" => Some(self.builtin_test_path(argv, stdout, stderr)),
            "get-process" => Some(self.builtin_get_process(argv, stdout, stderr)),
            "stop-process" => Some(self.builtin_stop_process(argv, stderr)),
            "get-itemproperty" => Some(self.builtin_get_itemproperty(argv, stdout, stderr)),
            "set-itemproperty" => Some(self.builtin_set_itemproperty(argv, false, stdout, stderr)),
            "new-itemproperty" => Some(self.builtin_set_itemproperty(argv, true, stdout, stderr)),
            "remove-itemproperty" => Some(self.builtin_remove_itemproperty(argv, stderr)),
            "start-sleep" => Some(self.builtin_start_sleep(argv, stderr)),
            "get-date" => Some(self.builtin_get_date(stdout)),
            "exit" => {
                let code = argv
                    .get(1)
                    .and_then(|value| value.trim().parse::<i64>().ok())
                    .map_or(0, |value| u8::try_from(value & 0xFF).unwrap_or(0));
                let status = ExitStatus::new(code);
                self.exit_request = Some(status);
                Some(status)
            }
            _ => None,
        }
    }
}

impl<'os> crate::Shell for PowerShell<'os> {
    fn name(&self) -> &'static str {
        "powershell"
    }

    fn actor(&self) -> engine::ActorId {
        self.actor
    }

    fn environment(&self) -> &os::Environment {
        &self.environment
    }

    fn engine(&self) -> &Engine {
        self.os.engine()
    }

    fn boot_time(&self) -> engine::Timestamp {
        self.os.boot_time()
    }

    fn hostname(&self) -> String {
        self.environment
            .get("COMPUTERNAME")
            .unwrap_or("vce")
            .to_owned()
    }

    fn cwd(&self) -> &VirtualPath {
        &self.cwd
    }

    fn banner(&self) -> Option<String> {
        // The classic Windows PowerShell startup banner (hidden by
        // `-NoLogo` in the real shell).
        Some(
            "Windows PowerShell\nCopyright (C) Microsoft Corporation. All rights reserved.\n"
                .to_owned(),
        )
    }

    fn prompt(&self, hostname: &str) -> String {
        let _ = hostname;
        format!("PS {}> ", self.display_path(&self.cwd))
    }

    fn set_terminal_size(&mut self, rows: u16, cols: u16) {
        self.environment.set("COLUMNS", cols.to_string());
        self.environment.set("LINES", rows.to_string());
    }

    fn execute(
        &mut self,
        line: &str,
        stdin: &mut dyn Input,
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        self.run_line(line, stdin, stdout, stderr)
    }

    fn execute_with_terminal(
        &mut self,
        line: &str,
        stdin: &mut dyn Input,
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
        _terminal: Option<&mut dyn Terminal>,
    ) -> ExitStatus {
        self.run_line(line, stdin, stdout, stderr)
    }

    fn take_exit_status(&mut self) -> Option<ExitStatus> {
        self.exit_request.take()
    }

    fn history(&self) -> &[String] {
        &self.history
    }

    fn record_history(&mut self, line: &str) {
        if line.trim().is_empty() {
            return;
        }
        self.history.push(line.to_owned());
        if self.history.len() > crate::HISTORY_LIMIT {
            self.history.remove(0);
        }
    }
}

/// The text of a token, as an argument word (quotes stripped, `$name`
/// expanded from the environment).
fn word_text(token: &Token, source: &str, environment: &Environment) -> Option<String> {
    let text = token.text(source);
    match token.kind {
        TokenKind::Whitespace
        | TokenKind::Newline
        | TokenKind::LineComment
        | TokenKind::BlockComment
        | TokenKind::Semicolon
        | TokenKind::Pipe
        | TokenKind::LCurly
        | TokenKind::RCurly
        | TokenKind::LParen
        | TokenKind::RParen
        | TokenKind::Comma => None,
        TokenKind::StringLiteral => Some(params::mark_quoted(unquote(text))),
        TokenKind::StringExpandable => Some(params::mark_quoted(expand_string(text, environment))),
        TokenKind::Variable => {
            let name = text.trim_start_matches('$');
            Some(environment.get(name).unwrap_or("").to_owned())
        }
        TokenKind::Operator(_) if is_redirect(token, source) => None,
        _ => Some(text.to_owned()),
    }
}

/// Whether an operator token is a redirection (`>`, `>>`, `<`).
fn is_redirect(token: &Token, source: &str) -> bool {
    let text = token.text(source);
    matches!(text, ">" | ">>" | "<")
}

/// Strips the surrounding quotes of a literal string.
fn unquote(text: &str) -> String {
    if let Some(inner) = text
        .strip_prefix('\'')
        .and_then(|value| value.strip_suffix('\''))
    {
        inner.replace("''", "'")
    } else if let Some(inner) = text
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
    {
        inner.to_owned()
    } else {
        text.to_owned()
    }
}

/// Expands `$name` inside a double-quoted string.
fn expand_string(text: &str, environment: &Environment) -> String {
    let mut result = String::new();
    let mut chars = text.trim_matches('"').chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '$' {
            let mut name = String::new();
            while let Some(&next) = chars.peek() {
                if next.is_alphanumeric() || next == '_' {
                    name.push(next);
                    chars.next();
                } else {
                    break;
                }
            }
            result.push_str(environment.get(&name).unwrap_or(""));
        } else {
            result.push(ch);
        }
    }
    result
}

/// Reads a file's content for a `<` redirect.
fn read_file(shell: &PowerShell<'_>, path: &str) -> BytesInput {
    let engine = shell.os.engine();
    let actor = Some(shell.actor);
    let Ok(path) = shell.resolve_path(path) else {
        return BytesInput::new(Vec::new());
    };
    let content = engine
        .lookup(actor, &path)
        .ok()
        .and_then(|object| engine.read(actor, object).ok().flatten())
        .unwrap_or_default();
    BytesInput::new(content)
}

/// Splits a token stream into statements on `;` and newlines.
fn split_statements(tokens: &[Token]) -> Vec<Vec<Token>> {
    let mut statements = Vec::new();
    let mut current = Vec::new();
    for token in tokens {
        if matches!(token.kind, TokenKind::Semicolon | TokenKind::Newline) {
            if !current.is_empty() {
                statements.push(std::mem::take(&mut current));
            }
        } else {
            current.push(*token);
        }
    }
    if !current.is_empty() {
        statements.push(current);
    }
    statements
}

/// Splits a statement's tokens into pipeline stages on `|`.
fn split_pipeline(tokens: &[Token]) -> Vec<Vec<Token>> {
    let mut stages = Vec::new();
    let mut current = Vec::new();
    for token in tokens {
        if token.kind == TokenKind::Pipe {
            if !current.is_empty() {
                stages.push(std::mem::take(&mut current));
            }
        } else {
            current.push(*token);
        }
    }
    if !current.is_empty() {
        stages.push(current);
    }
    stages
}

/// The PowerShell default alias set (the classic Windows PowerShell 5.1
/// aliases, mapping short names to their cmdlets).
fn default_aliases() -> [(&'static str, &'static str); 37] {
    [
        ("cat", "Get-Content"),
        ("cd", "Set-Location"),
        ("chdir", "Set-Location"),
        ("clear", "Clear-Host"),
        ("cls", "Clear-Host"),
        ("copy", "Copy-Item"),
        ("cp", "Copy-Item"),
        ("del", "Remove-Item"),
        ("dir", "Get-ChildItem"),
        ("echo", "Write-Output"),
        ("gc", "Get-Content"),
        ("gci", "Get-ChildItem"),
        ("gi", "Get-Item"),
        ("gl", "Get-Location"),
        ("h", "Get-History"),
        ("history", "Get-History"),
        ("ls", "Get-ChildItem"),
        ("gps", "Get-Process"),
        ("kill", "Stop-Process"),
        ("mi", "Move-Item"),
        ("mv", "Move-Item"),
        ("ni", "New-Item"),
        ("ps", "Get-Process"),
        ("pwd", "Get-Location"),
        ("gp", "Get-ItemProperty"),
        ("sp", "Set-ItemProperty"),
        ("rp", "Remove-ItemProperty"),
        ("rd", "Remove-Item"),
        ("rm", "Remove-Item"),
        ("rmdir", "Remove-Item"),
        ("sal", "Set-Alias"),
        ("sc", "Set-Content"),
        ("sleep", "Start-Sleep"),
        ("sl", "Set-Location"),
        ("gd", "Get-Date"),
        ("type", "Get-Content"),
        ("write", "Write-Output"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Shell;
    use engine::Timestamp;
    use os::HostIdentity;
    use os::windows::Windows;

    fn session() -> (Box<PowerShell<'static>>, &'static Windows) {
        let windows = Box::leak(Box::new(
            Windows::with_identity(
                &HostIdentity::new("demo", "demo-host"),
                Timestamp::from_nanos(1_000_000),
            )
            .unwrap(),
        ));
        let actor = windows.authenticate("demo", "demo").unwrap();
        let shell =
            Box::new(PowerShell::new(windows, actor, windows.environment().clone()).unwrap());
        (shell, windows)
    }

    #[test]
    fn powershell_runs_builtins_and_prompt() {
        let (mut shell, _windows) = session();
        assert_eq!(shell.prompt("demo-host"), "PS C:\\Users\\demo> ");
        let mut stdout = BytesOutput::new();
        let mut stderr = BytesOutput::new();
        shell.execute(
            "echo hello",
            &mut BytesInput::new(b""),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(stdout.bytes(), b"hello\n");
        shell.execute("pwd", &mut BytesInput::new(b""), &mut stdout, &mut stderr);
        assert!(String::from_utf8_lossy(stdout.bytes()).contains("C:\\Users\\demo"));
    }

    #[test]
    fn powershell_lists_the_profile() {
        let (mut shell, _windows) = session();
        let mut stdout = BytesOutput::new();
        let mut stderr = BytesOutput::new();
        shell.execute("ls", &mut BytesInput::new(b""), &mut stdout, &mut stderr);
        let text = String::from_utf8(stdout.into_bytes()).unwrap();
        assert!(text.contains("Desktop"), "profile folders: {text}");
        assert!(text.contains("Documents"));
    }

    #[test]
    fn powershell_reports_missing_commands() {
        let (mut shell, _windows) = session();
        let mut stdout = BytesOutput::new();
        let mut stderr = BytesOutput::new();
        let status = shell.execute(
            "not-a-command",
            &mut BytesInput::new(b""),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(status, ExitStatus::NOT_FOUND);
        assert!(String::from_utf8_lossy(stderr.bytes()).contains("not recognized"));
    }

    #[test]
    fn powershell_aliases_resolve_to_cmdlets() {
        let (mut shell, _windows) = session();
        let mut stdout = BytesOutput::new();
        let mut stderr = BytesOutput::new();
        shell.execute(
            "echo hello > t.txt",
            &mut BytesInput::new(b""),
            &mut stdout,
            &mut stderr,
        );
        // `cat` is an alias for Get-Content.
        let status = shell.execute(
            "cat t.txt",
            &mut BytesInput::new(b""),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(status, ExitStatus::SUCCESS);
        assert_eq!(stdout.bytes(), b"hello\n");
        // Get-Alias reports the mapping.
        let mut alias_out = BytesOutput::new();
        shell.execute(
            "Get-Alias cat",
            &mut BytesInput::new(b""),
            &mut alias_out,
            &mut stderr,
        );
        assert_eq!(
            String::from_utf8_lossy(alias_out.bytes()),
            "\nCommandType     Name                                               Version    Source\n-----------     ----                                               -------    ------\nAlias           cat -> Get-Content\n\n"
        );
    }

    #[test]
    fn set_content_preserves_dash_prefixed_values() {
        let (mut shell, _windows) = session();
        let mut stdout = BytesOutput::new();
        let mut stderr = BytesOutput::new();
        let status = shell.execute(
            "Set-Content -Path Desktop\\work-order.txt -Value '- first item' '--------' 'company''s policy'",
            &mut BytesInput::new(b""),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(
            status,
            ExitStatus::SUCCESS,
            "{}",
            String::from_utf8_lossy(stderr.bytes())
        );

        let mut contents = BytesOutput::new();
        let status = shell.execute(
            "Get-Content Desktop\\work-order.txt",
            &mut BytesInput::new(b""),
            &mut contents,
            &mut stderr,
        );
        assert_eq!(status, ExitStatus::SUCCESS);
        assert_eq!(
            contents.bytes(),
            b"- first item\n--------\ncompany's policy\n"
        );
    }

    #[test]
    fn powershell_cd_and_variables() {
        let (mut shell, _windows) = session();
        let mut stdout = BytesOutput::new();
        let mut stderr = BytesOutput::new();
        shell.execute(
            "cd C:\\Windows\\System32",
            &mut BytesInput::new(b""),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(shell.cwd().to_string(), "/Windows/System32");
        shell.execute("pwd", &mut BytesInput::new(b""), &mut stdout, &mut stderr);
        assert!(String::from_utf8_lossy(stdout.bytes()).contains("C:\\Windows\\System32"));
        // Trailing separators and forward slashes normalize too.
        let status = shell.execute(
            "cd C:/Users/demo/Desktop/",
            &mut BytesInput::new(b""),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(status, ExitStatus::SUCCESS);
        assert_eq!(shell.cwd().to_string(), "/Users/demo/Desktop");
    }

    #[test]
    fn cd_backslash_goes_to_root() {
        let (mut shell, _) = session();
        let mut stdout = BytesOutput::new();
        let mut stderr = BytesOutput::new();
        shell.execute(
            "cd C:\\Windows",
            &mut BytesInput::new(b""),
            &mut stdout,
            &mut stderr,
        );
        assert_eq!(shell.cwd().to_string(), "/Windows");
        stdout = BytesOutput::new();
        stderr = BytesOutput::new();
        let status = shell.execute("cd \\", &mut BytesInput::new(b""), &mut stdout, &mut stderr);
        assert_eq!(status, os::runtime::ExitStatus::SUCCESS);
        assert_eq!(shell.cwd().to_string(), "/");
        shell.execute(
            "cd C:\\Windows",
            &mut BytesInput::new(b""),
            &mut stdout,
            &mut stderr,
        );
        stdout = BytesOutput::new();
        stderr = BytesOutput::new();
        let status = shell.execute("cd\\", &mut BytesInput::new(b""), &mut stdout, &mut stderr);
        assert_eq!(status, os::runtime::ExitStatus::SUCCESS);
        assert_eq!(shell.cwd().to_string(), "/");
    }

    #[test]
    fn needs_continuation_for_powershell_is_false_for_cd_backslash() {
        let (shell, _) = session();
        assert!(!shell.needs_continuation("cd \\\n"));
        assert!(!shell.needs_continuation("cd C:\\Windows\n"));
    }
}
