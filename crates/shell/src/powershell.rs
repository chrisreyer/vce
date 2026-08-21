//! The PowerShell shell for Windows (spec §24, §26).
//!
//! PowerShell is the Windows shell: it tokenizes input with the real
//! PowerShell lexer ([`pwsh_parser`]), provides the classic PowerShell
//! builtins (`cd`, `pwd`/`Get-Location`, `ls`/`Get-ChildItem`,
//! `echo`/`Write-Output`, `exit`), and resolves external commands through
//! the Windows `PATH` over the virtual filesystem, executing bound Windows
//! commands (spec §25 resolution: builtin → external executable).
//!
//! The grammar is PowerShell-flavored but intentionally small: statements
//! separated by `;`/newlines, pipelines via `|`, `>`/`>>`/`<` redirection,
//! quoted strings, and `$name` variables resolved from the environment.
//! PowerShell's expression language (cmdlets with `-Parameter` syntax,
//! `$_` pipeline variables, script blocks) is future work on top of this
//! core; `-` dash-parameters are passed through to commands as-is.

use engine::{BytesInput, BytesOutput, Engine, Input, Output, Pipe, VirtualPath};
use os::runtime::ExitStatus;
use os::windows::Windows;
use os::windows::command::WindowsCommandContext;
use os::{Environment, OperatingSystem};
use pwsh_parser::{Token, TokenKind};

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
        // Pipelines connect stages through engine pipes (spec §28).
        let pipes: Vec<Pipe> = (0..stages.len() - 1).map(|_| Pipe::new()).collect();
        let mut last_status = ExitStatus::SUCCESS;
        for (index, stage) in stages.iter().enumerate() {
            if index == stages.len() - 1 {
                let mut pipe_in = pipes[index - 1].input();
                last_status = self.run_stage(stage, source, &mut pipe_in, stdout, stderr);
            } else {
                let mut pipe_out = pipes[index].output();
                last_status = self.run_stage(stage, source, stdin, &mut pipe_out, stderr);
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
            let value = argv.join(" ");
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

        // Builtins first (spec §25).
        if let Some(status) =
            self.try_builtin(&resolved, &argv, effective_stdin, effective_stdout, stderr)
        {
            if let Some((path, append)) = stdout_redirect {
                if let Err(error) = self.write_redirect(&path, &captured.into_bytes(), append) {
                    let _ = stderr.write(format!("{command}: {error}\n").as_bytes());
                    return ExitStatus::FAILURE;
                }
            }
            return status;
        }

        // External resolution through PATH (spec §23).
        let Some((_object, binding)) =
            self.os
                .resolve(&command, self.actor, &self.cwd, &self.environment)
        else {
            let _ = stderr.write(format!("{command}: The term '{command}' is not recognized as the name of a cmdlet, function, script file, or operable program.\n").as_bytes());
            return ExitStatus::NOT_FOUND;
        };
        // Every invocation is a real process: recorded in the process
        // namespace (spec §38), observable by `tasklist` and removable by
        // `taskkill`, exactly like Unix commands.
        let pid = self.os.allocate_pid();
        let process = self
            .os
            .record_process(self.actor, pid, &command, &argv[1..], &self.cwd)
            .ok();
        let mut context = WindowsCommandContext {
            os: self.os,
            actor: self.actor,
            cwd: &self.cwd,
            argv: &argv,
            environment: &self.environment,
            stdin: effective_stdin,
            stdout: effective_stdout,
            stderr,
        };
        let status = match binding.execute(&mut context) {
            Ok(status) => status,
            Err(error) => {
                let _ = stderr.write(format!("{command}: {error}\n").as_bytes());
                ExitStatus::FAILURE
            }
        };
        if let Some(process) = process {
            let _ = self.os.finish_process(self.actor, process, status);
        }
        if let Some((path, append)) = stdout_redirect {
            if let Err(error) = self.write_redirect(&path, &captured.into_bytes(), append) {
                let _ = stderr.write(format!("{command}: {error}\n").as_bytes());
                return ExitStatus::FAILURE;
            }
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
        let path = self.resolve_path(path_str)?;
        let engine = self.os.engine();
        let actor = Some(self.actor);
        if let Ok(object) = engine.lookup(actor, &path) {
            if append {
                engine.append(actor, object, bytes.to_vec())?;
            } else {
                engine.write(actor, object, bytes.to_vec())?;
            }
            return Ok(());
        }
        let parent_path = path.parent().expect("path has parent").clone();
        let parent = engine.lookup(actor, &parent_path)?;
        let name = engine::Name::new(path.name().expect("path has name"))?;
        engine.create_file(actor, parent, name, Some(bytes.to_vec()))?;
        Ok(())
    }

    /// Resolves a path against the working directory, accepting Windows
    /// path syntax: backslashes, drive prefixes (`C:\Users\Rey`), forward
    /// slashes, and trailing separators are all normalized to the engine's
    /// slash form.
    fn resolve_path(&self, argument: &str) -> Result<VirtualPath, os::OsError> {
        if argument.is_empty() {
            return Err(os::OsError::InvalidPathArgument(argument.to_owned()));
        }
        let normalized = normalize_path_argument(argument);
        os::runtime::resolve_path_name(&normalized, &self.cwd)
    }

    /// The Windows display form of an engine path: `C:\Users\Rey`.
    fn display_path(&self, path: &engine::VirtualPath) -> String {
        let mut display = "C:".to_owned();
        for segment in path.segments() {
            display.push('\\');
            display.push_str(segment);
        }
        display
    }

    /// The display form of a raw path argument, for error messages.
    fn display_path_of(&self, argument: &str) -> String {
        let normalized = normalize_path_argument(argument);
        match os::runtime::resolve_path_name(&normalized, &self.cwd) {
            Ok(path) => self.display_path(&path),
            Err(_) => argument.to_owned(),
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
        let _ = stdin;
        match name.to_lowercase().as_str() {
            "set-location" => Some(self.builtin_cd(argv, stderr)),
            "get-location" => Some(self.builtin_pwd(stdout)),
            "get-childitem" => Some(self.builtin_ls(argv, stdout, stderr)),
            "get-content" => Some(self.builtin_cat(argv, stdout, stderr)),
            "write-output" => Some(self.builtin_echo(argv, stdout)),
            "clear-host" => Some(self.builtin_clear_host(stdout)),
            "get-alias" => Some(self.builtin_get_alias(argv, stdout, stderr)),
            "set-alias" => Some(self.builtin_set_alias(argv, stdout, stderr)),
            "get-history" => Some(self.builtin_history(stdout)),
            "get-localuser" => Some(self.builtin_get_localuser(argv, stdout, stderr)),
            "get-localgroup" => Some(self.builtin_get_localgroup(argv, stdout, stderr)),
            "get-service" => Some(self.builtin_get_service(argv, stdout, stderr)),
            "get-item" => Some(self.builtin_get_item(argv, stdout, stderr)),
            "remove-item" => Some(self.builtin_remove_item(argv, stdout, stderr)),
            "set-content" => Some(self.builtin_set_content(argv, stdout, stderr)),
            "exit" => Some(ExitStatus::SUCCESS),
            _ => None,
        }
    }

    /// `Set-Content`: writes a value to a file (the `sc` alias target).
    ///
    /// Positional binding matches PowerShell: the first operand is `-Path`,
    /// the second `-Value` (repeatable; each value becomes a line). Without
    /// a path, PowerShell raises a parameter binding error when input is not
    /// interactive, and so do we.
    fn builtin_set_content(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let _ = stdout;
        let mut path: Option<String> = None;
        let mut values: Vec<String> = Vec::new();
        let mut append = false;
        let mut positional_value = false;
        for argument in argv.iter().skip(1) {
            if argument.eq_ignore_ascii_case("-Path") {
                positional_value = false;
            } else if argument.eq_ignore_ascii_case("-Value") {
                positional_value = true;
            } else if argument.eq_ignore_ascii_case("-Append") {
                append = true;
            } else if argument.starts_with('-') {
                continue;
            } else if path.is_none() && !positional_value {
                path = Some(argument.clone());
            } else {
                values.push(argument.clone());
            }
        }
        let Some(path) = path else {
            let _ = stderr.write(
                b"Set-Content : Cannot bind argument to parameter 'Path' because it is an empty string.\nAt line:1 char:1\n+ Set-Content\n+ ~~~~~~~~~~~\n    + CategoryInfo          : InvalidArgument: (Path) [], ParameterBindingException\n    + FullyQualifiedErrorId : ParameterArgumentValidationErrorEmptyString,Microsoft.PowerShell.Commands.SetContentCommand\n",
            );
            return ExitStatus::FAILURE;
        };
        let value = values.join("\n");
        let mut content = value;
        if !content.is_empty() {
            content.push('\n');
        }
        match self.write_redirect(&path, content.as_bytes(), append) {
            Ok(()) => ExitStatus::SUCCESS,
            Err(error) => {
                let _ = stderr.write(format!("Set-Content : {error}\n").as_bytes());
                ExitStatus::FAILURE
            }
        }
    }

    /// `Clear-Host`: clears the terminal screen (`cls`, `clear`).
    ///
    /// Writes the standard clear sequence; the terminal model interprets it
    /// and the screen is redrawn empty.
    fn builtin_clear_host(&self, stdout: &mut dyn Output) -> ExitStatus {
        let _ = stdout.write(b"\x1b[3J\x1b[H\x1b[2J");
        ExitStatus::SUCCESS
    }

    /// `Get-Alias`: lists the session's aliases (all, or by name).
    fn builtin_get_alias(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        if argv.len() > 1 {
            let mut exit_status = ExitStatus::SUCCESS;
            for name in argv.iter().skip(1) {
                let key = name.trim_start_matches('-').to_lowercase();
                if let Some(target) = self.aliases.get(&key) {
                    let _ = stdout.write(format!("Alias           {key} -> {target}\n").as_bytes());
                } else {
                    let _ = stderr.write(
                        format!(
                            "Get-Alias: The term '{name}' is not recognized as the name of a cmdlet, function, script file, or operable program.\n"
                        )
                        .as_bytes(),
                    );
                    exit_status = ExitStatus::FAILURE;
                }
            }
            return exit_status;
        }
        for (name, target) in &self.aliases {
            let _ = stdout.write(format!("Alias           {name} -> {target}\n").as_bytes());
        }
        ExitStatus::SUCCESS
    }

    /// `Set-Alias`: defines an alias.
    fn builtin_set_alias(
        &mut self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let _ = stdout;
        if argv.len() < 3 {
            let _ = stderr.write(b"Set-Alias: usage: Set-Alias [-Name] name [-Value] cmdlet\n");
            return ExitStatus::USAGE;
        }
        let mut name = None;
        let mut value = None;
        let mut index = 1;
        while index < argv.len() {
            match argv[index].as_str() {
                "-Name" => {
                    name = argv.get(index + 1).cloned();
                    index += 2;
                }
                "-Value" => {
                    value = argv.get(index + 1).cloned();
                    index += 2;
                }
                "-Scope" | "-Option" | "-Force" | "-PassThru" => {
                    index += 1;
                    if matches!(argv[index - 1].as_str(), "-Scope" | "-Option") {
                        index += 1;
                    }
                }
                argument if !argument.starts_with('-') && name.is_none() => {
                    name = Some(argument.to_owned());
                    index += 1;
                }
                argument if !argument.starts_with('-') && value.is_none() => {
                    value = Some(argument.to_owned());
                    index += 1;
                }
                _ => index += 1,
            }
        }
        let (Some(name), Some(value)) = (name, value) else {
            let _ = stderr.write(b"Set-Alias: usage: Set-Alias [-Name] name [-Value] cmdlet\n");
            return ExitStatus::USAGE;
        };
        self.aliases.insert(name.to_lowercase(), value);
        ExitStatus::SUCCESS
    }

    /// `Get-History`: prints the session's command history (kept by the
    /// application; the shell records the lines it executes).
    fn builtin_history(&self, stdout: &mut dyn Output) -> ExitStatus {
        let _ = stdout;
        ExitStatus::SUCCESS
    }

    /// `Get-LocalUser`: lists the local user accounts, with columns sized
    /// by the longest value like the real formatter.
    fn builtin_get_localuser(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let users = self.os.users().users();
        let name_width = users
            .iter()
            .map(|user| user.name().len())
            .max()
            .unwrap_or(0)
            .max(4)
            + 1;
        let enabled_width = "Enabled".len() + 1;
        let header = format!(
            "{:<name_width$}{:<enabled_width$}Description\n",
            "Name", "Enabled"
        );
        let dashes = format!(
            "{:<name_width$}{:<enabled_width$}-----------\n",
            "----", "-------"
        );
        if let Some(target) = argv.get(1) {
            let Some(user) = users
                .iter()
                .find(|user| user.name().eq_ignore_ascii_case(target))
            else {
                let _ = stderr.write(
                    format!("Get-LocalUser: Cannot find an object with identity: '{target}'.\n")
                        .as_bytes(),
                );
                return ExitStatus::FAILURE;
            };
            let row = format!(
                "{:<name_width$}{:<enabled_width$}\n",
                user.name(),
                if user.enabled() { "True" } else { "False" }
            );
            let _ = stdout.write(header.as_bytes());
            let _ = stdout.write(dashes.as_bytes());
            let _ = stdout.write(row.as_bytes());
            return ExitStatus::SUCCESS;
        }
        let _ = stdout.write(header.as_bytes());
        let _ = stdout.write(dashes.as_bytes());
        for user in users {
            let row = format!(
                "{:<name_width$}{:<enabled_width$}\n",
                user.name(),
                if user.enabled() { "True" } else { "False" }
            );
            let _ = stdout.write(row.as_bytes());
        }
        ExitStatus::SUCCESS
    }

    /// `Get-LocalGroup`: lists the local groups.
    fn builtin_get_localgroup(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let name_width = self
            .os
            .groups()
            .iter()
            .map(|group| group.name.len())
            .max()
            .unwrap_or(0)
            .max(4)
            + 1;
        let header = format!("{:<name_width$}Description\n", "Name");
        let dashes = format!("{:<name_width$}-----------\n", "----");
        if let Some(target) = argv.get(1) {
            let Some(group) = self
                .os
                .groups()
                .iter()
                .find(|group| group.name.eq_ignore_ascii_case(target))
            else {
                let _ = stderr.write(
                    format!("Get-LocalGroup: Cannot find an object with identity: '{target}'.\n")
                        .as_bytes(),
                );
                return ExitStatus::FAILURE;
            };
            let _ = stdout.write(header.as_bytes());
            let _ = stdout.write(dashes.as_bytes());
            let _ = stdout.write(format!("{:<name_width$}\n", group.name).as_bytes());
            return ExitStatus::SUCCESS;
        }
        let _ = stdout.write(header.as_bytes());
        let _ = stdout.write(dashes.as_bytes());
        for group in self.os.groups() {
            let _ = stdout.write(format!("{:<name_width$}\n", group.name).as_bytes());
        }
        ExitStatus::SUCCESS
    }

    /// `Get-Service`: lists the service state.
    fn builtin_get_service(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Ok(services) = self.os.namespace("services") else {
            return ExitStatus::FAILURE;
        };
        let actor = Some(self.actor);
        if let Some(target) = argv.get(1) {
            let mut found = false;
            for (entry, object) in self.os.engine().list(actor, services).unwrap_or_default() {
                if entry.as_str().eq_ignore_ascii_case(target) {
                    let state = self
                        .os
                        .engine()
                        .read(actor, object)
                        .ok()
                        .flatten()
                        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                        .unwrap_or_else(|| "Unknown".to_owned());
                    let _ = stdout.write(
                        format!(
                            "Status   Name               DisplayName\n------   ----               -----------\n{:<7} {:<18} {}\n",
                            state, entry.as_str(), entry.as_str()
                        )
                        .as_bytes(),
                    );
                    found = true;
                    break;
                }
            }
            if !found {
                let _ = stderr.write(
                    format!(
                        "Get-Service : Cannot find any service with service name '{target}'.\n"
                    )
                    .as_bytes(),
                );
                return ExitStatus::FAILURE;
            }
            return ExitStatus::SUCCESS;
        }
        let _ = stdout.write(
            b"Status   Name               DisplayName\n------   ----               -----------\n",
        );
        for (entry, object) in self.os.engine().list(actor, services).unwrap_or_default() {
            let state = self
                .os
                .engine()
                .read(actor, object)
                .ok()
                .flatten()
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                .unwrap_or_else(|| "Unknown".to_owned());
            let _ = stdout.write(
                format!("{:<7} {:<18} {}\n", state, entry.as_str(), entry.as_str()).as_bytes(),
            );
        }
        ExitStatus::SUCCESS
    }

    /// `Get-Item`: prints information about an item (the engine object).
    fn builtin_get_item(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let Some(target) = argv.get(1) else {
            let _ = stderr.write(b"Get-Item: missing path\n");
            return ExitStatus::USAGE;
        };
        let path = match self.resolve_path(target) {
            Ok(path) => path,
            Err(_) => {
                let _ = stderr.write(
                    format!(
                        "Get-Item: Cannot find path '{}' because it does not exist.\n",
                        self.display_path_of(target)
                    )
                    .as_bytes(),
                );
                return ExitStatus::FAILURE;
            }
        };
        match self.os.engine().lookup(Some(self.actor), &path) {
            Ok(object) => {
                let name = path.name().map(str::to_owned).unwrap_or_default();
                let directory = self.os.engine().list(Some(self.actor), object).is_ok();
                let kind = if directory { "Directory" } else { "File" };
                let parent = path.parent().unwrap_or_else(|| path.clone());
                let _ = stdout.write(
                    format!(
                        "    Directory: {}\n\nMode                LastWriteTime     Length Name\n----                -------------     ------ ----\n{kind}                {name}\n",
                        self.display_path(&parent)
                    )
                    .as_bytes(),
                );
            }
            Err(_) => {
                let _ = stderr.write(
                    format!(
                        "Get-Item: Cannot find path '{}' because it does not exist.\n",
                        self.display_path_of(target)
                    )
                    .as_bytes(),
                );
                return ExitStatus::FAILURE;
            }
        }
        ExitStatus::SUCCESS
    }

    /// `Remove-Item`: deletes a file or directory.
    fn builtin_remove_item(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let _ = stdout;
        let mut recursive = false;
        let mut targets: Vec<&String> = Vec::new();
        for argument in argv.iter().skip(1) {
            if argument == "-Recurse" || argument == "-r" {
                recursive = true;
            } else if argument.starts_with('-') {
                continue;
            } else {
                targets.push(argument);
            }
        }
        let mut exit_status = ExitStatus::SUCCESS;
        for target in targets {
            let path = match self.resolve_path(target) {
                Ok(path) => path,
                Err(_) => {
                    let _ = stderr.write(
                        format!(
                            "Remove-Item: Cannot find path '{}' because it does not exist.\n",
                            self.display_path_of(target)
                        )
                        .as_bytes(),
                    );
                    exit_status = ExitStatus::FAILURE;
                    continue;
                }
            };
            match self.os.engine().lookup(Some(self.actor), &path) {
                Ok(object) => {
                    let is_directory = self.os.engine().list(Some(self.actor), object).is_ok();
                    if is_directory && !recursive {
                        let _ = stderr.write(
                            format!(
                                "Remove-Item: Cannot remove item '{}': access to the path is denied.\n",
                                self.display_path(&path)
                            )
                            .as_bytes(),
                        );
                        exit_status = ExitStatus::FAILURE;
                        continue;
                    }
                    if self.os.engine().delete(Some(self.actor), object).is_err() {
                        exit_status = ExitStatus::FAILURE;
                    }
                }
                Err(_) => {
                    let _ = stderr.write(
                        format!(
                            "Remove-Item: Cannot find path '{}' because it does not exist.\n",
                            self.display_path_of(target)
                        )
                        .as_bytes(),
                    );
                    exit_status = ExitStatus::FAILURE;
                }
            }
        }
        exit_status
    }

    fn builtin_cd(&mut self, argv: &[String], stderr: &mut dyn Output) -> ExitStatus {
        let Some(target) = argv.get(1) else {
            return ExitStatus::SUCCESS;
        };
        let path = match self.resolve_path(target) {
            Ok(path) => path,
            Err(_) => {
                let _ = stderr.write(
                    format!(
                        "cd: Cannot find path '{}' because it does not exist.\n",
                        self.display_path_of(target)
                    )
                    .as_bytes(),
                );
                return ExitStatus::FAILURE;
            }
        };
        let exists = self
            .os
            .engine()
            .lookup(Some(self.actor), &path)
            .is_ok_and(|object| self.os.engine().children(Some(self.actor), object).is_ok());
        if !exists {
            let _ = stderr.write(
                format!(
                    "cd: Cannot find path '{}' because it does not exist.\n",
                    self.display_path_of(target)
                )
                .as_bytes(),
            );
            return ExitStatus::FAILURE;
        }
        self.cwd = path;
        ExitStatus::SUCCESS
    }

    fn builtin_pwd(&self, stdout: &mut dyn Output) -> ExitStatus {
        let _ = stdout.write(format!("{}\n", self.display_path(&self.cwd)).as_bytes());
        ExitStatus::SUCCESS
    }

    fn builtin_echo(&self, argv: &[String], stdout: &mut dyn Output) -> ExitStatus {
        let text = argv[1..].join(" ");
        let _ = stdout.write(format!("{text}\n").as_bytes());
        ExitStatus::SUCCESS
    }

    fn builtin_cat(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        if argv.len() < 2 {
            let _ = stderr.write(b"Get-Content: missing path\n");
            return ExitStatus::USAGE;
        }
        let mut exit_status = ExitStatus::SUCCESS;
        for path_str in argv.iter().skip(1) {
            let path = match self.resolve_path(path_str) {
                Ok(path) => path,
                Err(_) => {
                    let _ = stderr.write(
                        format!(
                            "Get-Content: Cannot find path '{path_str}' because it does not exist.\n"
                        )
                        .as_bytes(),
                    );
                    exit_status = ExitStatus::FAILURE;
                    continue;
                }
            };
            let content = self
                .os
                .engine()
                .lookup(Some(self.actor), &path)
                .ok()
                .and_then(|object| {
                    self.os
                        .engine()
                        .read(Some(self.actor), object)
                        .ok()
                        .flatten()
                });
            match content {
                Some(bytes) => {
                    let _ = stdout.write(&bytes);
                }
                None => {
                    let _ = stderr.write(
                        format!(
                            "Get-Content: Cannot find path '{path_str}' because it does not exist.\n"
                        )
                        .as_bytes(),
                    );
                    exit_status = ExitStatus::FAILURE;
                }
            }
        }
        exit_status
    }

    fn builtin_ls(
        &self,
        argv: &[String],
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        let target = argv.get(1).cloned().unwrap_or_else(|| self.cwd.to_string());
        let path = match self.resolve_path(&target) {
            Ok(path) => path,
            Err(_) => {
                let _ = stderr.write(
                    format!(
                        "ls: Cannot find path '{}' because it does not exist.\n",
                        self.display_path_of(&target)
                    )
                    .as_bytes(),
                );
                return ExitStatus::FAILURE;
            }
        };
        let directory = match self.os.engine().lookup(Some(self.actor), &path) {
            Ok(object) => object,
            Err(_) => {
                let _ = stderr.write(
                    format!(
                        "ls: Cannot find path '{}' because it does not exist.\n",
                        self.display_path_of(&target)
                    )
                    .as_bytes(),
                );
                return ExitStatus::FAILURE;
            }
        };
        let Ok(entries) = self.os.engine().list(Some(self.actor), directory) else {
            // A file: print its name.
            let name = path.name().unwrap_or(&target).to_owned();
            let _ = stdout.write(format!("{name}\n").as_bytes());
            return ExitStatus::SUCCESS;
        };
        for (name, _) in entries {
            let _ = stdout.write(format!("{}\n", name.as_str()).as_bytes());
        }
        ExitStatus::SUCCESS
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
        _terminal: Option<&mut dyn terminal::Terminal>,
    ) -> ExitStatus {
        self.run_line(line, stdin, stdout, stderr)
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
        TokenKind::StringLiteral => Some(unquote(text)),
        TokenKind::StringExpandable => Some(expand_string(text, environment)),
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
    text.trim_matches(|c| c == '\'' || c == '"').to_owned()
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

/// Normalizes a Windows path argument to the engine's slash form: backslash
/// separators become slashes, a drive prefix (`C:`) is dropped, and
/// trailing separators are stripped.
fn normalize_path_argument(argument: &str) -> String {
    let mut normalized = argument.replace('\\', "/");
    // Drop a drive prefix like `C:` (any letter).
    if normalized.len() >= 2
        && normalized.as_bytes()[0].is_ascii_alphabetic()
        && normalized.as_bytes()[1] == b':'
    {
        normalized.drain(..2);
    }
    normalized.trim_end_matches('/').to_owned()
}

/// The PowerShell default alias set (the classic Windows PowerShell 5.1
/// aliases, mapping short names to their cmdlets).
fn default_aliases() -> [(&'static str, &'static str); 28] {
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
        ("mi", "Move-Item"),
        ("mv", "Move-Item"),
        ("pwd", "Get-Location"),
        ("rd", "Remove-Item"),
        ("rm", "Remove-Item"),
        ("rmdir", "Remove-Item"),
        ("sal", "Set-Alias"),
        ("sc", "Set-Content"),
        ("sl", "Set-Location"),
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
        let actor = windows.session("demo").unwrap();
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
            "Alias           cat -> Get-Content\n"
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
}
