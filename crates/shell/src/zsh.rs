//! The Zsh shell implementation (spec §24, §26).
//!
//! Zsh is a peer of Bash, not a flavor of it: it owns its builtin table
//! (`where`, `whence`, `which`, `print`, and zsh-flavored `echo`, `alias`,
//! `export`, `type`), its dialect (messages and prompt), and its grammar.
//! The grammar today is the shared sh-family grammar ([`brush_parser`]),
//! which is the honest state of affairs for a first zsh: zsh syntax was
//! never formally specified and no maintained zsh grammar crate exists, so
//! zsh-specific constructs (glob qualifiers, extended globbing,
//! `=command` expansion, prompt escapes) are future work owned by this
//! implementation on top of the shared [`ShellCore`](crate::core::ShellCore).
//!
//! What already differs from Bash, verified against a real zsh:
//! - `echo` interprets backslash escapes by default (BSD behavior);
//! - `alias` lists as `name='expansion'` without a prefix;
//! - `export` lists as `export NAME=value`;
//! - `type` says `name is an alias for ...`;
//! - the `where`/`whence`/`which`/`print` builtins;
//! - the prompt (`user@host:~/path% ` with the home directory abbreviated
//!   to `~`).

use engine::{Input, Output, VirtualPath};
use os::{Credentials, ExitStatus, UnixOs};

use crate::core::{ShellCore, ShellDialect};

/// The Zsh-flavored shell.
pub struct Zsh<'os> {
    /// The shared execution core in the Zsh dialect.
    core: ShellCore<'os>,
}

impl<'os> Zsh<'os> {
    /// Creates a Zsh shell for a session.
    pub fn new(os: &'os UnixOs, credentials: Credentials) -> Result<Self, os::OsError> {
        let mut core = ShellCore::new(os, credentials, zsh_dialect())?;
        // Scripts run through this shell, not a separate interpreter
        // (spec §30).
        core.install_shell_bindings();
        // Startup files define the session's aliases and functions.
        core.source_startup_files();
        Ok(Self { core })
    }
}

/// The Zsh dialect: identity, messages, and the builtin table.
fn zsh_dialect() -> ShellDialect {
    ShellDialect {
        name: "zsh",
        command_not_found: |name| format!("zsh: command not found: {name}\n"),
        run_builtin: zsh_run_builtin,
        system_rc: "/etc/zshrc",
        user_rc: ".zshrc",
    }
}

/// Whether a name is a Zsh builtin.
fn zsh_is_builtin(name: &str) -> bool {
    matches!(
        name,
        "cd" | "pwd"
            | "export"
            | "history"
            | "alias"
            | "unalias"
            | "jobs"
            | "fg"
            | "bg"
            | "hash"
            | "echo"
            | "print"
            | "clear"
            | ":"
            | "dirs"
            | "pushd"
            | "popd"
            | "unset"
            | "source"
            | "."
            | "whence"
            | "which"
            | "where"
            | "type"
            | "exit"
    )
}

/// Dispatches a Zsh builtin (spec §25: function → builtin → external).
fn zsh_run_builtin(
    core: &mut ShellCore,
    name: &str,
    argv: &[String],
    stdin: &mut dyn Input,
    stdout: &mut dyn Output,
    stderr: &mut dyn Output,
) -> Option<ExitStatus> {
    let status = match name {
        // Shared mechanisms, verified identical in Bash and Zsh.
        "cd" => core.cd_to(argv, stdout, stderr),
        "pwd" => core.pwd_of(stdout),
        "jobs" => core.list_jobs(stdout),
        "fg" => core.foreground_job(argv, stdout, stderr),
        "bg" => core.background_job(argv, stdout, stderr),
        "hash" => core.hash_table(argv, stdout, stderr),
        "dirs" => core.print_dirs(stdout),
        "pushd" => core.push_directory(argv, stdout, stderr),
        "popd" => core.pop_directory(argv, stdout, stderr),
        "unset" => core.unset_names(argv, stderr),
        "source" | "." => core.source_file(argv, stdin, stdout, stderr),
        "clear" => core.clear_screen(stdout),
        ":" => core.null_command(),
        // Zsh-owned semantics.
        "echo" => zsh_echo(argv, stdout),
        "print" => zsh_print(argv, stdout),
        "export" => zsh_export(core, argv, stdout, stderr),
        "history" => zsh_history(core, stdout),
        "alias" => zsh_alias(core, argv, stdout, stderr),
        "unalias" => zsh_unalias(core, argv, stderr),
        "whence" => zsh_whence(core, argv, stdout, stderr),
        "which" => zsh_which(core, argv, stdout, stderr),
        "where" => zsh_where(core, argv, stdout, stderr),
        "type" => zsh_type(core, argv, stdout, stderr),
        "exit" => core.request_exit(argv.get(1).map(String::as_str)),
        _ => return None,
    };
    Some(status)
}

/// The Zsh `echo` builtin: like the BSD echo, it interprets backslash
/// escapes by default; `-n` suppresses the newline, `-e`/`-E` toggle escape
/// processing explicitly.
fn zsh_echo(argv: &[String], stdout: &mut dyn Output) -> ExitStatus {
    let mut no_newline = false;
    let mut escapes = true;
    let mut start = 1;
    while let Some(argument) = argv.get(start) {
        if argument == "-n" && !no_newline {
            no_newline = true;
            start += 1;
        } else if argument == "-e" {
            escapes = true;
            start += 1;
        } else if argument == "-E" && escapes {
            escapes = false;
            start += 1;
        } else {
            break;
        }
    }
    let mut output = String::new();
    for (index, argument) in argv.iter().skip(start).enumerate() {
        if index > 0 {
            output.push(' ');
        }
        output.push_str(argument);
    }
    if escapes {
        output = interpret_escapes(&output);
    }
    if !no_newline {
        output.push('\n');
    }
    let _ = stdout.write(output.as_bytes());
    ExitStatus::SUCCESS
}

/// The Zsh `print` builtin: like `echo`, with `-n` (no newline) and `-r`
/// (no escape processing).
fn zsh_print(argv: &[String], stdout: &mut dyn Output) -> ExitStatus {
    let mut output = String::new();
    let mut no_newline = false;
    let mut start = 1;
    while let Some(argument) = argv.get(start) {
        if argument == "-n" && !no_newline {
            no_newline = true;
            start += 1;
        } else if argument == "-r" {
            start += 1;
        } else {
            break;
        }
    }
    for (index, argument) in argv.iter().skip(start).enumerate() {
        if index > 0 {
            output.push(' ');
        }
        output.push_str(argument);
    }
    if !no_newline {
        output.push('\n');
    }
    let _ = stdout.write(output.as_bytes());
    ExitStatus::SUCCESS
}

/// Interprets the backslash escapes of zsh's echo/print.
fn interpret_escapes(text: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = text.chars().collect();
    let mut index = 0usize;
    while index < chars.len() {
        if chars[index] != '\\' || index + 1 >= chars.len() {
            out.push(chars[index]);
            index += 1;
            continue;
        }
        let escaped = chars[index + 1];
        index += 2;
        match escaped {
            'a' => out.push('\u{7}'),
            'b' => out.push('\u{8}'),
            'c' => break,
            'e' => out.push('\u{1b}'),
            'f' => out.push('\u{c}'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'v' => out.push('\u{b}'),
            '\\' => out.push('\\'),
            '0'..='7' => {
                // Up to three octal digits.
                let mut octal = String::from(escaped);
                while index < chars.len() && octal.len() < 3 && ('0'..='7').contains(&chars[index])
                {
                    octal.push(chars[index]);
                    index += 1;
                }
                if let Ok(value) = u8::from_str_radix(&octal, 8) {
                    out.push(value as char);
                }
            }
            other => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    out
}

/// The Zsh `export` builtin: assignments set the environment; with no
/// arguments Zsh prints `export NAME=value`.
fn zsh_export(
    core: &mut ShellCore,
    argv: &[String],
    stdout: &mut dyn Output,
    stderr: &mut dyn Output,
) -> ExitStatus {
    if argv.len() < 2 {
        for (key, value) in core.environment().iter() {
            let line = format!("export {key}={value}\n");
            let _ = stdout.write(line.as_bytes());
        }
        return ExitStatus::SUCCESS;
    }
    for assignment in argv.iter().skip(1) {
        if let Some((key, value)) = assignment.split_once('=') {
            core.environment_mut().set(key, value);
        } else {
            let _ = stderr.write(format!("export: invalid argument '{assignment}'\n").as_bytes());
            return ExitStatus::FAILURE;
        }
    }
    ExitStatus::SUCCESS
}

/// The Zsh `history` builtin: prints the numbered command history.
fn zsh_history(core: &ShellCore, stdout: &mut dyn Output) -> ExitStatus {
    for (index, line) in core.history().iter().enumerate() {
        let _ = stdout.write(format!("{:5}  {}\n", index + 1, line).as_bytes());
    }
    ExitStatus::SUCCESS
}

/// The Zsh `alias` builtin: definitions set aliases; with no arguments Zsh
/// prints `name='expansion'` without a prefix.
fn zsh_alias(
    core: &mut ShellCore,
    argv: &[String],
    stdout: &mut dyn Output,
    stderr: &mut dyn Output,
) -> ExitStatus {
    if argv.len() == 1 {
        for (name, expansion) in core.aliases() {
            let _ = stdout.write(format!("{name}='{expansion}'\n").as_bytes());
        }
        return ExitStatus::SUCCESS;
    }
    for definition in argv.iter().skip(1) {
        if let Some((name, expansion)) = definition.split_once('=') {
            let expansion = expansion.trim_matches('\'').trim_matches('"').to_owned();
            core.aliases_mut().insert(name.to_owned(), expansion);
        } else if let Some(expansion) = core.aliases().get(definition) {
            let _ = stdout.write(format!("{definition}='{expansion}'\n").as_bytes());
        } else {
            let _ = stderr.write(format!("alias: {definition}: not found\n").as_bytes());
            return ExitStatus::FAILURE;
        }
    }
    ExitStatus::SUCCESS
}

/// The `unalias` builtin.
fn zsh_unalias(core: &mut ShellCore, argv: &[String], stderr: &mut dyn Output) -> ExitStatus {
    if argv.len() < 2 {
        let _ = stderr.write(b"unalias: not enough arguments\n");
        return ExitStatus::FAILURE;
    }
    for name in argv.iter().skip(1) {
        if name == "-a" {
            core.aliases_mut().clear();
            continue;
        }
        if core.aliases_mut().remove(name).is_none() {
            let _ = stderr.write(format!("unalias: {name}: not found\n").as_bytes());
            return ExitStatus::FAILURE;
        }
    }
    ExitStatus::SUCCESS
}

/// The Zsh `whence` builtin: prints how the name resolves — the alias
/// expansion, the name for a builtin or function, or the first path.
fn zsh_whence(
    core: &mut ShellCore,
    argv: &[String],
    stdout: &mut dyn Output,
    stderr: &mut dyn Output,
) -> ExitStatus {
    let mut exit_status = ExitStatus::SUCCESS;
    for name in argv.iter().skip(1) {
        if let Some(alias) = core.aliases().get(name.as_str()) {
            let _ = stdout.write(format!("{alias}\n").as_bytes());
            continue;
        }
        if core.functions_mut().contains_key(name.as_str())
            || zsh_is_builtin(name)
            || core.resolve_external_path(name).is_some()
        {
            let _ = stdout.write(format!("{name}\n").as_bytes());
            continue;
        }
        let _ = stderr;
        exit_status = ExitStatus::FAILURE;
    }
    exit_status
}

/// The Zsh `which` builtin: reports the resolution like zsh — an alias as
/// `name: aliased to <expansion>`, a builtin as `name: shell built-in
/// command`, and the first filesystem hit from `PATH`.
fn zsh_which(
    core: &mut ShellCore,
    argv: &[String],
    stdout: &mut dyn Output,
    stderr: &mut dyn Output,
) -> ExitStatus {
    let mut exit_status = ExitStatus::SUCCESS;
    for name in argv.iter().skip(1) {
        if let Some(alias) = core.aliases().get(name.as_str()) {
            let _ = stdout.write(format!("{name}: aliased to {alias}\n").as_bytes());
            continue;
        }
        if core.functions_mut().contains_key(name.as_str()) {
            let _ = stdout.write(format!("{name}: shell function\n").as_bytes());
            continue;
        }
        if zsh_is_builtin(name) {
            let _ = stdout.write(format!("{name}: shell built-in command\n").as_bytes());
            continue;
        }
        match core.resolve_external_path(name) {
            Some(path) => {
                let _ = stdout.write(format!("{path}\n").as_bytes());
            }
            None => {
                let _ = stderr.write(format!("{name} not found\n").as_bytes());
                exit_status = ExitStatus::FAILURE;
            }
        }
    }
    exit_status
}

/// The Zsh `where` builtin: prints every location of a command — an alias
/// as `name: aliased to <expansion>`, the builtin as `name: shell built-in
/// command`, and each filesystem hit from `PATH`, in order.
fn zsh_where(
    core: &mut ShellCore,
    argv: &[String],
    stdout: &mut dyn Output,
    stderr: &mut dyn Output,
) -> ExitStatus {
    let mut exit_status = ExitStatus::SUCCESS;
    for name in argv.iter().skip(1) {
        let mut found = false;
        if let Some(alias) = core.aliases().get(name.as_str()) {
            let _ = stdout.write(format!("{name}: aliased to {alias}\n").as_bytes());
            found = true;
        }
        if core.functions_mut().contains_key(name.as_str()) {
            let _ = stdout.write(format!("{name}: shell function\n").as_bytes());
            found = true;
        }
        if zsh_is_builtin(name) {
            let _ = stdout.write(format!("{name}: shell built-in command\n").as_bytes());
            found = true;
        }
        for path in core.resolve_external_paths(name) {
            let _ = stdout.write(format!("{path}\n").as_bytes());
            found = true;
        }
        if !found {
            let _ = stderr.write(format!("{name} not found\n").as_bytes());
            exit_status = ExitStatus::FAILURE;
        }
    }
    exit_status
}

/// The Zsh `type` builtin: reports how a name would be resolved, in zsh's
/// phrasing (`name is an alias for ...`).
fn zsh_type(
    core: &mut ShellCore,
    argv: &[String],
    stdout: &mut dyn Output,
    stderr: &mut dyn Output,
) -> ExitStatus {
    let mut exit_status = ExitStatus::SUCCESS;
    for name in argv.iter().skip(1) {
        if let Some(alias) = core.aliases().get(name.as_str()) {
            let _ = stdout.write(format!("{name} is an alias for {alias}\n").as_bytes());
            continue;
        }
        if core.functions_mut().contains_key(name.as_str()) {
            let _ = stdout.write(format!("{name} is a shell function\n").as_bytes());
            continue;
        }
        if zsh_is_builtin(name) {
            let _ = stdout.write(format!("{name} is a shell builtin\n").as_bytes());
            continue;
        }
        match core.resolve_external_path(name) {
            Some(path) => {
                let _ = stdout.write(format!("{name} is {path}\n").as_bytes());
            }
            None => {
                let _ = stderr.write(format!("{name} not found\n").as_bytes());
                exit_status = ExitStatus::FAILURE;
            }
        }
    }
    exit_status
}

impl<'os> crate::Shell for Zsh<'os> {
    fn name(&self) -> &'static str {
        "zsh"
    }

    fn actor(&self) -> engine::ActorId {
        self.core.credentials().actor()
    }

    fn environment(&self) -> &os::Environment {
        self.core.environment()
    }

    fn engine(&self) -> &engine::Engine {
        self.core.os().engine()
    }

    fn boot_time(&self) -> engine::Timestamp {
        self.core.os().boot_time()
    }

    fn hostname(&self) -> String {
        crate::core::hostname_from_etc(self.core.os())
    }

    fn cwd(&self) -> &VirtualPath {
        self.core.cwd()
    }

    fn banner(&self) -> Option<String> {
        Some(format!(
            "Last login: {} on ttys000\n",
            crate::core::format_login_line(self.core.os().boot_time())
        ))
    }

    fn prompt(&self, hostname: &str) -> String {
        // Zsh abbreviates the home directory to `~` in the prompt.
        let home = self.core.credentials().user().home();
        let cwd = self.core.cwd();
        let display = if cwd.to_string() == home {
            "~".to_owned()
        } else if let Some(rest) = cwd.to_string().strip_prefix(&format!("{home}/")) {
            format!("~/{rest}")
        } else {
            cwd.to_string()
        };
        format!(
            "{}@{}:{}{} ",
            self.core.credentials().username(),
            hostname,
            display,
            '%'
        )
    }

    fn set_terminal_size(&mut self, rows: u16, cols: u16) {
        self.core.set_terminal_size(rows, cols);
    }

    fn execute(
        &mut self,
        line: &str,
        stdin: &mut dyn Input,
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
    ) -> ExitStatus {
        self.core.execute(line, stdin, stdout, stderr)
    }

    fn execute_with_terminal(
        &mut self,
        line: &str,
        stdin: &mut dyn Input,
        stdout: &mut dyn Output,
        stderr: &mut dyn Output,
        terminal: Option<&mut dyn terminal::Terminal>,
    ) -> ExitStatus {
        self.core
            .execute_with_terminal(line, stdin, stdout, stderr, terminal)
    }

    fn take_exit_status(&mut self) -> Option<ExitStatus> {
        self.core.take_exit_request()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Shell;
    use engine::{BytesInput, BytesOutput, Timestamp};
    use os::HostIdentity;
    use os::linux::Linux;

    fn test_shell() -> Zsh<'static> {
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
        Zsh::new(linux.unix(), credentials).unwrap()
    }

    fn run(shell: &mut Zsh<'static>, line: &str) -> (ExitStatus, Vec<u8>, Vec<u8>) {
        let mut stdin = BytesInput::new(b"");
        let mut stdout = BytesOutput::new();
        let mut stderr = BytesOutput::new();
        let status = shell.execute(line, &mut stdin, &mut stdout, &mut stderr);
        (status, stdout.into_bytes(), stderr.into_bytes())
    }

    #[test]
    fn zsh_prompt_abbreviates_home() {
        let mut shell = test_shell();
        assert_eq!(shell.prompt("demo-host"), "demo@demo-host:~% ");
        run(&mut shell, "cd /etc");
        assert_eq!(shell.prompt("demo-host"), "demo@demo-host:/etc% ");
    }

    #[test]
    fn zsh_echo_interpret_escapes_by_default() {
        let mut shell = test_shell();
        let (_, out, _) = run(&mut shell, "echo 'a\\tb'");
        assert_eq!(out, b"a\tb\n");
        let (_, out, _) = run(&mut shell, "echo -E 'a\\tb'");
        assert_eq!(out, b"a\\tb\n");
    }

    #[test]
    fn zsh_print_builtin() {
        let mut shell = test_shell();
        let (_, out, _) = run(&mut shell, "print hello world");
        assert_eq!(out, b"hello world\n");
        let (_, out, _) = run(&mut shell, "print -n no-newline");
        assert_eq!(out, b"no-newline");
    }

    #[test]
    fn zsh_alias_lists_without_prefix() {
        let mut shell = test_shell();
        run(&mut shell, "alias ll='ls -l'");
        let (_, out, _) = run(&mut shell, "alias");
        assert_eq!(out, b"ll='ls -l'\n");
    }

    #[test]
    fn zsh_where_reports_all_locations() {
        let mut shell = test_shell();
        run(&mut shell, "alias ll='ls -l'");
        let (status, out, _) = run(&mut shell, "where ll");
        assert_eq!(status, ExitStatus::SUCCESS);
        assert_eq!(out, b"ll: aliased to ls -l\n");
        let (_, out, _) = run(&mut shell, "where echo");
        assert_eq!(out, b"echo: shell built-in command\n/bin/echo\n");
        let (status, _, err) = run(&mut shell, "where foobar");
        assert_eq!(status, ExitStatus::FAILURE);
        assert_eq!(err, b"foobar not found\n");
    }

    #[test]
    fn zsh_which_reports_like_zsh() {
        let mut shell = test_shell();
        let (_, out, _) = run(&mut shell, "which cd");
        assert_eq!(out, b"cd: shell built-in command\n");
        let (_, out, _) = run(&mut shell, "which ls");
        assert_eq!(out, b"/bin/ls\n");
    }

    #[test]
    fn zsh_whence_prints_plain_resolution() {
        let mut shell = test_shell();
        run(&mut shell, "alias ll='ls -l'");
        let (_, out, _) = run(&mut shell, "whence ll");
        assert_eq!(out, b"ls -l\n");
        let (_, out, _) = run(&mut shell, "whence cd");
        assert_eq!(out, b"cd\n");
    }

    #[test]
    fn zsh_type_uses_zsh_phrasing() {
        let mut shell = test_shell();
        run(&mut shell, "alias ll='ls -l'");
        let (_, out, _) = run(&mut shell, "type ll");
        assert_eq!(out, b"ll is an alias for ls -l\n");
        let (_, out, _) = run(&mut shell, "type cd");
        assert_eq!(out, b"cd is a shell builtin\n");
    }

    #[test]
    fn zsh_export_lists_as_export() {
        let mut shell = test_shell();
        run(&mut shell, "export FOO=bar");
        let (_, out, _) = run(&mut shell, "export");
        let text = String::from_utf8(out).unwrap();
        assert!(text.lines().any(|line| line == "export FOO=bar"));
    }
}
