//! Minimal script execution for the OS-provided `sh`/`bash` interpreter.
//!
//! Scripts run through the same command runtime as interactive commands
//! (spec §30): each line is parsed with the brush-parser bash grammar and
//! launched through the session's launcher against the same virtual state.
//! The interpreter supports the common POSIX constructs — quoting,
//! assignments, `;`/`&&`/`||`/`&` sequencing, pipelines, and `>`/`>>`/`<`
//! redirection — and is the base system's shell binding until the Shell
//! layer installs a full implementation.

use std::io::Cursor;

use brush_parser::ast;
use brush_parser::{Parser, ParserOptions, SourceInfo};
use engine::{Input, Output, Pipe, VirtualPath};

use crate::environment::Environment;
use crate::error::OsError;
use crate::runtime::{ExitStatus, Launcher};
use crate::security::credentials::Credentials;
use crate::unix::unix_os::UnixOs;

/// Executes script text line by line through the session's launcher.
#[allow(clippy::too_many_arguments)]
pub fn run_script(
    os: &UnixOs,
    launcher: &mut dyn Launcher,
    credentials: &Credentials,
    cwd: &VirtualPath,
    environment: &Environment,
    stdin: &mut dyn Input,
    stdout: &mut dyn Output,
    stderr: &mut dyn Output,
    script: &str,
) -> Result<ExitStatus, OsError> {
    let mut context = ScriptContext {
        os,
        launcher,
        credentials,
        cwd,
        environment,
        stdin,
        stdout,
        stderr,
    };
    let mut last_status = ExitStatus::SUCCESS;
    for line in script.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        last_status = context.run_line(trimmed)?;
    }
    Ok(last_status)
}

/// The session context a script executes against.
///
/// Bundles everything a script line needs to launch commands: the OS (for
/// redirection state), the session's launcher, credentials, working
/// directory, environment, and the standard streams.
struct ScriptContext<'a, 'l> {
    os: &'a UnixOs,
    launcher: &'l mut dyn Launcher,
    credentials: &'a Credentials,
    cwd: &'a VirtualPath,
    environment: &'a Environment,
    stdin: &'a mut dyn Input,
    stdout: &'a mut dyn Output,
    stderr: &'a mut dyn Output,
}

impl ScriptContext<'_, '_> {
    /// Executes one line of script text, parsed with the bash grammar.
    fn run_line(&mut self, line: &str) -> Result<ExitStatus, OsError> {
        let mut parser = Parser::new(
            Cursor::new(line.as_bytes()),
            &ParserOptions::default(),
            &SourceInfo::default(),
        );
        let program = match parser.parse_program() {
            Ok(program) => program,
            Err(_) => {
                let _ = self
                    .stderr
                    .write(format!("sh: syntax error in: {line}\n").as_bytes());
                return Ok(ExitStatus::USAGE);
            }
        };
        let mut last_status = ExitStatus::SUCCESS;
        for complete_command in program.complete_commands {
            for item in complete_command.0 {
                last_status = self.run_and_or_list(&item.0)?;
            }
        }
        Ok(last_status)
    }

    /// Executes one and-or list (`&&`/`||` semantics).
    fn run_and_or_list(&mut self, list: &ast::AndOrList) -> Result<ExitStatus, OsError> {
        let mut status = self.run_pipeline(&list.first)?;
        for additional in &list.additional {
            let (pipeline, should_run) = match additional {
                ast::AndOr::And(pipeline) => (pipeline, status.is_success()),
                ast::AndOr::Or(pipeline) => (pipeline, !status.is_success()),
            };
            if should_run {
                status = self.run_pipeline(pipeline)?;
            }
        }
        Ok(status)
    }

    /// Executes one pipeline.
    fn run_pipeline(&mut self, pipeline: &ast::Pipeline) -> Result<ExitStatus, OsError> {
        let mut status = ExitStatus::SUCCESS;
        if pipeline.seq.len() == 1 {
            let ast::Command::Simple(simple) = &pipeline.seq[0] else {
                return self.unsupported_compound();
            };
            status = self.run_simple(simple)?;
        } else {
            let pipes: Vec<Pipe> = (0..pipeline.seq.len() - 1).map(|_| Pipe::new()).collect();
            for (index, command) in pipeline.seq.iter().enumerate() {
                let ast::Command::Simple(simple) = command else {
                    return self.unsupported_compound();
                };
                let is_first = index == 0;
                let is_last = index == pipeline.seq.len() - 1;
                if is_first && !is_last {
                    let mut pipe_out = pipes[0].output();
                    status = self.run_simple_into(simple, &mut pipe_out)?;
                } else if is_last {
                    let mut pipe_in = pipes[index - 1].input();
                    status = self.run_simple_from(simple, &mut pipe_in)?;
                } else {
                    let mut pipe_in = pipes[index - 1].input();
                    let mut pipe_out = pipes[index].output();
                    status = self.run_simple_between(simple, &mut pipe_in, &mut pipe_out)?;
                }
            }
        }
        if pipeline.bang {
            status = status.negated();
        }
        Ok(status)
    }

    /// Reports that a compound construct is outside the interpreter's scope.
    fn unsupported_compound(&mut self) -> Result<ExitStatus, OsError> {
        let _ = self
            .stderr
            .write(b"sh: compound commands are not supported by this interpreter\n");
        Ok(ExitStatus::USAGE)
    }

    /// Executes a simple command with the session's stdin and stdout.
    fn run_simple(&mut self, simple: &ast::SimpleCommand) -> Result<ExitStatus, OsError> {
        let (argv, _assignments, stdout_redirect, mut stdin_source) = collect_simple(self, simple)?;
        if argv.is_empty() {
            // Bare assignments are ignored by the minimal interpreter (there
            // is no persistent shell environment).
            return Ok(ExitStatus::SUCCESS);
        }

        let mut captured = engine::BytesOutput::new();
        let effective_stdin: &mut dyn Input = match &mut stdin_source {
            Some(source) => source,
            None => self.stdin,
        };
        let status = match stdout_redirect {
            Some(_) => self.launcher.launch(
                &argv,
                self.credentials,
                self.cwd,
                self.environment,
                effective_stdin,
                &mut captured,
                self.stderr,
            )?,
            None => self.launcher.launch(
                &argv,
                self.credentials,
                self.cwd,
                self.environment,
                effective_stdin,
                self.stdout,
                self.stderr,
            )?,
        };

        if let Some((path, append)) = stdout_redirect {
            let path = resolve_script_path(self.cwd, &path)?;
            self.write_redirect(&path, &captured.into_bytes(), append)?;
        }
        Ok(status)
    }

    /// Executes a simple command writing to a pipe (a non-last stage).
    fn run_simple_into(
        &mut self,
        simple: &ast::SimpleCommand,
        pipe_out: &mut dyn Output,
    ) -> Result<ExitStatus, OsError> {
        let (argv, _, _, mut stdin_source) = collect_simple(self, simple)?;
        if argv.is_empty() {
            return Ok(ExitStatus::SUCCESS);
        }
        let effective_stdin: &mut dyn Input = match &mut stdin_source {
            Some(source) => source,
            None => self.stdin,
        };
        self.launcher.launch(
            &argv,
            self.credentials,
            self.cwd,
            self.environment,
            effective_stdin,
            pipe_out,
            self.stderr,
        )
    }

    /// Executes a simple command reading from a pipe (the last stage).
    fn run_simple_from(
        &mut self,
        simple: &ast::SimpleCommand,
        pipe_in: &mut dyn Input,
    ) -> Result<ExitStatus, OsError> {
        let (argv, _, stdout_redirect, mut stdin_source) = collect_simple(self, simple)?;
        if argv.is_empty() {
            return Ok(ExitStatus::SUCCESS);
        }
        let effective_stdin: &mut dyn Input = match &mut stdin_source {
            Some(source) => source,
            None => pipe_in,
        };
        let mut captured = engine::BytesOutput::new();
        let status = match stdout_redirect {
            Some(_) => self.launcher.launch(
                &argv,
                self.credentials,
                self.cwd,
                self.environment,
                effective_stdin,
                &mut captured,
                self.stderr,
            )?,
            None => self.launcher.launch(
                &argv,
                self.credentials,
                self.cwd,
                self.environment,
                effective_stdin,
                self.stdout,
                self.stderr,
            )?,
        };
        if let Some((path, append)) = stdout_redirect {
            let path = resolve_script_path(self.cwd, &path)?;
            self.write_redirect(&path, &captured.into_bytes(), append)?;
        }
        Ok(status)
    }

    /// Executes a simple command between two pipes (a middle stage).
    fn run_simple_between(
        &mut self,
        simple: &ast::SimpleCommand,
        pipe_in: &mut dyn Input,
        pipe_out: &mut dyn Output,
    ) -> Result<ExitStatus, OsError> {
        let (argv, _, _, mut stdin_source) = collect_simple(self, simple)?;
        if argv.is_empty() {
            return Ok(ExitStatus::SUCCESS);
        }
        let effective_stdin: &mut dyn Input = match &mut stdin_source {
            Some(source) => source,
            None => pipe_in,
        };
        self.launcher.launch(
            &argv,
            self.credentials,
            self.cwd,
            self.environment,
            effective_stdin,
            pipe_out,
            self.stderr,
        )
    }

    /// Writes redirect output to the virtual filesystem, creating the file
    /// if needed.
    fn write_redirect(
        &mut self,
        path: &VirtualPath,
        bytes: &[u8],
        append: bool,
    ) -> Result<(), OsError> {
        // The null device discards everything (OS-owned semantics).
        if crate::fs_util::is_null_device(path) {
            return Ok(());
        }
        let engine = self.os.engine();
        let actor = Some(self.credentials.actor());
        if let Ok(object) = engine.lookup(actor, path) {
            if append {
                engine.append(actor, object, bytes.to_vec())?;
            } else {
                engine.write(actor, object, bytes.to_vec())?;
            }
            return Ok(());
        }
        let parent_path = path
            .parent()
            .ok_or_else(|| OsError::InvalidPathArgument(path.to_string()))?;
        let parent = engine.lookup(actor, &parent_path)?;
        let name = engine::Name::new(
            path.name()
                .ok_or_else(|| OsError::InvalidPathArgument(path.to_string()))?,
        )?;
        let object = engine.create_file_with_options(
            actor,
            parent,
            name,
            Some(bytes.to_vec()),
            crate::unix::attrs::UnixAttrs {
                mode: crate::unix::mode::FileMode::FILE_644,
                gid: self.credentials.effective_gid(),
            }
            .to_create_options(Some(self.credentials.actor())),
        )?;
        let _ = object;
        Ok(())
    }
}

/// The parts of a simple command: argv, stdout redirect, and stdin source.
///
/// `stdin_source` is `Some` when the command redirects its input from a file
/// or here document.
type CollectedCommand = (
    Vec<String>,
    Vec<(String, String)>,
    Option<(String, bool)>,
    Option<engine::BytesInput>,
);

/// Collects a simple command's argv, assignments, and redirections.
fn collect_simple(
    context: &mut ScriptContext<'_, '_>,
    simple: &ast::SimpleCommand,
) -> Result<CollectedCommand, OsError> {
    let mut argv: Vec<String> = Vec::new();
    let mut assignments: Vec<(String, String)> = Vec::new();
    let mut stdout_redirect: Option<(String, bool)> = None;
    let mut stdin_source: Option<engine::BytesInput> = None;

    let mut collect = |item: &ast::CommandPrefixOrSuffixItem,
                       argv: &mut Vec<String>,
                       assignments: &mut Vec<(String, String)>,
                       stdout_redirect: &mut Option<(String, bool)>,
                       stdin_source: &mut Option<engine::BytesInput>|
     -> Result<(), OsError> {
        match item {
            ast::CommandPrefixOrSuffixItem::Word(word) => {
                argv.push(word.value.clone());
            }
            ast::CommandPrefixOrSuffixItem::AssignmentWord(assignment, _word) => {
                let value = match &assignment.value {
                    ast::AssignmentValue::Scalar(word) => word.value.clone(),
                    ast::AssignmentValue::Array(_) => {
                        return Err(OsError::InvalidPathArgument(
                            "array assignments are not supported".to_owned(),
                        ));
                    }
                };
                assignments.push((assignment.name.name_string(), value));
            }
            ast::CommandPrefixOrSuffixItem::IoRedirect(io) => match io {
                ast::IoRedirect::File(fd, kind, target) => {
                    let filename = match target {
                        ast::IoFileRedirectTarget::Filename(word) => word.value.clone(),
                        ast::IoFileRedirectTarget::Fd(_) => {
                            return Err(OsError::InvalidPathArgument(
                                "fd redirections are not supported".to_owned(),
                            ));
                        }
                        ast::IoFileRedirectTarget::Duplicate(word) => word.value.clone(),
                        ast::IoFileRedirectTarget::ProcessSubstitution(_, _) => {
                            return Err(OsError::InvalidPathArgument(
                                "process substitution is not supported".to_owned(),
                            ));
                        }
                    };
                    match kind {
                        ast::IoFileRedirectKind::Read if fd.is_none_or(|n| n == 0) => {
                            *stdin_source = Some(read_file(context, &filename)?);
                        }
                        ast::IoFileRedirectKind::Write if fd.is_none_or(|n| n == 1) => {
                            *stdout_redirect = Some((filename, false));
                        }
                        ast::IoFileRedirectKind::Append if fd.is_none_or(|n| n == 1) => {
                            *stdout_redirect = Some((filename, true));
                        }
                        _ => {
                            return Err(OsError::InvalidPathArgument(
                                "this redirection is not supported".to_owned(),
                            ));
                        }
                    }
                }
                ast::IoRedirect::HereDocument(fd, here) => {
                    if fd.is_some_and(|n| n != 0) {
                        return Err(OsError::InvalidPathArgument(
                            "this redirection is not supported".to_owned(),
                        ));
                    }
                    *stdin_source = Some(engine::BytesInput::new(here.doc.value.clone()));
                }
                ast::IoRedirect::HereString(fd, word) => {
                    if fd.is_some_and(|n| n != 0) {
                        return Err(OsError::InvalidPathArgument(
                            "this redirection is not supported".to_owned(),
                        ));
                    }
                    *stdin_source = Some(engine::BytesInput::new(word.value.clone()));
                }
                ast::IoRedirect::OutputAndError(target, append) => {
                    *stdout_redirect = Some((target.value.clone(), *append));
                }
            },
            ast::CommandPrefixOrSuffixItem::ProcessSubstitution(_, _) => {
                return Err(OsError::InvalidPathArgument(
                    "process substitution is not supported".to_owned(),
                ));
            }
        }
        Ok(())
    };

    if let Some(prefix) = &simple.prefix {
        for item in &prefix.0 {
            collect(
                item,
                &mut argv,
                &mut assignments,
                &mut stdout_redirect,
                &mut stdin_source,
            )?;
        }
    }
    if let Some(name) = &simple.word_or_name {
        argv.push(name.value.clone());
    }
    if let Some(suffix) = &simple.suffix {
        for item in &suffix.0 {
            collect(
                item,
                &mut argv,
                &mut assignments,
                &mut stdout_redirect,
                &mut stdin_source,
            )?;
        }
    }
    Ok((argv, assignments, stdout_redirect, stdin_source))
}

/// Reads a file's content for a `<` redirect.
fn read_file(
    context: &mut ScriptContext<'_, '_>,
    filename: &str,
) -> Result<engine::BytesInput, OsError> {
    let path = resolve_script_path(context.cwd, filename)?;
    let object = context
        .os
        .engine()
        .lookup(Some(context.credentials.actor()), &path)?;
    let content = context
        .os
        .engine()
        .read(Some(context.credentials.actor()), object)?
        .unwrap_or_default();
    Ok(engine::BytesInput::new(content))
}

/// Resolves a redirect target against the working directory.
fn resolve_script_path(cwd: &VirtualPath, argument: &str) -> Result<VirtualPath, OsError> {
    if let Ok(absolute) = argument.parse::<VirtualPath>() {
        return Ok(absolute);
    }
    let name = engine::Name::new(argument)
        .map_err(|_| OsError::InvalidPathArgument(argument.to_owned()))?;
    Ok(cwd.join(&name))
}

/// The string form of an assignment name (variable or array element).
trait AssignmentNameString {
    /// The name as written in `NAME=value`.
    fn name_string(&self) -> String;
}

impl AssignmentNameString for ast::AssignmentName {
    fn name_string(&self) -> String {
        match self {
            ast::AssignmentName::VariableName(name) => name.clone(),
            ast::AssignmentName::ArrayElementName(name, index) => format!("{name}[{index}]"),
        }
    }
}
