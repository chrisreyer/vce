//! `visudo`: edit `/etc/sudoers` safely. The file is copied to
//! `/etc/sudoers.tmp`, opened in `$SUDO_EDITOR`/`$VISUAL`/`$EDITOR` (Ubuntu's
//! `editor` is nano, macOS's is vi), checked, and installed only when it
//! parses. `-c` checks without editing.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::commands::password_prompt::read_line;
use crate::unix::sudoers;

const SUDOERS: &str = "/etc/sudoers";
const TEMPORARY: &str = "/etc/sudoers.tmp";

/// The `visudo` command.
pub struct Visudo;

impl Command for Visudo {
    fn name(&self) -> &'static str {
        "visudo"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let check_only = context.argv.iter().any(|a| a == "-c" || a == "--check");
        if !context.credentials.is_root() {
            let _ = context
                .stderr
                .write(b"visudo: /etc/sudoers: Permission denied\n");
            return Ok(ExitStatus::FAILURE);
        }
        if check_only {
            return Ok(match sudoers::read(context.os) {
                Ok(_) => {
                    let _ = context
                        .stdout
                        .write(format!("{SUDOERS}: parsed OK\n").as_bytes());
                    ExitStatus::SUCCESS
                }
                Err(error) => {
                    report(context, &error);
                    ExitStatus::FAILURE
                }
            });
        }
        let original = read(context, SUDOERS).unwrap_or_default();
        write(context, TEMPORARY, &original)?;
        let editor = ["SUDO_EDITOR", "VISUAL", "EDITOR"]
            .iter()
            .find_map(|key| {
                context
                    .environment
                    .get(key)
                    .filter(|value| !value.is_empty())
            })
            .map(str::to_owned)
            .unwrap_or_else(|| {
                if context.os.name() == "macOS" {
                    "vi"
                } else {
                    "nano"
                }
                .to_owned()
            });
        loop {
            let argv = [editor.clone(), TEMPORARY.to_owned()];
            if let Some(launcher) = context.launcher.as_mut() {
                launcher.launch(
                    &argv,
                    context.credentials,
                    context.cwd,
                    context.environment,
                    context.stdin,
                    context.stdout,
                    context.stderr,
                    context
                        .terminal
                        .as_mut()
                        .map(|terminal| &mut **terminal as &mut dyn engine::Terminal),
                )?;
            }
            let edited = read(context, TEMPORARY).unwrap_or_default();
            // Check the edited copy where the policy is read from.
            write(context, SUDOERS, &edited)?;
            match sudoers::read(context.os) {
                Ok(_) => break,
                Err(error) => {
                    report(context, &error);
                    let choice = {
                        let CommandContext {
                            terminal,
                            stdin,
                            stdout,
                            ..
                        } = &mut *context;
                        read_line(terminal.as_mut(), &mut **stdin, "What now? ", &mut **stdout)
                            .unwrap_or_default()
                    };
                    match choice.trim() {
                        "e" => {
                            write(context, SUDOERS, &original)?;
                        }
                        "Q" => break,
                        _ => {
                            write(context, SUDOERS, &original)?;
                            remove(context, TEMPORARY);
                            return Ok(ExitStatus::FAILURE);
                        }
                    }
                }
            }
        }
        remove(context, TEMPORARY);
        Ok(ExitStatus::SUCCESS)
    }
}

fn report(context: &mut CommandContext<'_, '_, '_, '_>, error: &sudoers::SyntaxError) {
    let _ = context.stderr.write(
        format!(
            "{}:{}:1: syntax error\n>>> {}: syntax error near line {} <<<\n",
            error.file, error.line, error.file, error.line
        )
        .as_bytes(),
    );
}

const ROOT: Option<engine::ActorId> = Some(crate::unix::user::UserId::ROOT.actor_id());

fn read(context: &CommandContext<'_, '_, '_, '_>, path: &str) -> Option<String> {
    let engine = context.os.engine();
    let object = engine.lookup(ROOT, &path.parse().ok()?).ok()?;
    Some(String::from_utf8_lossy(&engine.read(ROOT, object).ok()??).into_owned())
}

fn write(context: &CommandContext<'_, '_, '_, '_>, path: &str, text: &str) -> Result<(), OsError> {
    crate::fs_util::write_root_file_with_mode(
        context.os.engine(),
        ROOT,
        path,
        text.as_bytes(),
        crate::unix::mode::FileMode::FILE_440,
    )
    .map(|_| ())
}

fn remove(context: &CommandContext<'_, '_, '_, '_>, path: &str) {
    let engine = context.os.engine();
    if let Ok(path) = path.parse()
        && let Ok(object) = engine.lookup(ROOT, &path)
    {
        let _ = engine.delete(ROOT, object);
    }
}
