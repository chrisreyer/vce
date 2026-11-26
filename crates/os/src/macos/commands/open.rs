//! The `open` command: launches an installed application by
//! resolving its bundle's main executable and invoking its behavior through
//! the session's launcher, which records the process state like any command.

use engine::{Name, VirtualPath};

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// The `open` command.
pub struct Open;

impl Command for Open {
    fn name(&self) -> &'static str {
        "open"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut by_name = false;
        let mut target: Option<String> = None;
        for argument in context.argv.iter().skip(1) {
            if argument == "-a" {
                by_name = true;
            } else if argument.starts_with('-') {
                let _ = context.stderr.write(
                    format!(
                        "open: invalid option -- '{}'\n",
                        argument.trim_start_matches('-')
                    )
                    .as_bytes(),
                );
                return Ok(ExitStatus::FAILURE);
            } else if target.is_none() {
                target = Some(argument.clone());
            }
        }
        let Some(target) = target else {
            let _ = context
                .stderr
                .write(b"open: usage: open [-a] application\n");
            return Ok(ExitStatus::FAILURE);
        };

        // Resolve the bundle and its main executable.
        let bundle = if by_name {
            let bundle_name = if target.ends_with(".app") {
                target.clone()
            } else {
                format!("{target}.app")
            };
            format!("/Applications/{bundle_name}")
        } else if target.ends_with(".app") || target.starts_with('/') {
            target.clone()
        } else {
            let _ = context
                .stderr
                .write(format!("open: {target}: no such file or directory\n").as_bytes());
            return Ok(ExitStatus::FAILURE);
        };

        let bundle_path: VirtualPath = match bundle.parse() {
            Ok(path) => path,
            Err(_) => {
                let _ = context.stderr.write(b"open: invalid bundle path\n");
                return Ok(ExitStatus::FAILURE);
            }
        };
        let Some(bundle_name) = bundle_path.name() else {
            return Ok(ExitStatus::FAILURE);
        };
        // A bundle whose stem is empty (`open -a .app`) has no executable
        // inside; report it like the real tool rather than panicking.
        let executable_name = bundle_name.trim_end_matches(".app");
        let executable_name = match Name::new(executable_name) {
            Ok(name) => name,
            Err(_) => {
                let _ = context
                    .stderr
                    .write(format!("open: {target}: application not found\n").as_bytes());
                return Ok(ExitStatus::FAILURE);
            }
        };
        let main_path = bundle_path
            .join(&Name::new("Contents").expect("valid name"))
            .join(&Name::new("MacOS").expect("valid name"))
            .join(&executable_name);

        let engine = context.os.engine();
        let actor = Some(context.credentials.actor());
        let _main_object = match engine.lookup(actor, &main_path) {
            Ok(object) => object,
            Err(_) => {
                let _ = context
                    .stderr
                    .write(format!("open: {target}: application not found\n").as_bytes());
                return Ok(ExitStatus::FAILURE);
            }
        };
        let Some(launcher) = context.launcher.as_mut() else {
            let _ = context.stderr.write(b"open: no launcher available\n");
            return Ok(ExitStatus::FAILURE);
        };
        launcher
            .launch(
                &[main_path.to_string()],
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
            )
            .map_err(|_| OsError::CannotExecute(executable_name.as_str().to_owned()))
    }
}
