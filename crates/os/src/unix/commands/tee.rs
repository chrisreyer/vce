//! The `tee` command.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::mode::FileMode;

/// Copies standard input to standard output and to each file: the usual way
/// to write a root-owned file through `sudo` (`echo x | sudo tee FILE`).
pub struct Tee;

impl Command for Tee {
    fn name(&self) -> &'static str {
        "tee"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut append = false;
        let mut files = Vec::new();
        for argument in context.argv.iter().skip(1) {
            match argument.as_str() {
                "-a" | "--append" => append = true,
                "-i" | "--ignore-interrupts" => {}
                _ => files.push(argument.clone()),
            }
        }
        let mut input = Vec::new();
        let _ = context.stdin.read_to_end(&mut input);
        let _ = context.stdout.write(&input);
        let mut status = ExitStatus::SUCCESS;
        for file in files {
            if let Err(error) = write(context, &file, &input, append) {
                let _ = context
                    .stderr
                    .write(format!("tee: {file}: {error}\n").as_bytes());
                status = ExitStatus::FAILURE;
            }
        }
        Ok(status)
    }
}

fn write(
    context: &CommandContext<'_, '_, '_, '_>,
    file: &str,
    input: &[u8],
    append: bool,
) -> Result<(), OsError> {
    let path = context.resolve_path(file)?;
    if crate::fs_util::is_null_device(&path) {
        return Ok(());
    }
    let engine = context.os.engine();
    let actor = Some(context.credentials.actor());
    match engine.lookup(actor, &path) {
        Ok(object) => {
            let mut content = if append {
                engine.read(actor, object)?.unwrap_or_default()
            } else {
                Vec::new()
            };
            content.extend_from_slice(input);
            engine.write(actor, object, content)?;
        }
        Err(_) => {
            let parent = engine.lookup(actor, &path.parent().unwrap_or(path.clone()))?;
            let name = engine::Name::new(path.name().unwrap_or(file))?;
            context.os.create_file(
                context.credentials,
                parent,
                name,
                Some(input.to_vec()),
                FileMode::FILE_644,
            )?;
        }
    }
    Ok(())
}
