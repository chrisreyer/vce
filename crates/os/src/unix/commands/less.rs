//! The `less` pager (spec §31).

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// A minimal `less` pager that uses the alternate screen.
pub struct Less;

impl Command for Less {
    fn name(&self) -> &'static str {
        "less"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut content = Vec::new();
        if context.argv.len() > 1 {
            for file in context.argv.iter().skip(1) {
                let path = context.resolve_path(file)?;
                let object = context
                    .os
                    .engine()
                    .lookup(Some(context.credentials.actor()), &path)?;
                if let Some(bytes) = context
                    .os
                    .engine()
                    .read(Some(context.credentials.actor()), object)?
                {
                    content.extend(bytes);
                    content.push(b'\n');
                }
            }
        } else {
            let _ = context.stdin.read_to_end(&mut content);
        }

        if let Some(terminal) = context.terminal.as_mut() {
            terminal.enter_alternate_screen();
            terminal.write(&content);
            // Wait for q
            while let Some(event) = terminal.next_key() {
                if event.character == Some('q')
                    || event.character == Some('Q')
                    || event.key == terminal::Key::Enter
                    || event.is_ctrl_c()
                {
                    break;
                }
            }
            terminal.leave_alternate_screen();
        } else {
            let _ = context.stdout.write(&content);
        }

        Ok(ExitStatus::SUCCESS)
    }
}
