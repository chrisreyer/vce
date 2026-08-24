//! The `less` pager.

use engine::Key;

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
            // Paged view like `man`, so scroll wheel / arrows actually scroll.
            let size = terminal.size();
            let view_rows = usize::from(size.rows).max(5) - 1;
            let text = String::from_utf8_lossy(&content).into_owned();
            let lines: Vec<String> = text.lines().map(|l| l.to_owned()).collect();
            let mut offset = 0usize;
            terminal.enter_alternate_screen();
            loop {
                let visible = &lines[offset..offset.saturating_add(view_rows).min(lines.len())];
                let mut frame = String::new();
                frame.push_str("\x1b[2J\x1b[H");
                for line in visible {
                    frame.push_str(line);
                    frame.push_str("\x1b[K\n");
                }
                for _ in visible.len()..view_rows {
                    frame.push_str("\x1b[K\n");
                }
                frame.push_str(&format!(
                    "\x1b[K{}  {}/{}",
                    "(END)",
                    offset + 1,
                    lines.len().max(1)
                ));
                terminal.write(frame.as_bytes());

                let Some(event) = terminal.next_key() else {
                    continue;
                };
                if event.character == Some('q')
                    || event.character == Some('Q')
                    || event.key == Key::Enter
                    || event.is_ctrl_c()
                {
                    break;
                }
                match event.key {
                    Key::Character if event.character == Some(' ') => {
                        offset = offset
                            .saturating_add(view_rows)
                            .min(lines.len().saturating_sub(1));
                    }
                    Key::PageDown => {
                        offset = offset
                            .saturating_add(view_rows)
                            .min(lines.len().saturating_sub(1));
                    }
                    Key::ArrowDown => {
                        offset = offset.saturating_add(1).min(lines.len().saturating_sub(1));
                    }
                    Key::PageUp => {
                        offset = offset.saturating_sub(view_rows);
                    }
                    Key::ArrowUp => {
                        offset = offset.saturating_sub(1);
                    }
                    _ => {}
                }
            }
            terminal.leave_alternate_screen();
        } else {
            let _ = context.stdout.write(&content);
        }

        Ok(ExitStatus::SUCCESS)
    }
}
