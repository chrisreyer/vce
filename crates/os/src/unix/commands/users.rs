//! The `users` and `passwd` commands.

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};

/// Prints the names of users with active processes (process
/// state is Engine state, and `users` reads it).
pub struct Users;

impl Command for Users {
    fn name(&self) -> &'static str {
        "users"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let engine = context.os.engine();
        let actor = Some(context.credentials.actor());
        let processes = context.os.namespace("processes")?;
        // Reconcile first so finished background jobs stop counting as
        // active sessions.
        let _ = crate::process::reconcile(
            engine,
            Some(crate::unix::user::UserId::ROOT.actor_id()),
            processes,
        );
        let mut users: Vec<String> = Vec::new();
        if let Ok(children) = engine.children(actor, processes) {
            for object in children {
                let Ok(metadata) = engine.metadata(actor, object) else {
                    continue;
                };
                // `users` lists users with *running* sessions only.
                let running = metadata
                    .extension(crate::process::STATE_KEY)
                    .is_some_and(|value| {
                        matches!(value,
                            engine::MetadataValue::String(state)
                                if state == crate::process::STATE_RUNNING)
                    });
                if !running {
                    continue;
                }
                if let Some(user) = metadata.extension("user").and_then(|value| match value {
                    engine::MetadataValue::String(name) => Some(name.clone()),
                    _ => None,
                }) && !users.contains(&user)
                {
                    users.push(user);
                }
            }
        }
        users.sort();
        let _ = context
            .stdout
            .write(format!("{}\n", users.join(" ")).as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}

/// The `passwd` command: changes the current user's password, stored in
/// the shadow-like password state (and re-rendered to `/etc/shadow`).
pub struct Passwd;

impl Command for Passwd {
    fn name(&self) -> &'static str {
        "passwd"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let username = context.credentials.username();
        // `passwd [new-password]` changes the current user's password;
        // root may also name a user: `passwd user new-password`.
        let (target, new_password) = match context.argv.len() {
            2 => (username.to_owned(), &context.argv[1]),
            3 if context.credentials.is_root() => (context.argv[1].clone(), &context.argv[2]),
            3 => {
                let _ = context.stderr.write(
                    format!(
                        "passwd: only root may change '{}'s password\n",
                        context.argv[1]
                    )
                    .as_bytes(),
                );
                return Ok(ExitStatus::FAILURE);
            }
            _ => {
                let _ = context
                    .stderr
                    .write(b"passwd: usage: passwd [user] new-password\n");
                return Ok(ExitStatus::FAILURE);
            }
        };
        if new_password.is_empty() {
            let _ = context.stderr.write(b"passwd: password may not be empty\n");
            return Ok(ExitStatus::FAILURE);
        }

        let state = crate::unix::password::PasswordState::hashed(new_password);
        match context.os.users().set_password(&target, state.clone()) {
            Some(()) => {
                // The shadow field-3 fact follows the change, and the
                // rendered file follows the database immediately: `cat
                // /etc/shadow` and `passwd` can never disagree.
                context
                    .os
                    .users()
                    .set_password_changed(&target, context.os.engine().time());
                crate::unix::bootstrap::rerender_etc(context.os)?;
                let _ = context
                    .stdout
                    .write(format!("passwd: password updated for {target}\n").as_bytes());
            }
            None => {
                let _ = context
                    .stderr
                    .write(format!("passwd: unknown user '{target}'\n").as_bytes());
                return Ok(ExitStatus::FAILURE);
            }
        }

        // Re-render `/etc/shadow` so the file reflects the database
        // (observable state stays consistent).
        let shadow =
            crate::unix::bootstrap::render_shadow(context.os.users(), context.os.boot_time());
        let shadow_path: engine::VirtualPath = crate::unix::bootstrap::SHADOW_FILE
            .parse()
            .expect("valid path");
        if let Ok(object) = context.os.engine().lookup(
            Some(crate::unix::user::UserId::ROOT.actor_id()),
            &shadow_path,
        ) {
            let _ = context.os.engine().write(
                Some(crate::unix::user::UserId::ROOT.actor_id()),
                object,
                shadow.into_bytes(),
            );
        }
        Ok(ExitStatus::SUCCESS)
    }
}
