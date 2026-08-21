//! The `useradd` command (Linux).

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::group::GroupId;
use crate::unix::password::PasswordState;
use crate::unix::user::{UnixUser, UserId};

/// Creates a new user account.
pub struct UserAdd;

impl Command for UserAdd {
    fn name(&self) -> &'static str {
        "useradd"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        if !context.credentials.is_root() {
            let _ = context.stderr.write(b"useradd: only root may add a user\n");
            return Ok(ExitStatus::FAILURE);
        }

        if context.argv.len() < 2 {
            let _ = context.stderr.write(b"useradd: missing username\n");
            return Ok(ExitStatus::FAILURE);
        }

        let username = context.argv[1].clone();
        if context.os.users().by_name(&username).is_some() {
            let _ = context
                .stderr
                .write(format!("useradd: user '{username}' already exists\n").as_bytes());
            return Ok(ExitStatus::FAILURE);
        }

        // Find next available uid/gid (simple: max + 1, starting at 1001).
        let next_id = context
            .os
            .users()
            .users()
            .into_iter()
            .map(|user| user.uid().get())
            .max()
            .unwrap_or(1000)
            + 1;
        let uid = UserId::new(next_id);
        let gid = GroupId::new(next_id);

        let home = format!("/home/{username}");
        let user = UnixUser::new(
            &username,
            uid,
            gid,
            &username,
            &home,
            "/bin/bash",
            PasswordState::hashed(&username),
        );
        context.os.users().add(user)?;

        // Create primary group.
        let group = crate::unix::group::UnixGroup::new(&username, gid, []);
        let _ = context.os.groups().add(group);

        // Create home directory.
        let home_path: engine::VirtualPath = home.parse().expect("valid home path");
        let parent_path = home_path.parent().expect("home has parent").clone();
        let home_name = home_path.name().expect("home has name").to_owned();
        let parent = context
            .os
            .engine()
            .lookup(Some(context.credentials.actor()), &parent_path)?;
        let name = engine::Name::new(&home_name)?;
        context.os.create_directory(
            context.credentials,
            parent,
            name,
            crate::unix::mode::FileMode::DIR_755,
        )?;

        // Re-render /etc files to reflect new user.
        crate::unix::bootstrap::rerender_etc(context.os)?;

        let _ = context
            .stdout
            .write(format!("useradd: added {username}\n").as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}
