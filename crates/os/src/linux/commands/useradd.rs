//! The `useradd` command (Linux).

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::group::GroupId;
use crate::unix::password::PasswordState;
use crate::unix::user::{UnixUser, UserId};

/// Creates a new user account.
///
/// Supports the common real forms: `-m`/`-M` (home directory), `-g`
/// (primary group), `-G g1,g2` (supplementary groups), `-u`, `-s`, `-c`
/// (comment), `-d` (home path), and `-N`; short flags combine (`-mG sudo`).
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

        // Split options from operands. Value-taking options consume the
        // following argument; combined short options are not accepted by
        // the real useradd either.
        let mut create_home = false;
        let mut no_user_group = false;
        let mut primary_group: Option<String> = None;
        let mut supplementary: Option<String> = None;
        let mut shell: Option<String> = None;
        let mut requested_uid: Option<String> = None;
        let mut comment: Option<String> = None;
        let mut home_override: Option<String> = None;
        let mut password: Option<String> = None;
        let mut operands: Vec<&str> = Vec::new();
        let mut arguments = context.argv.iter().skip(1);
        while let Some(argument) = arguments.next() {
            if let Some(long) = argument.strip_prefix("--") {
                let (name, inline) = match long.split_once('=') {
                    Some((name, value)) => (name, Some(value.to_owned())),
                    None => (long, None),
                };
                let mut value = || inline.clone().or_else(|| arguments.next().cloned());
                match name {
                    "create-home" => create_home = true,
                    "no-create-home" => create_home = false,
                    "no-user-group" => no_user_group = true,
                    "gid" => primary_group = value(),
                    "groups" => supplementary = value(),
                    "shell" => shell = value(),
                    "uid" => requested_uid = value(),
                    "comment" => comment = value(),
                    "home-dir" => home_override = value(),
                    "password" => password = value(),
                    _ => {
                        let _ = context.stderr.write(
                            format!("useradd: unrecognized option '{argument}'\n").as_bytes(),
                        );
                        return Ok(ExitStatus::USAGE);
                    }
                }
                continue;
            }
            if !argument.starts_with('-') || argument.len() == 1 {
                operands.push(argument);
                continue;
            }
            let flags: Vec<char> = argument[1..].chars().collect();
            for (position, flag) in flags.iter().enumerate() {
                let rest: String = flags[position + 1..].iter().collect();
                let takes_value = matches!(flag, 'g' | 'G' | 's' | 'u' | 'c' | 'd' | 'p');
                let value = if !takes_value {
                    None
                } else if !rest.is_empty() {
                    Some(rest)
                } else {
                    arguments.next().cloned()
                };
                match flag {
                    'm' => create_home = true,
                    'M' => create_home = false,
                    'N' => no_user_group = true,
                    'g' => primary_group = value,
                    'G' => supplementary = value,
                    's' => shell = value,
                    'u' => requested_uid = value,
                    'c' => comment = value,
                    'd' => home_override = value,
                    'p' => password = value,
                    other => {
                        let _ = context
                            .stderr
                            .write(format!("useradd: invalid option -- '{other}'\n").as_bytes());
                        return Ok(ExitStatus::USAGE);
                    }
                }
                if takes_value {
                    break;
                }
            }
        }
        let Some(username) = operands.first().copied() else {
            let _ = context.stderr.write(b"useradd: missing username\n");
            return Ok(ExitStatus::FAILURE);
        };
        if context.os.users().by_name(username).is_some() {
            let _ = context
                .stderr
                .write(format!("useradd: user '{username}' already exists\n").as_bytes());
            return Ok(ExitStatus::FAILURE);
        }

        // One past the highest regular uid in use, within login.defs'
        // UID_MIN..UID_MAX (1000..60000); system accounts such as
        // `nobody` (65534) sit outside the range and do not count.
        let next_id = context
            .os
            .users()
            .users()
            .into_iter()
            .map(|user| user.uid().get())
            .filter(|uid| (1000..=60000).contains(uid))
            .max()
            .map_or(1000, |uid| uid + 1);
        let uid = match requested_uid {
            Some(ref value) => match value.parse::<u32>() {
                Ok(value) if context.os.users().get(UserId::new(value)).is_none() => {
                    UserId::new(value)
                }
                Ok(value) => {
                    let _ = context
                        .stderr
                        .write(format!("useradd: UID {value} is not unique\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                }
                Err(_) => {
                    let _ = context
                        .stderr
                        .write(format!("useradd: invalid user ID '{value}'\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                }
            },
            None => UserId::new(next_id),
        };

        // The primary group: an explicit `-g` must name an existing group;
        // otherwise a per-user group is created, as on Ubuntu.
        // Every supplementary group must exist before anything is created.
        let mut memberships = Vec::new();
        for name in supplementary.iter().flat_map(|list| list.split(',')) {
            match context.os.groups().by_name(name.trim()) {
                Some(group) => memberships.push(group.gid()),
                None => {
                    let _ = context
                        .stderr
                        .write(format!("useradd: group '{name}' does not exist\n").as_bytes());
                    return Ok(ExitStatus::new(6));
                }
            }
        }
        let primary_group = primary_group.or_else(|| no_user_group.then(|| "users".to_owned()));
        let (gid, per_user_group) = match primary_group.as_deref() {
            Some(name) => match context.os.groups().by_name(name) {
                Some(group) => (group.gid(), false),
                None => {
                    let _ = context
                        .stderr
                        .write(format!("useradd: group '{name}' does not exist\n").as_bytes());
                    return Ok(ExitStatus::FAILURE);
                }
            },
            None => {
                let preferred = GroupId::new(uid.get());
                let gid = if context.os.groups().get(preferred).is_some() {
                    GroupId::new(context.os.groups().next_gid())
                } else {
                    preferred
                };
                (gid, true)
            }
        };

        let home = home_override.unwrap_or_else(|| format!("/home/{username}"));
        // No password until `passwd` sets one (`!`), unless `-p` gives the
        // encrypted field; aging comes from login.defs, as useradd reads it.
        let mut user = UnixUser::new(
            username,
            uid,
            gid,
            comment.as_deref().unwrap_or(""),
            &home,
            shell.as_deref().unwrap_or("/bin/sh"),
            password.map_or_else(PasswordState::locked, |field| {
                PasswordState::from_shadow_field(&field)
            }),
        );
        let defs = crate::unix::login_defs::LoginDefs::read(context.os);
        let aging = user.aging_mut();
        aging.last_change = Some(crate::unix::user::day_of(context.os.engine().time()));
        aging.min = Some(defs.number("PASS_MIN_DAYS").unwrap_or(0));
        aging.max = Some(defs.number("PASS_MAX_DAYS").unwrap_or(99_999));
        aging.warn = Some(defs.number("PASS_WARN_AGE").unwrap_or(7));
        if per_user_group {
            let group = crate::unix::group::UnixGroup::new(username, gid, []);
            context.os.groups().add(group)?;
        }
        context.os.users().add(user)?;
        for group in memberships {
            context.os.groups().add_member(group, username)?;
        }

        // Create the home directory only when asked, like the real
        // useradd without CREATE_HOME.
        if create_home {
            let home_path: engine::VirtualPath = home.parse().expect("valid home path");
            let parent_path = home_path.parent().expect("home has parent").clone();
            let home_name = home_path.name().expect("home has name").to_owned();
            let parent = context
                .os
                .engine()
                .lookup(Some(context.credentials.actor()), &parent_path)?;
            let name = engine::Name::new(&home_name)?;
            let directory = context.os.create_directory(
                context.credentials,
                parent,
                name,
                crate::unix::mode::FileMode::new(0o750),
            )?;
            context
                .os
                .chown(context.credentials, directory, Some(uid), Some(gid))?;
        }

        // Re-render /etc files to reflect the new user.
        crate::unix::bootstrap::rerender_etc(context.os)?;

        Ok(ExitStatus::SUCCESS)
    }
}
