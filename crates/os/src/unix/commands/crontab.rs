//! `crontab`: per-user cron tables, kept where cron reads them
//! (`/var/spool/cron/crontabs/USER` on Ubuntu, `/usr/lib/cron/tabs/USER`
//! on macOS), owned by the user and readable by nobody else.

use engine::{CreateOptions, Name, VirtualPath};

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::attrs::UnixAttrs;
use crate::unix::mode::FileMode;
use crate::unix::user::UserId;

const ROOT: Option<engine::ActorId> = Some(UserId::ROOT.actor_id());

/// What `crontab -e` starts from on Ubuntu when there is no table yet.
const UBUNTU_TEMPLATE: &str = "# Edit this file to introduce tasks to be run by cron.\n# \n# Each task to run has to be defined through a single line\n# indicating with different fields when the task will be run\n# and what command to run for the task\n# \n# To define the time you can provide concrete values for\n# minute (m), hour (h), day of month (dom), month (mon),\n# and day of week (dow) or use '*' in these fields (for 'any').\n# \n# Notice that tasks will be started based on the cron's system\n# daemon's notion of time and timezones.\n# \n# Output of the crontab jobs (including errors) is sent through\n# email to the user the crontab file belongs to (unless redirected).\n# \n# For example, you can run a backup of all your user accounts\n# at 5 a.m every week with:\n# 0 5 * * 1 tar -zcf /var/backups/home.tgz /home/\n# \n# For more information see the manual pages of crontab(5) and cron(8)\n# \n# m h  dom mon dow   command\n";

/// The `crontab` command.
pub struct Crontab;

impl Command for Crontab {
    fn name(&self) -> &'static str {
        "crontab"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut user = context.credentials.username().to_owned();
        let mut action = None;
        let mut file = None;
        let argv: Vec<String> = context.argv.iter().skip(1).cloned().collect();
        let mut arguments = argv.iter();
        while let Some(argument) = arguments.next() {
            match argument.as_str() {
                "-u" => {
                    let Some(name) = arguments.next() else {
                        return fail(context, "crontab: option requires an argument -- 'u'\n");
                    };
                    if !context.credentials.is_root() && *name != user {
                        return fail(context, "must be privileged to use -u\n");
                    }
                    if context.os.users().by_name(name).is_none() {
                        return fail(context, &format!("crontab: user '{name}' unknown\n"));
                    }
                    user.clone_from(name);
                }
                "-l" | "-r" | "-e" | "-i" => action = argument.chars().nth(1),
                other => file = Some(other.to_owned()),
            }
        }
        let path = table_path(context.os.name(), &user);
        let current = read(context, &path);
        match (action, file) {
            (Some('l'), _) => match current {
                Some(text) => {
                    let _ = context.stdout.write(text.as_bytes());
                    Ok(ExitStatus::SUCCESS)
                }
                None => fail(context, &format!("no crontab for {user}\n")),
            },
            (Some('r'), _) => {
                if current.is_none() {
                    return fail(context, &format!("no crontab for {user}\n"));
                }
                let engine = context.os.engine();
                if let Ok(object) = engine.lookup(ROOT, &path.parse()?) {
                    engine.delete(ROOT, object)?;
                }
                Ok(ExitStatus::SUCCESS)
            }
            (Some('e'), _) => edit(context, &user, &path, current),
            (_, Some(source)) => {
                // `crontab FILE`, or `crontab -` for standard input.
                let text = if source == "-" {
                    let mut input = Vec::new();
                    let _ = context.stdin.read_to_end(&mut input);
                    String::from_utf8_lossy(&input).into_owned()
                } else {
                    let actor = Some(context.credentials.actor());
                    let engine = context.os.engine();
                    let found = context
                        .resolve_path(&source)
                        .ok()
                        .and_then(|path| engine.lookup(actor, &path).ok())
                        .and_then(|object| engine.read(actor, object).ok().flatten());
                    let Some(bytes) = found else {
                        return fail(context, &format!("{source}: No such file or directory\n"));
                    };
                    String::from_utf8_lossy(&bytes).into_owned()
                };
                install(context, &user, &path, &text)?;
                Ok(ExitStatus::SUCCESS)
            }
            _ => fail(
                context,
                "crontab: usage error: file name or - (for stdin) must be specified\nusage:\tcrontab [-u user] file\n\tcrontab [ -u user ] [ -i ] { -e | -l | -r }\n",
            ),
        }
    }
}

fn fail(
    context: &mut CommandContext<'_, '_, '_, '_>,
    message: &str,
) -> Result<ExitStatus, OsError> {
    let _ = context.stderr.write(message.as_bytes());
    Ok(ExitStatus::FAILURE)
}

/// Where cron keeps a user's table.
pub fn table_path(os: &str, user: &str) -> String {
    if os == "macOS" {
        format!("/usr/lib/cron/tabs/{user}")
    } else {
        format!("/var/spool/cron/crontabs/{user}")
    }
}

fn read(context: &CommandContext<'_, '_, '_, '_>, path: &str) -> Option<String> {
    let engine = context.os.engine();
    let object = engine.lookup(ROOT, &path.parse().ok()?).ok()?;
    Some(String::from_utf8_lossy(&engine.read(ROOT, object).ok()??).into_owned())
}

/// Writes the table, owned by its user (group `crontab` on Ubuntu), 0600.
fn install(
    context: &CommandContext<'_, '_, '_, '_>,
    user: &str,
    path: &str,
    text: &str,
) -> Result<(), OsError> {
    let engine = context.os.engine();
    let path: VirtualPath = path.parse()?;
    if let Ok(object) = engine.lookup(ROOT, &path) {
        engine.write(ROOT, object, text.as_bytes().to_vec())?;
        return Ok(());
    }
    let owner = context
        .os
        .users()
        .by_name(user)
        .map_or(UserId::ROOT, |account| account.uid());
    let group = context
        .os
        .groups()
        .by_name("crontab")
        .map_or(crate::unix::group::GroupId::ROOT, |g| g.gid());
    let parent = path.parent().expect("table path has a parent");
    let options = |mode| CreateOptions {
        owner: Some(UserId::ROOT.actor_id()),
        authorization: UnixAttrs { mode, gid: group }.to_authorization(),
    };
    let directory = crate::fs_util::ensure_directory_chain(
        engine,
        ROOT,
        &parent,
        &options(FileMode::new(0o1730)),
    )?;
    let name = Name::new(path.name().expect("table path has a name"))?;
    engine.create_file_with_options(
        ROOT,
        directory,
        name,
        Some(text.as_bytes().to_vec()),
        CreateOptions {
            owner: Some(owner.actor_id()),
            authorization: UnixAttrs {
                mode: FileMode::new(0o600),
                gid: group,
            }
            .to_authorization(),
        },
    )?;
    Ok(())
}

/// `crontab -e`: edit a temporary copy in the user's editor, then install.
fn edit(
    context: &mut CommandContext<'_, '_, '_, '_>,
    user: &str,
    path: &str,
    current: Option<String>,
) -> Result<ExitStatus, OsError> {
    let ubuntu = context.os.name() != "macOS";
    let original = match current {
        Some(text) => text,
        None => {
            let _ = context
                .stderr
                .write(format!("no crontab for {user} - using an empty one\n").as_bytes());
            if ubuntu {
                UBUNTU_TEMPLATE.to_owned()
            } else {
                String::new()
            }
        }
    };
    let temporary = format!("/tmp/crontab.{user}");
    let engine = context.os.engine();
    let actor = Some(context.credentials.actor());
    let tmp = engine.lookup(actor, &"/tmp".parse()?)?;
    let name = Name::new(&format!("crontab.{user}"))?;
    let object = match engine.lookup(actor, &temporary.parse()?) {
        Ok(object) => {
            engine.write(actor, object, original.as_bytes().to_vec())?;
            object
        }
        Err(_) => context.os.create_file(
            context.credentials,
            tmp,
            name,
            Some(original.as_bytes().to_vec()),
            FileMode::new(0o600),
        )?,
    };
    let editor = ["VISUAL", "EDITOR"]
        .iter()
        .find_map(|key| {
            context
                .environment
                .get(key)
                .filter(|value| !value.is_empty())
        })
        .map(str::to_owned)
        .unwrap_or_else(|| if ubuntu { "nano" } else { "vi" }.to_owned());
    if let Some(launcher) = context.launcher.as_mut() {
        launcher.launch(
            &[editor, temporary.clone()],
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
    let edited = engine
        .read(actor, object)
        .ok()
        .flatten()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default();
    let _ = engine.delete(actor, object);
    if edited == original {
        let _ = context
            .stderr
            .write(b"crontab: no changes made to crontab\n");
        return Ok(ExitStatus::SUCCESS);
    }
    let _ = context.stderr.write(b"crontab: installing new crontab\n");
    install(context, user, path, &edited)?;
    Ok(ExitStatus::SUCCESS)
}
