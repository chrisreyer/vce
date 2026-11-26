//! Filesystem bootstrap: materializing a declarative layout and rendering
//! the `/etc` user/group/shadow views.
//!
//! The layout is a plain table of entries (a declarative specification of
//! the base system). Real files are created with real
//! content, so `cat /etc/passwd` works; the databases remain authoritative
//! and the files are rendered views of them.

use std::borrow::Cow;

use engine::{CreateOptions, Engine, Name, ObjectId, VirtualPath};

use super::attrs::UnixAttrs;
use super::group::{GroupId, UnixGroup};
use super::group_database::UnixGroupDatabase;
use super::mode::FileMode;
use super::password::PasswordState;
use super::user::{UnixUser, UserId};
use super::user_database::UnixUserDatabase;
use crate::OsError;

/// Nanoseconds in a day, used to render shadow "last changed" fields.
pub const NANOS_PER_DAY: u64 = 86_400 * 1_000_000_000;

/// The default mode for directories created implicitly during bootstrap.
pub const DEFAULT_DIRECTORY_MODE: FileMode = FileMode::DIR_755;

/// The kind of a layout entry.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EntryKind {
    /// A directory.
    Directory,
    /// A file; [`Entry::content`] holds its content.
    File,
    /// A symbolic link; [`Entry::content`] holds the target path.
    Symlink,
}

/// One entry of a boot filesystem layout.
///
/// `owner` and `group` are resolved by name against the OS databases during
/// materialization.
#[derive(Clone, Debug)]
pub struct Entry {
    /// The absolute path of the entry.
    pub path: String,
    /// Whether the entry is a directory or a file.
    pub kind: EntryKind,
    /// The permission mode.
    pub mode: FileMode,
    /// The owning user, by name.
    pub owner: String,
    /// The owning group, by name.
    pub group: String,
    /// File content, if the entry is a file with content.
    pub content: Option<Cow<'static, str>>,
}

impl Entry {
    /// Declares a directory with the standard boot attributes: root-owned,
    /// world-traversable, as a fresh Ubuntu ships.
    ///
    /// Layouts should use this for the common case so that the full-form
    /// [`Entry::directory`] calls left behind mark genuine deviations
    /// (`/tmp`, `/root`, ...).
    pub fn standard_dir(path: &str) -> Self {
        Self::directory(path, FileMode::DIR_755, "root", "root")
    }

    /// Declares a file with static content and the standard boot
    /// attributes: root-owned, world-readable.
    pub fn standard_file(path: &str, content: &'static str) -> Self {
        Self::file(path, FileMode::FILE_644, "root", "root", content)
    }

    /// Declares a rendered-from-database file with the standard boot
    /// attributes (see [`Entry::standard_file`]).
    pub fn standard_generated(path: &str, content: String) -> Self {
        Self::generated_file(path, FileMode::FILE_644, "root", "root", content)
    }

    /// Declares a directory.
    pub fn directory(path: &str, mode: FileMode, owner: &str, group: &str) -> Self {
        Self {
            path: path.to_owned(),
            kind: EntryKind::Directory,
            mode,
            owner: owner.to_owned(),
            group: group.to_owned(),
            content: None,
        }
    }

    /// Declares a file with static content.
    pub fn file(
        path: &str,
        mode: FileMode,
        owner: &str,
        group: &str,
        content: &'static str,
    ) -> Self {
        Self {
            path: path.to_owned(),
            kind: EntryKind::File,
            mode,
            owner: owner.to_owned(),
            group: group.to_owned(),
            content: Some(Cow::Borrowed(content)),
        }
    }

    /// Declares a file whose content is generated at boot (for example the
    /// rendered `/etc/passwd`).
    pub fn generated_file(
        path: &str,
        mode: FileMode,
        owner: &str,
        group: &str,
        content: String,
    ) -> Self {
        Self {
            path: path.to_owned(),
            kind: EntryKind::File,
            mode,
            owner: owner.to_owned(),
            group: group.to_owned(),
            content: Some(Cow::Owned(content)),
        }
    }

    /// Declares a symbolic link: a pointer to another path, created
    /// exactly as written (the target need not exist yet, like `ln -s`).
    pub fn symlink(path: &str, target: &str, owner: &str, group: &str) -> Self {
        Self {
            path: path.to_owned(),
            kind: EntryKind::Symlink,
            mode: FileMode::new(0o777),
            owner: owner.to_owned(),
            group: group.to_owned(),
            content: Some(Cow::Owned(target.to_owned())),
        }
    }
}

/// Materializes a layout into the engine's filesystem.
///
/// As on real Unix, the root user creates the tree; each entry's declared
/// owner and group are applied as the created object's initial metadata via
/// [`CreateOptions`] (which the policy treats atomically), so entries like
/// user home directories end up owned by their user without requiring the
/// user to be able to write their parent.
///
/// Missing parent directories are created on the fly with default attributes
/// (mode 0755, owned by root) so that the whole tree is secured; explicit
/// entries then override them. The entry at `/` applies to the filesystem
/// root itself.
pub fn materialize(
    engine: &Engine,
    users: &UnixUserDatabase,
    groups: &UnixGroupDatabase,
    entries: &[Entry],
) -> Result<(), OsError> {
    let root_actor = crate::unix::user::UserId::ROOT.actor_id();
    for entry in entries {
        let path: VirtualPath = entry.path.parse()?;
        let owner = users
            .by_name(&entry.owner)
            .ok_or_else(|| OsError::UnknownUser(entry.owner.clone()))?
            .actor_id();
        let gid = groups
            .by_name(&entry.group)
            .ok_or_else(|| OsError::UnknownGroup(entry.group.clone()))?
            .gid();
        let attrs = UnixAttrs {
            mode: entry.mode,
            gid,
        };

        if path.is_root() {
            let root = engine.root();
            engine.set_owner(Some(root_actor), root, Some(owner))?;
            engine.set_authorization(Some(root_actor), root, attrs.to_authorization())?;
            continue;
        }

        let parent =
            ensure_directory_chain(engine, path.parent().expect("non-root path has a parent"))?;
        let name = Name::new(path.name().expect("non-root path has a name"))?;
        let options = CreateOptions {
            owner: Some(owner),
            authorization: attrs.to_authorization(),
        };
        match entry.kind {
            EntryKind::Directory => {
                engine.create_directory_with_options(Some(root_actor), parent, name, options)?;
            }
            EntryKind::File => {
                let content = entry.content.as_ref().map(|text| text.as_bytes().to_vec());
                engine.create_file_with_options(
                    Some(root_actor),
                    parent,
                    name,
                    content,
                    options,
                )?;
            }
            EntryKind::Symlink => {
                let target = entry
                    .content
                    .as_ref()
                    .map(|text| text.as_ref().to_owned())
                    .unwrap_or_default();
                engine.create_symlink(Some(root_actor), parent, name, target)?;
            }
        }
    }
    Ok(())
}

/// Ensures every directory along `path` exists, creating missing ones with
/// default attributes (0755, root:root).
fn ensure_directory_chain(engine: &Engine, path: VirtualPath) -> Result<ObjectId, OsError> {
    let root_actor = crate::unix::user::UserId::ROOT.actor_id();
    let root_group = crate::unix::group::GroupId::ROOT;
    let defaults = CreateOptions {
        owner: Some(root_actor),
        authorization: UnixAttrs {
            mode: DEFAULT_DIRECTORY_MODE,
            gid: root_group,
        }
        .to_authorization(),
    };
    crate::fs_util::ensure_directory_chain(engine, Some(root_actor), &path, &defaults)
}

/// Renders the `/etc/passwd` view of the user database.
pub fn render_passwd(users: &UnixUserDatabase) -> String {
    let lines: Vec<String> = users
        .users()
        .into_iter()
        .map(|user| {
            format!(
                "{}:x:{}:{}:{}:{}:{}",
                user.name(),
                user.uid().get(),
                user.primary_group().get(),
                user.gecos(),
                user.home(),
                user.shell()
            )
        })
        .collect();
    lines.join("\n") + "\n"
}

/// Renders the `/etc/group` view of the group database.
///
/// Supplementary members are listed by name, like real `/etc/group`.
pub fn render_group(groups: &UnixGroupDatabase) -> String {
    let lines: Vec<String> = groups
        .groups()
        .into_iter()
        .map(|group| {
            let members: Vec<String> = group.members().to_vec();
            format!(
                "{}:x:{}:{}",
                group.name(),
                group.gid().get(),
                members.join(",")
            )
        })
        .collect();
    lines.join("\n") + "\n"
}

/// Renders the `/etc/shadow` view of the user database.
///
/// The "last changed" day is derived from the boot time, giving the file a
/// realistic appearance while remaining deterministic.
pub fn render_shadow(users: &UnixUserDatabase, boot_time: engine::Timestamp) -> String {
    let field = |value: Option<i64>| value.map(|value| value.to_string()).unwrap_or_default();
    let lines: Vec<String> = users
        .users()
        .into_iter()
        .map(|user| {
            let aging = user.aging();
            let changed = aging
                .last_change
                .unwrap_or_else(|| crate::unix::user::day_of(boot_time));
            format!(
                "{}:{}:{changed}:{}:{}:{}:{}:{}:",
                user.name(),
                user.password().shadow_field(),
                field(aging.min),
                field(aging.max),
                field(aging.warn),
                field(aging.inactive),
                field(aging.expire),
            )
        })
        .collect();
    lines.join("\n") + "\n"
}

/// Reads one account file back into the databases. On Linux the files
/// are the database: an edit with `sed`, `vipw`, or an editor is what the
/// system then believes, exactly as on a real machine. Malformed lines are
/// skipped, as the C library skips them.
pub fn sync_from_file(
    path: &str,
    text: &str,
    users: &UnixUserDatabase,
    groups: &crate::unix::group_database::UnixGroupDatabase,
) {
    let records = text
        .lines()
        .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
        .map(|line| line.split(':').collect::<Vec<_>>());
    match path {
        PASSWD_FILE => {
            let mut parsed = Vec::new();
            for fields in records {
                let [name, password, uid, gid, gecos, home, shell] = fields[..] else {
                    continue;
                };
                let (Ok(uid), Ok(gid)) = (uid.parse(), gid.parse()) else {
                    continue;
                };
                let mut user = users.by_name(name).unwrap_or_else(|| {
                    UnixUser::new(
                        name,
                        UserId::new(uid),
                        GroupId::new(gid),
                        "",
                        "",
                        "",
                        PasswordState::locked(),
                    )
                });
                user.set_uid(UserId::new(uid));
                user.set_primary_group(GroupId::new(gid));
                user.set_gecos(gecos);
                user.set_home(home);
                user.set_shell(shell);
                // Anything but `x` is the password itself.
                if password != "x" {
                    user.set_password(PasswordState::from_shadow_field(password));
                }
                parsed.push(user);
            }
            users.replace_all(parsed);
        }
        SHADOW_FILE => {
            for fields in records {
                let Some((name, rest)) = fields.split_first() else {
                    continue;
                };
                let day = |index: usize| rest.get(index).and_then(|value| value.parse().ok());
                users.update(name, |user| {
                    user.set_password(PasswordState::from_shadow_field(
                        rest.first().copied().unwrap_or("!"),
                    ));
                    *user.aging_mut() = crate::unix::user::Aging {
                        last_change: day(1),
                        min: day(2),
                        max: day(3),
                        warn: day(4),
                        inactive: day(5),
                        expire: day(6),
                    };
                });
            }
        }
        GROUP_FILE => {
            let parsed = records
                .filter_map(|fields| {
                    let [name, _, gid, members] = fields[..] else {
                        return None;
                    };
                    let members = members
                        .split(',')
                        .filter(|m| !m.is_empty())
                        .map(str::to_owned);
                    Some(UnixGroup::new(
                        name,
                        GroupId::new(gid.parse().ok()?),
                        members,
                    ))
                })
                .collect();
            groups.replace_all(parsed);
        }
        _ => {}
    }
}

/// Re-renders the `/etc/passwd`, `/etc/group`, and `/etc/shadow` views after
/// the user or group databases change (for example `useradd` or `usermod`).
///
/// The databases remain authoritative; the files are rendered views of them.
/// The canonical account-database file locations (Linux).
///
/// The rendered views of the user and group databases and the sudo policy
/// live at these paths; the renderers below write them, the account
/// commands rewrite them, and every reader (`passwd`-style inspection,
/// permission checks, scenario tampering) must name them from here so no
/// site can silently drift to a different location.
pub const PASSWD_FILE: &str = "/etc/passwd";
/// The canonical group-database file location.
pub const GROUP_FILE: &str = "/etc/group";
/// The canonical password-hash database location.
pub const SHADOW_FILE: &str = "/etc/shadow";
/// The canonical sudo policy file location.
pub const SUDOERS_FILE: &str = "/etc/sudoers";

/// Re-renders the account-database files from the live user and group
/// databases, so `/etc` reflects every mutation made through the OS APIs.
///
/// A rendered view that has been deleted is recreated at its canonical
/// location (with its canonical attributes): the file is a projection of
/// the database, so it cannot be lost without re-rendering it. Only a root
/// actor can delete these files in the first place, so recreation never
/// overrides a non-root deletion.
pub fn rerender_etc(os: &crate::unix::unix_os::UnixOs) -> Result<(), OsError> {
    let engine = os.engine();
    let actor = Some(crate::unix::user::UserId::ROOT.actor_id());
    // On macOS there is nothing to render: `/etc/passwd` and `/etc/group`
    // are static files consulted only in single-user mode, and account
    // state lives in the directory service, which account commands
    // (`dscl`, `sysadminctl`) mutate directly.
    if os.name() == "macOS" {
        return Ok(());
    }
    // These writes come from the databases; they must not be read back.
    let _rendering = os.rendering_accounts();
    let passwd = render_passwd(os.users());
    let group_file = render_group(os.groups());
    let shadow = render_shadow(os.users(), os.boot_time());
    let options = crate::fs_util::root_file_options();
    for (path_str, content, mode) in [
        (PASSWD_FILE, passwd, FileMode::FILE_644),
        (GROUP_FILE, group_file, FileMode::FILE_644),
        // Ubuntu owns shadow through the `shadow` group and ships it 0640.
        (SHADOW_FILE, shadow, FileMode::new(0o640)),
    ] {
        let path: engine::VirtualPath = path_str.parse().expect("valid path");
        match engine.lookup(actor, &path) {
            Ok(object) => {
                engine.write(actor, object, content.into_bytes())?;
            }
            Err(_) => {
                // Recreate a deleted view with its canonical attributes.
                let parent = path.parent().expect("absolute path has a parent").clone();
                let parent =
                    crate::fs_util::ensure_directory_chain(engine, actor, &parent, &options)?;
                let name = engine::Name::new(path.name().expect("absolute path has a name"))?;
                engine.create_file_with_options(
                    actor,
                    parent,
                    name,
                    Some(content.into_bytes()),
                    crate::fs_util::root_file_options_with_mode(mode),
                )?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unix::group::UnixGroup;
    use crate::unix::password::PasswordState;
    use crate::unix::user::{UnixUser, UserId};

    fn users() -> UnixUserDatabase {
        let db = UnixUserDatabase::new();
        db.add(UnixUser::new(
            "root",
            UserId::ROOT,
            crate::unix::group::GroupId::ROOT,
            "root",
            "/root",
            "/bin/bash",
            PasswordState::locked(),
        ))
        .unwrap();
        db.add(UnixUser::new(
            "ubuntu",
            UserId::new(1000),
            crate::unix::group::GroupId::new(1000),
            "Ubuntu",
            "/home/ubuntu",
            "/bin/bash",
            PasswordState::hashed("ubuntu"),
        ))
        .unwrap();
        db
    }

    fn groups() -> UnixGroupDatabase {
        let db = UnixGroupDatabase::new();
        db.add(UnixGroup::new(
            "root",
            crate::unix::group::GroupId::ROOT,
            [],
        ))
        .unwrap();
        db.add(UnixGroup::new(
            "ubuntu",
            crate::unix::group::GroupId::new(1000),
            [],
        ))
        .unwrap();
        db.add(UnixGroup::new(
            "sudo",
            crate::unix::group::GroupId::new(27),
            ["ubuntu".to_owned()],
        ))
        .unwrap();
        db
    }

    #[test]
    fn passwd_renders_database_state() {
        let text = render_passwd(&users());
        assert!(text.starts_with("root:x:0:0:root:/root:/bin/bash\n"));
        assert!(text.contains("ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"));
    }

    #[test]
    fn group_renders_members_by_name() {
        let text = render_group(&groups());
        assert!(text.contains("sudo:x:27:ubuntu\n"));
        assert!(text.contains("root:x:0:\n"));
    }

    #[test]
    fn shadow_renders_no_plaintext() {
        let boot = engine::Timestamp::from_nanos(20_000 * NANOS_PER_DAY);
        let text = render_shadow(&users(), boot);
        assert!(text.contains("root:!:20000:0:99999:7:::\n"));
        let ubuntu_line = text
            .lines()
            .find(|line| line.starts_with("ubuntu:"))
            .expect("ubuntu line");
        assert!(!ubuntu_line.contains("ubuntu:ubuntu"));
        assert!(ubuntu_line.starts_with("ubuntu:"));
    }
}

#[cfg(test)]
mod shadow_change_tests {
    use crate::unix::password::PasswordState;
    use crate::unix::user_database::UnixUserDatabase;

    use super::NANOS_PER_DAY;
    use engine::Timestamp;

    #[test]
    fn shadow_shows_the_changed_password_day() {
        use crate::unix::user::{UnixUser, UserId};
        let boot = Timestamp::from_nanos(20_000 * NANOS_PER_DAY);
        let db = UnixUserDatabase::new();
        db.add(UnixUser::new(
            "root",
            UserId::ROOT,
            crate::unix::group::GroupId::ROOT,
            "root",
            "/root",
            "/bin/bash",
            PasswordState::locked(),
        ))
        .unwrap();
        db.add(
            UnixUser::new(
                "demo",
                UserId::new(1000),
                crate::unix::group::GroupId::new(1000),
                "demo",
                "/home/demo",
                "/bin/bash",
                PasswordState::hashed("demo"),
            )
            .with_hint("demo"),
        )
        .unwrap();

        // The standard user changed their password three days after boot.
        db.set_password_changed("demo", Timestamp::from_nanos(20_003 * NANOS_PER_DAY));

        let text = super::render_shadow(&db, boot);
        let root_line = text.lines().find(|line| line.starts_with("root:")).unwrap();
        let demo_line = text.lines().find(|line| line.starts_with("demo:")).unwrap();
        assert!(
            root_line.contains(":20000:"),
            "unchanged accounts show the boot day"
        );
        assert!(
            demo_line.contains(":20003:"),
            "changed accounts show their own day"
        );

        // The hint rides on the account record.
        assert_eq!(
            db.by_name("demo")
                .and_then(|user| user.hint().map(str::to_owned)),
            Some("demo".to_owned())
        );
    }
}
