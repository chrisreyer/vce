//! Filesystem bootstrap: materializing a declarative layout and rendering
//! the `/etc` user/group/shadow views.
//!
//! The layout is a plain table of entries (spec §42's "declaratively specify"
//! idea applied to the base system). Real files are created with real
//! content, so `cat /etc/passwd` works; the databases remain authoritative
//! and the files are rendered views of them.

use std::borrow::Cow;

use engine::{CreateOptions, Engine, Name, ObjectId, VirtualPath};

use super::attrs::UnixAttrs;
use super::group_database::UnixGroupDatabase;
use super::mode::FileMode;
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
pub fn render_group(groups: &UnixGroupDatabase, users: &UnixUserDatabase) -> String {
    let lines: Vec<String> = groups
        .groups()
        .into_iter()
        .map(|group| {
            let members: Vec<String> = group
                .members()
                .iter()
                .filter_map(|uid| users.get(*uid))
                .map(|user| user.name().to_owned())
                .collect();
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
    let last_changed = boot_time.as_nanos() / NANOS_PER_DAY;
    let lines: Vec<String> = users
        .users()
        .into_iter()
        .map(|user| {
            format!(
                "{}:{}:{}:0:99999:7:::",
                user.name(),
                user.password().shadow_field(),
                last_changed
            )
        })
        .collect();
    lines.join("\n") + "\n"
}

/// Re-renders the `/etc/passwd`, `/etc/group`, and `/etc/shadow` views after
/// the user or group databases change (for example `useradd` or `usermod`).
///
/// The databases remain authoritative; the files are rendered views of them.
pub fn rerender_etc(os: &crate::unix::unix_os::UnixOs) -> Result<(), OsError> {
    let engine = os.engine();
    let actor = Some(crate::unix::user::UserId::ROOT.actor_id());
    let passwd = render_passwd(os.users());
    let group_file = render_group(os.groups(), os.users());
    let shadow = render_shadow(os.users(), os.boot_time());
    for (path_str, content) in [
        ("/etc/passwd", passwd),
        ("/etc/group", group_file),
        ("/etc/shadow", shadow),
    ] {
        let path: engine::VirtualPath = path_str.parse().expect("valid path");
        if let Ok(object) = engine.lookup(actor, &path) {
            engine.write(actor, object, content.into_bytes())?;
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
            PasswordState::Locked,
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
            [UserId::new(1000)],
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
        let text = render_group(&groups(), &users());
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
