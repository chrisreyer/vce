//! Shared Unix commands.

pub mod cat;
pub mod chmod;
pub mod chown;
pub mod cp;
pub mod crontab;
pub mod date;
pub mod echo;
pub mod find;
pub mod getent;
pub mod grep;
pub mod head;
pub mod id;
pub mod kill;
pub mod less;
pub mod ls;
pub mod man;
pub mod mkdir;
pub mod mv;
pub mod nano;
pub mod password_prompt;
pub mod pathname;
pub mod printf;
pub mod ps;
pub mod pwd;
pub mod rm;
pub mod sed;
pub mod seq;
pub mod sleep;
pub mod sort;
pub mod stat;
pub mod su;
pub mod sudo;
pub mod system;
pub mod tail;
pub mod tee;
pub mod test;
pub mod top;
pub mod touch;
pub mod tr_cut;
pub mod uniq;
pub mod users;
pub mod vim;
pub mod visudo;
pub mod wc;
pub mod which;
pub mod who_last;

pub use cat::Cat;
pub use chmod::Chmod;
pub use chown::Chown;
pub use cp::Cp;
pub use date::Date;
pub use echo::Echo;
pub use find::Find;
pub use getent::Getent;
pub use grep::Grep;
pub use head::Head;
pub use id::{Groups, Id};
pub use kill::Kill;
pub use less::Less;
pub use ls::Ls;
pub use man::Man;
pub use mkdir::Mkdir;
pub use mv::Mv;
pub use nano::Nano;
pub use pathname::{Basename, Dirname};
pub use printf::Printf;
pub use ps::Ps;
pub use pwd::Pwd;
pub use rm::Rm;
pub use sed::Sed;
pub use seq::Seq;
pub use sleep::Sleep;
pub use sort::Sort;
pub use stat::Stat;
pub use su::Su;
pub use sudo::Sudo;
pub use system::{Env, Hostname, Uname, Whoami};
pub use tail::Tail;
pub use tee::Tee;
pub use test::{False, Test, True};
pub use top::Top;
pub use touch::Touch;
pub use tr_cut::{Cut, Tr};
pub use uniq::Uniq;
pub use users::{Passwd, Users};
pub use vim::Vim;
pub use wc::Wc;
pub use which::Which;
pub use who_last::{Last, Who};

use std::collections::BTreeMap;
use std::sync::Arc;

use engine::ObjectId;

use crate::OsError;
use crate::runtime::Command;
use crate::unix::attrs::UnixAttrs;
use crate::unix::group::GroupId;
use crate::unix::mode::FileMode;
use crate::unix::unix_os::UnixOs;

/// Installs the shared Unix commands as executable files.
///
/// Each command is materialized as a file under the real macOS layout
/// (`/bin`, `/usr/bin`, `/usr/sbin` — each created if missing) with mode
/// `0755`, so `which ls` reports `/bin/ls`, `which nano` reports
/// `/usr/bin/nano`, and so on. The returned map binds the created objects
/// to their behaviors, for registration with a
/// [`crate::runtime::CommandRuntime`].
pub fn install(
    os: &UnixOs,
    actor: crate::unix::user::UserId,
) -> Result<BTreeMap<ObjectId, Arc<dyn Command>>, OsError> {
    let engine = os.engine();

    // (directory, name, command): the placement mirrors a real macOS system.
    let commands: Vec<(&str, &str, Arc<dyn Command>)> = vec![
        ("/bin", "ls", Arc::new(Ls)),
        ("/bin", "cat", Arc::new(Cat)),
        ("/bin", "cp", Arc::new(Cp)),
        ("/bin", "mv", Arc::new(Mv)),
        ("/bin", "rm", Arc::new(Rm)),
        ("/bin", "mkdir", Arc::new(Mkdir)),
        ("/bin", "date", Arc::new(Date)),
        ("/bin", "hostname", Arc::new(Hostname)),
        ("/bin", "ps", Arc::new(Ps)),
        ("/bin", "chmod", Arc::new(Chmod)),
        ("/bin", "echo", Arc::new(Echo)),
        ("/bin", "pwd", Arc::new(Pwd)),
        ("/bin", "kill", Arc::new(Kill)),
        ("/bin", "test", Arc::new(Test)),
        ("/bin", "true", Arc::new(True)),
        ("/bin", "false", Arc::new(False)),
        ("/usr/bin", "nano", Arc::new(Nano)),
        ("/usr/bin", "pico", Arc::new(Nano)),
        ("/usr/bin", "wc", Arc::new(Wc)),
        ("/usr/bin", "head", Arc::new(Head)),
        ("/usr/bin", "tail", Arc::new(Tail)),
        ("/usr/bin", "sort", Arc::new(Sort)),
        ("/usr/bin", "uniq", Arc::new(Uniq)),
        ("/usr/bin", "printf", Arc::new(Printf)),
        ("/usr/bin", "seq", Arc::new(Seq)),
        ("/bin", "sleep", Arc::new(Sleep)),
        ("/bin", "sed", Arc::new(Sed)),
        ("/usr/bin", "uname", Arc::new(Uname)),
        ("/usr/bin", "whoami", Arc::new(Whoami)),
        ("/usr/bin", "env", Arc::new(Env)),
        ("/usr/bin", "basename", Arc::new(Basename)),
        ("/usr/bin", "dirname", Arc::new(Dirname)),
        ("/usr/bin", "find", Arc::new(Find)),
        ("/usr/bin", "less", Arc::new(Less)),
        ("/usr/bin", "grep", Arc::new(Grep)),
        ("/usr/bin", "man", Arc::new(Man)),
        ("/usr/bin", "top", Arc::new(Top)),
        ("/usr/bin", "tee", Arc::new(Tee)),
        ("/usr/sbin", "visudo", Arc::new(visudo::Visudo)),
        ("/usr/bin", "crontab", Arc::new(crontab::Crontab)),
        ("/usr/bin", "touch", Arc::new(Touch)),
        ("/usr/bin", "su", Arc::new(Su)),
        ("/usr/bin", "sudo", Arc::new(Sudo)),
        ("/usr/bin", "which", Arc::new(Which)),
        ("/usr/bin", "users", Arc::new(Users)),
        ("/usr/bin", "passwd", Arc::new(Passwd)),
        ("/usr/bin", "[", Arc::new(Test)),
        // Editors: `vi` and `vim` are the same program here, as on real
        // systems that ship both names.
        ("/usr/bin", "vim", Arc::new(Vim)),
        ("/usr/bin", "vi", Arc::new(Vim)),
        // `more` is the pager under its other historical name.
        ("/usr/bin", "more", Arc::new(Less)),
        ("/usr/bin", "id", Arc::new(Id)),
        ("/usr/bin", "groups", Arc::new(Groups)),
        ("/usr/bin", "tr", Arc::new(Tr)),
        ("/usr/bin", "cut", Arc::new(Cut)),
        // Session-history readers over the wtmp record file.
        ("/usr/bin", "who", Arc::new(Who)),
        ("/usr/bin", "last", Arc::new(Last)),
        ("/usr/sbin", "chown", Arc::new(Chown)),
    ];

    let mut bindings = BTreeMap::new();
    for (directory, name, command) in commands {
        let bin = ensure_directory(engine, actor, directory)?;
        let object = create_executable(engine, actor, bin, name)?;
        bindings.insert(object, command);
    }

    // A fresh system ships the shell programs as executable files (`/bin/sh`
    // and `/bin/bash` here; macOS adds `/bin/zsh`). Their *behavior* is not
    // an OS fact — the Shell layer owns the shell grammar and installs the
    // interpreter bindings when a session exists (scripts run through the
    // same implementation as interactive commands). Until then the programs
    // exist but do nothing.
    for (directory, name) in [("/bin", "sh"), ("/bin", "bash")] {
        let bin = ensure_directory(engine, actor, directory)?;
        create_executable(engine, actor, bin, name)?;
    }

    Ok(bindings)
}

/// Ensures a command directory (e.g. `/usr/bin`) exists under root.
///
/// Delegates to the single `mkdir -p` implementation
/// ([`crate::fs_util::ensure_directory_chain`]), with the standard command
/// directory attributes: root group, mode `0755`, owned by the installing
/// actor (root during bootstrap).
fn ensure_directory(
    engine: &engine::Engine,
    actor: crate::unix::user::UserId,
    directory: &str,
) -> Result<ObjectId, OsError> {
    let bin_path: engine::VirtualPath = directory.parse().expect("valid path");
    crate::fs_util::ensure_directory_chain(
        engine,
        Some(actor.actor_id()),
        &bin_path,
        &engine::CreateOptions {
            owner: Some(actor.actor_id()),
            authorization: UnixAttrs {
                mode: FileMode::DIR_755,
                gid: GroupId::ROOT,
            }
            .to_authorization(),
        },
    )
}

fn create_executable(
    engine: &engine::Engine,
    actor: crate::unix::user::UserId,
    bin: ObjectId,
    name: &str,
) -> Result<ObjectId, OsError> {
    crate::fs_util::create_executable(engine, actor.actor_id(), bin, name)
}
