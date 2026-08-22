//! Shared Unix commands (spec §18).

pub mod cat;
pub mod chmod;
pub mod chown;
pub mod cp;
pub mod date;
pub mod echo;
pub mod find;
pub mod grep;
pub mod head;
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
pub mod sh;
pub mod sleep;
pub mod sort;
pub mod su;
pub mod sudo;
pub mod system;
pub mod tail;
pub mod test;
pub mod top;
pub mod touch;
pub mod uniq;
pub mod users;
pub mod wc;
pub mod which;

pub use cat::Cat;
pub use chmod::Chmod;
pub use chown::Chown;
pub use cp::Cp;
pub use date::Date;
pub use echo::Echo;
pub use find::Find;
pub use grep::Grep;
pub use head::Head;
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
pub use sh::Sh;
pub use sleep::Sleep;
pub use sort::Sort;
pub use su::Su;
pub use sudo::Sudo;
pub use system::{Env, Hostname, Uname, Whoami};
pub use tail::Tail;
pub use test::{False, Test, True};
pub use top::Top;
pub use touch::Touch;
pub use uniq::Uniq;
pub use users::{Passwd, Users};
pub use wc::Wc;
pub use which::Which;

use std::collections::BTreeMap;
use std::sync::Arc;

use engine::{Name, ObjectId, VirtualPath};

use crate::OsError;
use crate::runtime::Command;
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
        ("/bin", "sh", Arc::new(Sh)),
        ("/bin", "bash", Arc::new(Sh)),
        ("/bin", "chmod", Arc::new(Chmod)),
        ("/bin", "echo", Arc::new(Echo)),
        ("/bin", "pwd", Arc::new(Pwd)),
        ("/bin", "kill", Arc::new(Kill)),
        ("/bin", "test", Arc::new(Test)),
        ("/bin", "true", Arc::new(True)),
        ("/bin", "false", Arc::new(False)),
        ("/usr/bin", "nano", Arc::new(Nano)),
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
        ("/usr/bin", "touch", Arc::new(Touch)),
        ("/usr/bin", "su", Arc::new(Su)),
        ("/usr/bin", "sudo", Arc::new(Sudo)),
        ("/usr/bin", "which", Arc::new(Which)),
        ("/usr/bin", "users", Arc::new(Users)),
        ("/usr/bin", "passwd", Arc::new(Passwd)),
        ("/usr/bin", "[", Arc::new(Test)),
        ("/usr/sbin", "chown", Arc::new(Chown)),
    ];

    let mut bindings = BTreeMap::new();
    for (directory, name, command) in commands {
        let bin = ensure_directory(engine, actor, directory)?;
        let object = create_executable(engine, actor, bin, name)?;
        bindings.insert(object, command);
    }

    Ok(bindings)
}

/// Ensures a command directory (e.g. `/usr/bin`) exists under root.
fn ensure_directory(
    engine: &engine::Engine,
    actor: crate::unix::user::UserId,
    directory: &str,
) -> Result<ObjectId, OsError> {
    let root = engine.root();
    let bin_path: engine::VirtualPath = directory.parse().expect("valid path");
    if let Ok(object) = engine.lookup(Some(actor.actor_id()), &bin_path) {
        return Ok(object);
    }
    // Create the missing intermediate directories, then the leaf.
    let mut current = VirtualPath::root();
    for segment in bin_path.segments() {
        let name = Name::new(segment).expect("valid name");
        current = current.join(&name);
        match engine.lookup(Some(actor.actor_id()), &current) {
            Ok(_) => {}
            Err(_) => {
                engine.create_directory_with_options(
                    Some(actor.actor_id()),
                    current
                        .parent()
                        .and_then(|parent| engine.lookup(Some(actor.actor_id()), &parent).ok())
                        .unwrap_or(root),
                    name,
                    engine::CreateOptions {
                        owner: Some(actor.actor_id()),
                        authorization: crate::unix::attrs::UnixAttrs {
                            mode: FileMode::DIR_755,
                            gid: crate::unix::group::GroupId::ROOT,
                        }
                        .to_authorization(),
                    },
                )?;
            }
        }
    }
    Ok(engine.lookup(Some(actor.actor_id()), &current)?)
}

fn create_executable(
    engine: &engine::Engine,
    actor: crate::unix::user::UserId,
    bin: ObjectId,
    name: &str,
) -> Result<ObjectId, OsError> {
    crate::fs_util::create_executable(engine, actor.actor_id(), bin, name)
}
