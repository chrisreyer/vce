//! Login records (observable session history).
//!
//! Real systems append every login attempt to `/var/log/wtmp` (successes)
//! and `/var/log/btmp` (failures), and `who`/`last` are just readers of
//! those files. The same law holds here — the *files* are the only record,
//! written as plain text lines so a player can read them with the tools
//! they already have:
//!
//! ```text
//! <unix-nanos>\t<user>\t<terminal>\tOK|FAIL
//! ```
//!
//! (Real wtmp is a binary struct format; ours is text because inspectable
//! plain text serves every consumer without inventing a decoder. The
//! record shape is the fact, not the byte layout.)

use engine::Engine;

use crate::OsError;
use crate::fs_util;

/// The successful-login history.
pub const WTMP_FILE: &str = "/var/log/wtmp";

/// The failed-login history.
pub const BTMP_FILE: &str = "/var/log/btmp";

/// The terminal the login came from. The machine has one console; real
/// systems number theirs (`tty1`, `pts/0`) once sessions multiply.
pub const CONSOLE: &str = "console";

/// One recorded attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoginEntry {
    /// When the attempt happened.
    pub time: engine::Timestamp,
    /// The account named at the prompt.
    pub user: String,
    /// Whether it succeeded.
    pub success: bool,
}

/// Appends one attempt to the account's record file.
pub fn record(
    engine: &Engine,
    actor: Option<engine::ActorId>,
    user: &str,
    success: bool,
) -> Result<(), OsError> {
    let path = if success { WTMP_FILE } else { BTMP_FILE };
    let line = format!(
        "{}\t{user}\t{CONSOLE}\t{}\n",
        engine.time().as_nanos(),
        if success { "OK" } else { "FAIL" }
    );
    // Append to whatever is there; create the file on the first entry.
    let mut content = read_all(engine, actor, path);
    content.push_str(&line);
    fs_util::write_root_file(engine, actor, path, content.as_bytes())?;
    Ok(())
}

/// Every recorded successful attempt, oldest first.
pub fn entries(engine: &Engine, actor: Option<engine::ActorId>) -> Vec<LoginEntry> {
    parse(read_all(engine, actor, WTMP_FILE))
}

/// Every recorded failed attempt, oldest first.
pub fn failures(engine: &Engine, actor: Option<engine::ActorId>) -> Vec<LoginEntry> {
    parse(read_all(engine, actor, BTMP_FILE))
}

fn read_all(engine: &Engine, actor: Option<engine::ActorId>, path: &str) -> String {
    let Ok(path) = path.parse::<engine::VirtualPath>() else {
        return String::new();
    };
    let Ok(object) = engine.lookup(actor, &path) else {
        return String::new();
    };
    engine
        .read(actor, object)
        .ok()
        .flatten()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default()
}

fn parse(text: String) -> Vec<LoginEntry> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split('\t');
            let time = engine::Timestamp::from_nanos(fields.next()?.parse().ok()?);
            let user = fields.next()?.to_owned();
            let _terminal = fields.next()?;
            let success = fields.next()? == "OK";
            Some(LoginEntry {
                time,
                user,
                success,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use crate::HostIdentity;
    use crate::linux::Linux;
    use engine::Timestamp;

    fn linux() -> Linux {
        Linux::with_identity(
            &HostIdentity::new("demo", "demo-host"),
            Timestamp::from_nanos(20_000 * crate::unix::bootstrap::NANOS_PER_DAY),
        )
        .expect("boot")
    }

    #[test]
    fn attempts_are_recorded_to_their_files() {
        let linux = linux();
        let unix = linux.unix();
        unix.record_login_attempt("demo", false);
        unix.record_login_attempt("demo", true);

        assert_eq!(unix.login_entries().len(), 1);
        let success = &unix.login_entries()[0];
        assert_eq!(success.user, "demo");
        assert!(success.success);

        // The failure lives in btmp, readable like any file.
        let btmp = unix
            .engine()
            .lookup(
                Some(crate::unix::user::UserId::ROOT.actor_id()),
                &"/var/log/btmp".parse().unwrap(),
            )
            .expect("btmp exists");
        let content = unix
            .engine()
            .read(Some(crate::unix::user::UserId::ROOT.actor_id()), btmp)
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&content).contains("demo\tconsole\tFAIL"));
    }
}
