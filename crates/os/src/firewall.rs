//! Firewall state, stored where the real tools keep it.
//!
//! On Linux, `ufw`'s entire world is two files: `/etc/ufw/ufw.conf`
//! (carrying `ENABLED=yes|no`) and `/etc/ufw/user.rules` (one
//! `### tuple ###` line per rule). There is no separate firewall object:
//! [`UfwState`] reads and writes those files through the Engine, so the
//! truth a player can inspect — `cat /etc/ufw/ufw.conf`, a hand-edited
//! rule — is the same truth `ufw status` reports.
//!
//! Windows models its firewall policy in the registry
//! ([`crate::windows::firewall_state::FirewallState`]).
//! ([`NamespaceState`]); its faithful home is the registry, and that
//! conversion is pending.

use engine::{ActorId, Engine, VirtualPath};

use crate::OsError;

/// The ufw configuration file carrying the enabled flag.
pub const UFW_CONF: &str = "/etc/ufw/ufw.conf";

/// The ufw rules file.
pub const UFW_USER_RULES: &str = "/etc/ufw/user.rules";

/// A firewall rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// The port the rule applies to.
    pub port: u16,
    /// The protocol (`tcp`, `udp`, or `any`).
    pub protocol: String,
    /// The action (`allow` or `deny`).
    pub action: String,
    /// The rule's name (empty for numbered rules such as `ufw`'s).
    pub name: String,
    /// The direction (`in` or `out`), for tools that model it.
    pub direction: String,
}

impl Rule {
    /// Renders the rule as one ufw tuple line, the form real `ufw` writes
    /// into `user.rules`.
    fn tuple_line(&self) -> String {
        let direction = if self.direction.is_empty() {
            "in"
        } else {
            &self.direction
        };
        format!(
            "### tuple ### {} {} {} 0.0.0.0/0 any 0.0.0.0/0 {}\n",
            self.action, self.protocol, self.port, direction
        )
    }

    /// Parses one `### tuple ###` line:
    /// `### tuple ### <action> <protocol> <port> <dst-ip> <src-port> <src-ip> <direction>`.
    /// Returns `None` for anything else.
    fn parse_tuple(line: &str) -> Option<Rule> {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 || fields[..2] != ["###", "tuple"] || fields[2] != "###" {
            return None;
        }
        let port = fields[5].parse::<u16>().ok()?;
        Some(Rule {
            action: fields[3].to_owned(),
            protocol: fields[4].to_owned(),
            port,
            name: String::new(),
            direction: (*fields.last().expect("length checked above")).to_owned(),
        })
    }
}

/// Reads a virtual text file; a missing file reads as empty.
fn read_text(engine: &Engine, actor: Option<ActorId>, path: &str) -> Result<String, OsError> {
    let path: VirtualPath = path.parse()?;
    let Ok(object) = engine.lookup(actor, &path) else {
        return Ok(String::new());
    };
    let bytes = engine.read(actor, object)?.unwrap_or_default();
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Writes a ufw state file through the shared system-file writer.
fn write_text(
    engine: &Engine,
    actor: Option<ActorId>,
    path: &str,
    text: &str,
) -> Result<(), OsError> {
    crate::fs_util::write_root_file(engine, actor, path, text.as_bytes())?;
    Ok(())
}

/// The ufw firewall state, backed by its real configuration files.
pub struct UfwState<'a> {
    engine: &'a Engine,
}

impl<'a> UfwState<'a> {
    /// Creates a view over the ufw files on this OS.
    pub fn new(engine: &'a Engine) -> Self {
        Self { engine }
    }

    /// Returns `true` if the firewall is enabled (`ENABLED=yes`).
    pub fn is_enabled(&self, actor: Option<ActorId>) -> Result<bool, OsError> {
        Ok(read_text(self.engine, actor, UFW_CONF)?
            .lines()
            .any(|line| {
                let line = line.trim();
                line == "ENABLED=yes"
            }))
    }

    /// Enables or disables the firewall by rewriting `ENABLED=` in the
    /// configuration file.
    pub fn set_enabled(&self, actor: Option<ActorId>, enabled: bool) -> Result<(), OsError> {
        let text = read_text(self.engine, actor, UFW_CONF)?;
        let wanted = if enabled { "ENABLED=yes" } else { "ENABLED=no" };
        let mut replaced = false;
        let mut lines: Vec<String> = Vec::new();
        for line in text.lines() {
            if line.trim_start().starts_with("ENABLED=") {
                lines.push(wanted.to_owned());
                replaced = true;
            } else {
                lines.push(line.to_owned());
            }
        }
        if !replaced {
            while matches!(lines.last().map(String::as_str), Some("")) {
                lines.pop();
            }
            lines.push(String::new());
            lines.push(wanted.to_owned());
        }
        let mut out = lines.join("\n");
        out.push('\n');
        write_text(self.engine, actor, UFW_CONF, &out)
    }

    /// All rules, in file order.
    pub fn rules(&self, actor: Option<ActorId>) -> Result<Vec<Rule>, OsError> {
        Ok(read_text(self.engine, actor, UFW_USER_RULES)?
            .lines()
            .filter_map(Rule::parse_tuple)
            .collect())
    }

    /// Appends a rule as a tuple line. `ufw` rules are unnamed; a name on
    /// the incoming rule is preserved only in memory and never written.
    pub fn add_rule(&self, actor: Option<ActorId>, rule: &Rule) -> Result<(), OsError> {
        let mut text = read_text(self.engine, actor, UFW_USER_RULES)?;
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&rule.tuple_line());
        write_text(self.engine, actor, UFW_USER_RULES, &text)
    }

    /// Removes the rule matching a port and protocol, if any.
    pub fn remove_rule(
        &self,
        actor: Option<ActorId>,
        port: u16,
        protocol: &str,
    ) -> Result<bool, OsError> {
        let text = read_text(self.engine, actor, UFW_USER_RULES)?;
        let mut removed = false;
        let kept: Vec<&str> = text
            .lines()
            .filter(|line| match Rule::parse_tuple(line) {
                Some(rule) => {
                    let matches = rule.port == port && rule.protocol.eq_ignore_ascii_case(protocol);
                    removed |= matches;
                    !matches
                }
                None => true,
            })
            .collect();
        if removed {
            let mut out = kept.join("\n");
            if !out.is_empty() {
                out.push('\n');
            }
            write_text(self.engine, actor, UFW_USER_RULES, &out)?;
        }
        Ok(removed)
    }
}
