//! Firewall state, stored where the real tools keep it.
//!
//! On Linux, `ufw`'s entire world is two files: `/etc/ufw/ufw.conf`
//! (carrying `ENABLED=yes|no`) and `/etc/ufw/user.rules` (one
//! `### tuple ###` line per rule). There is no separate firewall object:
//! [`UfwState`] reads and writes those files through the Engine, so the
//! truth a player can inspect — `cat /etc/ufw/ufw.conf`, a hand-edited
//! rule — is the same truth `ufw status` reports.
//!
//! Windows models its profile state over a detached namespace
//! ([`NamespaceState`]); its faithful home is the registry, and that
//! conversion is pending.

use engine::{ActorId, Engine, ObjectId, VirtualPath};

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

/// The metadata extension key holding the enabled flag (`yes`/`no`).
pub const ENABLED_KEY: &str = "enabled";

/// The metadata extension key holding a rule's port.
pub const PORT_KEY: &str = "port";

/// The metadata extension key holding a rule's protocol (`tcp`, `udp`, ...).
pub const PROTOCOL_KEY: &str = "protocol";

/// The metadata extension key holding a rule's action (`allow` or `deny`).
pub const ACTION_KEY: &str = "action";

/// The metadata extension key holding a rule's direction (`in` or `out`).
pub const DIRECTION_KEY: &str = "direction";

/// Namespace-modeled firewall state, retained for Windows (`netsh`) until
/// its state moves to the registry, its faithful home.
pub struct NamespaceState<'a> {
    engine: &'a Engine,
    namespace: ObjectId,
}

impl<'a> NamespaceState<'a> {
    /// Creates a view over the firewall namespace.
    pub fn new(engine: &'a Engine, namespace: ObjectId) -> Self {
        Self { engine, namespace }
    }

    /// Returns `true` if the firewall is enabled.
    pub fn is_enabled(&self, actor: Option<ActorId>) -> Result<bool, OsError> {
        let metadata = self.engine.metadata(actor, self.namespace)?;
        Ok(metadata.extension(ENABLED_KEY).is_some_and(
            |value| matches!(value, engine::MetadataValue::String(text) if text == "yes"),
        ))
    }

    /// Enables or disables the firewall.
    pub fn set_enabled(&self, actor: Option<ActorId>, enabled: bool) -> Result<(), OsError> {
        let patch = engine::MetadataPatch {
            extensions: [(
                ENABLED_KEY.to_owned(),
                Some(engine::MetadataValue::String(
                    if enabled { "yes" } else { "no" }.to_owned(),
                )),
            )]
            .into(),
            ..engine::MetadataPatch::default()
        };
        self.engine.update_metadata(actor, self.namespace, &patch)?;
        Ok(())
    }

    /// All rules, in insertion order.
    pub fn rules(&self, actor: Option<ActorId>) -> Result<Vec<Rule>, OsError> {
        let mut rules = Vec::new();
        for (name, object) in self.engine.list(actor, self.namespace)? {
            let metadata = self.engine.metadata(actor, object)?;
            let number = |key: &str| {
                metadata.extension(key).and_then(|value| match value {
                    engine::MetadataValue::Unsigned(number) => Some(*number),
                    _ => None,
                })
            };
            let port = u16::try_from(number(PORT_KEY).unwrap_or(0)).unwrap_or(0);
            let text = |key: &str| {
                metadata
                    .extension(key)
                    .and_then(|value| match value {
                        engine::MetadataValue::String(text) => Some(text.clone()),
                        _ => None,
                    })
                    .unwrap_or_default()
            };
            rules.push(Rule {
                port,
                protocol: text(PROTOCOL_KEY),
                action: text(ACTION_KEY),
                name: name.as_str().to_owned(),
                direction: text(DIRECTION_KEY),
            });
        }
        Ok(rules)
    }

    /// Adds a rule. A named rule becomes an object with that name; an
    /// unnamed rule is numbered with the first free number, so deleting a
    /// middle rule does not collide with its successor.
    pub fn add_rule(&self, actor: Option<ActorId>, rule: &Rule) -> Result<(), OsError> {
        let name = if rule.name.is_empty() {
            let existing: Vec<u16> = self
                .engine
                .list(actor, self.namespace)?
                .iter()
                .filter_map(|(name, _)| name.as_str().parse::<u16>().ok())
                .collect();
            (1u16..)
                .find(|candidate| !existing.contains(candidate))
                .unwrap_or(u16::MAX)
                .to_string()
        } else {
            rule.name.clone()
        };
        let object =
            self.engine
                .create_directory(actor, self.namespace, engine::Name::new(&name)?)?;
        let mut extensions: std::collections::BTreeMap<String, Option<engine::MetadataValue>> = [
            (
                PORT_KEY.to_owned(),
                Some(engine::MetadataValue::Unsigned(u64::from(rule.port))),
            ),
            (
                PROTOCOL_KEY.to_owned(),
                Some(engine::MetadataValue::String(rule.protocol.clone())),
            ),
            (
                ACTION_KEY.to_owned(),
                Some(engine::MetadataValue::String(rule.action.clone())),
            ),
        ]
        .into_iter()
        .collect();
        if !rule.direction.is_empty() {
            extensions.insert(
                DIRECTION_KEY.to_owned(),
                Some(engine::MetadataValue::String(rule.direction.clone())),
            );
        }
        let patch = engine::MetadataPatch {
            extensions,
            ..engine::MetadataPatch::default()
        };
        self.engine.update_metadata(actor, object, &patch)?;
        Ok(())
    }

    /// Removes a rule by name; returns whether it existed.
    pub fn remove_named_rule(&self, actor: Option<ActorId>, name: &str) -> Result<bool, OsError> {
        for (entry, object) in self.engine.list(actor, self.namespace)? {
            if entry.as_str() == name {
                self.engine.delete(actor, object)?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Removes the rule matching a port and protocol, if any.
    pub fn remove_rule(
        &self,
        actor: Option<ActorId>,
        port: u16,
        protocol: &str,
    ) -> Result<bool, OsError> {
        for (_, object) in self.engine.list(actor, self.namespace)? {
            let metadata = self.engine.metadata(actor, object)?;
            let matches = metadata
                .extension(PORT_KEY)
                .is_some_and(|value| matches!(value, engine::MetadataValue::Unsigned(number) if *number == u64::from(port)))
                && metadata
                    .extension(PROTOCOL_KEY)
                    .is_some_and(|value| matches!(value, engine::MetadataValue::String(text) if text == protocol));
            if matches {
                self.engine.delete(actor, object)?;
                return Ok(true);
            }
        }
        Ok(false)
    }
}
