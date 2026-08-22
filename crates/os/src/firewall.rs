//! Virtual firewall state (spec §41).
//!
//! Firewall state is OS-layer state modeled via Engine detached namespace
//! objects: the namespace itself carries the enabled flag as a metadata
//! extension, and each rule is a numbered child object. `ufw` reads and
//! modifies this state.

use engine::{ActorId, Engine, MetadataPatch, MetadataValue, Name, ObjectId};

use crate::OsError;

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

/// A view over the OS's virtual firewall state.
///
/// The state lives in Engine objects: the enabled flag on the namespace
/// itself, rules as numbered children carrying their attributes.
pub struct FirewallState<'a> {
    engine: &'a Engine,
    namespace: ObjectId,
}

impl<'a> FirewallState<'a> {
    /// Creates a view over the firewall namespace.
    pub fn new(engine: &'a Engine, namespace: ObjectId) -> Self {
        Self { engine, namespace }
    }

    /// Returns `true` if the firewall is enabled.
    pub fn is_enabled(&self, actor: Option<ActorId>) -> Result<bool, OsError> {
        let metadata = self.engine.metadata(actor, self.namespace)?;
        Ok(metadata
            .extension(ENABLED_KEY)
            .is_some_and(|value| matches!(value, MetadataValue::String(text) if text == "yes")))
    }

    /// Enables or disables the firewall.
    pub fn set_enabled(&self, actor: Option<ActorId>, enabled: bool) -> Result<(), OsError> {
        let patch = MetadataPatch {
            extensions: [(
                ENABLED_KEY.to_owned(),
                Some(MetadataValue::String(
                    if enabled { "yes" } else { "no" }.to_owned(),
                )),
            )]
            .into(),
            ..MetadataPatch::default()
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
                    MetadataValue::Unsigned(number) => Some(*number),
                    _ => None,
                })
            };
            let port = u16::try_from(number(PORT_KEY).unwrap_or(0)).unwrap_or(0);
            let text = |key: &str| {
                metadata
                    .extension(key)
                    .and_then(|value| match value {
                        MetadataValue::String(text) => Some(text.clone()),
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

    /// Adds a rule. A named rule becomes an object with that name (tools like
    /// `netsh` require names); an unnamed rule is numbered like `ufw`'s.
    pub fn add_rule(&self, actor: Option<ActorId>, rule: &Rule) -> Result<(), OsError> {
        let name = if rule.name.is_empty() {
            (self.engine.list(actor, self.namespace)?.len() + 1).to_string()
        } else {
            rule.name.clone()
        };
        let object = self
            .engine
            .create_directory(actor, self.namespace, Name::new(&name)?)?;
        let mut extensions = [
            (
                PORT_KEY.to_owned(),
                Some(MetadataValue::Unsigned(u64::from(rule.port))),
            ),
            (
                PROTOCOL_KEY.to_owned(),
                Some(MetadataValue::String(rule.protocol.clone())),
            ),
            (
                ACTION_KEY.to_owned(),
                Some(MetadataValue::String(rule.action.clone())),
            ),
        ]
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>();
        if !rule.direction.is_empty() {
            extensions.insert(
                DIRECTION_KEY.to_owned(),
                Some(MetadataValue::String(rule.direction.clone())),
            );
        }
        let patch = MetadataPatch {
            extensions,
            ..MetadataPatch::default()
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
                .is_some_and(|value| matches!(value, MetadataValue::Unsigned(number) if *number == u64::from(port)))
                && metadata
                    .extension(PROTOCOL_KEY)
                    .is_some_and(|value| matches!(value, MetadataValue::String(text) if text == protocol));
            if matches {
                self.engine.delete(actor, object)?;
                return Ok(true);
            }
        }
        Ok(false)
    }
}
