//! Windows firewall state, stored where a real IT professional looks for
//! it: the registry.
//!
//! `netsh advfirewall` is a thin view over the firewall policy registry
//! keys: `EnableFirewall` under the `StandardProfile` policy, and one key
//! per rule under `FirewallRules`, with the rule's port, protocol, action,
//! and direction as values. `reg query` shows exactly what `netsh show`
//! reports.
//!
//! The rule shape is the shared [`Rule`](crate::firewall::Rule) used by
//! both OS families.

use engine::ActorId;

use crate::OsError;
use crate::firewall::Rule;
use crate::windows::registry::RegistryState;

/// The registry path of the firewall profile policy.
pub const FIREWALL_POLICY_KEY: &str =
    "SYSTEM/CurrentControlSet/Services/SharedAccess/Parameters/FirewallPolicy/StandardProfile";

/// The registry path of the firewall rules.
pub const FIREWALL_RULES_KEY: &str =
    "SYSTEM/CurrentControlSet/Services/SharedAccess/Parameters/FirewallPolicy/FirewallRules";

/// The registry value holding whether the firewall is enabled.
pub const ENABLE_FIREWALL_VALUE: &str = "EnableFirewall";

/// A view over the Windows firewall policy in the registry.
pub struct FirewallState<'a> {
    registry: RegistryState<'a>,
}

impl<'a> FirewallState<'a> {
    /// Creates a view over an OS's registry.
    pub fn new(registry: RegistryState<'a>) -> Self {
        Self { registry }
    }

    /// The administrator actor the firewall policy belongs to.
    fn admin() -> ActorId {
        engine::ActorId::new(u64::from(crate::windows::ADMINISTRATOR_RID))
    }

    /// Returns `true` if the firewall is enabled.
    pub fn is_enabled(&self, actor: Option<ActorId>) -> Result<bool, OsError> {
        let admin = Some(Self::admin());
        let Some(key) = self.registry.key(admin, "HKLM", FIREWALL_POLICY_KEY)? else {
            return Ok(false);
        };
        Ok(self
            .registry
            .value(actor, key, ENABLE_FIREWALL_VALUE)
            .ok()
            .flatten()
            .is_some_and(|value| value.data.trim() == "1"))
    }

    /// Enables or disables the firewall.
    pub fn set_enabled(&self, _actor: Option<ActorId>, enabled: bool) -> Result<(), OsError> {
        let admin = Some(Self::admin());
        self.registry.set_value(
            admin,
            "HKLM",
            FIREWALL_POLICY_KEY,
            ENABLE_FIREWALL_VALUE,
            "REG_DWORD",
            if enabled { "1" } else { "0" },
        )?;
        Ok(())
    }

    /// All rules, in insertion order.
    pub fn rules(&self, actor: Option<ActorId>) -> Result<Vec<Rule>, OsError> {
        let admin = Some(Self::admin());
        let Some(rules_key) = self.registry.key(admin, "HKLM", FIREWALL_RULES_KEY)? else {
            return Ok(Vec::new());
        };
        let mut rules = Vec::new();
        for name in self.registry.subkeys(admin, rules_key)? {
            let path = format!("{FIREWALL_RULES_KEY}/{name}");
            let Some(object) = self.registry.key(admin, "HKLM", &path)? else {
                continue;
            };
            let text = |key: &str| {
                self.registry
                    .value(actor, object, key)
                    .ok()
                    .flatten()
                    .map(|value| value.data)
                    .unwrap_or_default()
            };
            let port = text("Port").trim().parse::<u16>().unwrap_or(0);
            rules.push(Rule {
                port,
                protocol: text("Protocol"),
                action: text("Action"),
                name,
                direction: text("Direction"),
            });
        }
        Ok(rules)
    }

    /// Adds a rule. A named rule becomes a key with that name; an unnamed
    /// rule is numbered with the first free number, so deleting a middle
    /// rule does not collide with its successor.
    pub fn add_rule(&self, actor: Option<ActorId>, rule: &Rule) -> Result<(), OsError> {
        let admin = Some(Self::admin());
        let name = if rule.name.is_empty() {
            let existing: Vec<u16> = self
                .rules(actor)?
                .iter()
                .filter_map(|rule| rule.name.parse::<u16>().ok())
                .collect();
            (1u16..)
                .find(|candidate| !existing.contains(candidate))
                .unwrap_or(u16::MAX)
                .to_string()
        } else {
            rule.name.clone()
        };
        let path = format!("{FIREWALL_RULES_KEY}/{name}");
        self.registry.set_value(
            admin,
            "HKLM",
            &path,
            "Port",
            "REG_DWORD",
            &rule.port.to_string(),
        )?;
        self.registry
            .set_value(admin, "HKLM", &path, "Protocol", "REG_SZ", &rule.protocol)?;
        self.registry
            .set_value(admin, "HKLM", &path, "Action", "REG_SZ", &rule.action)?;
        if !rule.direction.is_empty() {
            self.registry.set_value(
                admin,
                "HKLM",
                &path,
                "Direction",
                "REG_SZ",
                &rule.direction,
            )?;
        }
        Ok(())
    }

    /// Removes a rule by name; returns whether it existed.
    pub fn remove_named_rule(&self, _actor: Option<ActorId>, name: &str) -> Result<bool, OsError> {
        let admin = Some(Self::admin());
        let Some(rules_key) = self.registry.key(admin, "HKLM", FIREWALL_RULES_KEY)? else {
            return Ok(false);
        };
        for subkey in self.registry.subkeys(admin, rules_key)? {
            if subkey == name {
                let path = format!("{FIREWALL_RULES_KEY}/{subkey}");
                if self.registry.key(admin, "HKLM", &path)?.is_some() {
                    self.registry.delete_key(admin, "HKLM", &path)?;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Removes the rule matching a port and protocol, if any.
    pub fn remove_rule(
        &self,
        _actor: Option<ActorId>,
        port: u16,
        protocol: &str,
    ) -> Result<bool, OsError> {
        let admin = Some(Self::admin());
        let Some(rules_key) = self.registry.key(admin, "HKLM", FIREWALL_RULES_KEY)? else {
            return Ok(false);
        };
        for subkey in self.registry.subkeys(admin, rules_key)? {
            let path = format!("{FIREWALL_RULES_KEY}/{subkey}");
            let Some(object) = self.registry.key(admin, "HKLM", &path)? else {
                continue;
            };
            let matches = self
                .registry
                .value(Some(Self::admin()), object, "Port")
                .ok()
                .flatten()
                .and_then(|value| value.data.trim().parse::<u16>().ok())
                .is_some_and(|candidate| candidate == port)
                && self
                    .registry
                    .value(Some(Self::admin()), object, "Protocol")
                    .ok()
                    .flatten()
                    .is_some_and(|value| value.data == protocol);
            if matches {
                self.registry.delete_key(admin, "HKLM", &path)?;
                return Ok(true);
            }
        }
        Ok(false)
    }
}
