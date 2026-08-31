//! Firewall state, stored where the real tools keep it.
//!
//! On Linux, `ufw`'s user-visible policy lives in `/etc/ufw/ufw.conf` and
//! the generated IPv4/IPv6 restore files (`user.rules`, `user6.rules`).
//! There is no separate firewall object:
//! [`UfwState`] reads and writes those files through the Engine, so the
//! truth a player can inspect — `cat /etc/ufw/ufw.conf`, a hand-edited
//! rule — is the same truth `ufw status` reports.
//!
//! Windows models its firewall policy in the registry
//! ([`crate::windows::firewall_state::FirewallState`]): its faithful home
//! is the registry files of the main tree, where a real machine keeps it.

use engine::{ActorId, Engine, VirtualPath};

use crate::OsError;

/// The ufw configuration file carrying the enabled flag.
pub const UFW_CONF: &str = "/etc/ufw/ufw.conf";

/// The ufw rules file.
pub const UFW_USER_RULES: &str = "/etc/ufw/user.rules";

/// The ufw IPv6 rules file.
pub const UFW_USER6_RULES: &str = "/etc/ufw/user6.rules";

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
    fn tuple_line(&self, ipv6: bool) -> String {
        let direction = if self.direction.is_empty() {
            "in"
        } else {
            &self.direction
        };
        let address = if ipv6 { "::/0" } else { "0.0.0.0/0" };
        format!(
            "### tuple ### {} {} {} {address} any {address} {direction}\n",
            self.action.to_ascii_lowercase(),
            self.protocol,
            self.port,
        )
    }

    /// Renders the iptables-restore rule generated from this tuple.
    fn restore_lines(&self, ipv6: bool) -> String {
        let prefix = if ipv6 { "ufw6" } else { "ufw" };
        let chain = match self.direction.as_str() {
            "out" => "output",
            "fwd" | "forward" => "forward",
            _ => "input",
        };
        let target = match self.action.to_ascii_lowercase().as_str() {
            "allow" => "ACCEPT",
            "deny" => "DROP",
            "reject" => "REJECT",
            _ => "DROP",
        };
        let protocol = self.protocol.as_str();
        let protocols: &[&str] = if protocol.eq_ignore_ascii_case("any") {
            &["tcp", "udp"]
        } else {
            std::slice::from_ref(&protocol)
        };
        protocols
            .iter()
            .map(|protocol| {
                format!(
                    "-A {prefix}-user-{chain} -p {protocol} --dport {} -j {target}\n",
                    self.port
                )
            })
            .collect()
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
            action: fields[3].to_ascii_lowercase(),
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

    /// Adds a rule and regenerates both restore files. `ufw` rules are
    /// unnamed; a name on the incoming rule is not written.
    pub fn add_rule(&self, actor: Option<ActorId>, rule: &Rule) -> Result<(), OsError> {
        let mut rules = self.rules(actor)?;
        let mut rule = rule.clone();
        rule.action.make_ascii_lowercase();
        rules.push(rule);
        write_rules(self.engine, actor, &rules)
    }

    /// Removes the rule matching a port and protocol, if any.
    pub fn remove_rule(
        &self,
        actor: Option<ActorId>,
        port: u16,
        protocol: &str,
    ) -> Result<bool, OsError> {
        let mut rules = self.rules(actor)?;
        let original_len = rules.len();
        rules.retain(|rule| !(rule.port == port && rule.protocol.eq_ignore_ascii_case(protocol)));
        let removed = rules.len() != original_len;
        if removed {
            write_rules(self.engine, actor, &rules)?;
        }
        Ok(removed)
    }
}

/// Regenerates the IPv4 and IPv6 user-rule files from their tuple records.
fn write_rules(engine: &Engine, actor: Option<ActorId>, rules: &[Rule]) -> Result<(), OsError> {
    write_text(engine, actor, UFW_USER_RULES, &render_rules(rules, false))?;
    write_text(engine, actor, UFW_USER6_RULES, &render_rules(rules, true))
}

/// Renders the iptables-restore file shape generated by UFW.
fn render_rules(rules: &[Rule], ipv6: bool) -> String {
    let prefix = if ipv6 { "ufw6" } else { "ufw" };
    let mut output = format!(
        "*filter\n\
:{prefix}-user-input - [0:0]\n\
:{prefix}-user-output - [0:0]\n\
:{prefix}-user-forward - [0:0]\n\
:{prefix}-before-logging-input - [0:0]\n\
:{prefix}-before-logging-output - [0:0]\n\
:{prefix}-before-logging-forward - [0:0]\n\
:{prefix}-user-logging-input - [0:0]\n\
:{prefix}-user-logging-output - [0:0]\n\
:{prefix}-user-logging-forward - [0:0]\n\
:{prefix}-after-logging-input - [0:0]\n\
:{prefix}-after-logging-output - [0:0]\n\
:{prefix}-after-logging-forward - [0:0]\n\
:{prefix}-logging-deny - [0:0]\n\
:{prefix}-logging-allow - [0:0]\n\
:{prefix}-user-limit - [0:0]\n\
:{prefix}-user-limit-accept - [0:0]\n\
### RULES ###\n"
    );
    for rule in rules {
        output.push('\n');
        output.push_str(&rule.tuple_line(ipv6));
        output.push_str(&rule.restore_lines(ipv6));
    }
    output.push_str(&format!(
        "\n### END RULES ###\n\n\
### LOGGING ###\n\
-A {prefix}-after-logging-input -j LOG --log-prefix \"[UFW BLOCK] \" -m limit --limit 3/min --limit-burst 10\n\
-A {prefix}-after-logging-forward -j LOG --log-prefix \"[UFW BLOCK] \" -m limit --limit 3/min --limit-burst 10\n\
-A {prefix}-logging-deny -m conntrack --ctstate INVALID -j RETURN -m limit --limit 3/min --limit-burst 10\n\
-A {prefix}-logging-deny -j LOG --log-prefix \"[UFW BLOCK] \" -m limit --limit 3/min --limit-burst 10\n\
-A {prefix}-logging-allow -j LOG --log-prefix \"[UFW ALLOW] \" -m limit --limit 3/min --limit-burst 10\n\
### END LOGGING ###\n\n\
### RATE LIMITING ###\n\
-A {prefix}-user-limit -m limit --limit 3/minute -j LOG --log-prefix \"[UFW LIMIT BLOCK] \"\n\
-A {prefix}-user-limit -j REJECT\n\
-A {prefix}-user-limit-accept -j ACCEPT\n\
### END RATE LIMITING ###\n\
COMMIT\n"
    ));
    output
}
