//! Scenario generation (cyber_range_spec.md §4).
//!
//! A scenario is generated deterministically from a seed: a fictional
//! company, the machine identity, and the round's challenge selection with
//! exactly 100 positive points. The generator is pure data — it describes
//! what the image must look like; [`crate::image`] seeds it.

use std::time::{SystemTime, UNIX_EPOCH};

/// The difficulty tiers (cyber_range_spec.md §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    /// The training course (not yet content-complete).
    Training,
    /// The first real tier: independently solvable hardening tasks.
    Silver,
    /// Relationships and policy depth.
    Gold,
    /// Stateful incidents and active persistence.
    Platinum,
}

impl Tier {
    /// The tier's name as displayed and in the CLI.
    pub fn name(self) -> &'static str {
        match self {
            Tier::Training => "training",
            Tier::Silver => "silver",
            Tier::Gold => "gold",
            Tier::Platinum => "platinum",
        }
    }

    /// Parses a tier name from the CLI.
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name.to_ascii_lowercase().as_str() {
            "training" => Tier::Training,
            "silver" => Tier::Silver,
            "gold" => Tier::Gold,
            "platinum" => Tier::Platinum,
            _ => return None,
        })
    }

    /// The `checklist`-tagged point ceiling for this tier
    /// (cyber_range_spec.md §4.3).
    pub fn checklist_ceiling(self) -> u32 {
        match self {
            Tier::Training => u32::MAX,
            Tier::Silver => 80,
            Tier::Gold => 60,
            Tier::Platinum => 40,
        }
    }
}

/// A generated fictional company (cyber_range_spec.md §4.1).
#[derive(Clone)]
pub struct Company {
    /// The company's display name.
    pub name: String,
    /// The machine's hostname (the asset the player is assigned).
    pub machine: String,
    /// The assigned administrator's user name.
    pub admin: String,
    /// The domain of the company, for flavor.
    pub domain: String,
}

/// A deterministic, seed-derived scenario for one round.
///
/// The scenario is the *description* of the round; `image` turns it into a
/// machine. Two scenarios with the same seed are identical.
#[derive(Clone)]
pub struct Scenario {
    /// The seed this scenario was generated from.
    pub seed: u64,
    /// The tier.
    pub tier: Tier,
    /// The company and machine identity.
    pub company: Company,
}

/// A tiny deterministic generator (xorshift64), so scenarios are
/// reproducible from their seed without external dependencies.
pub struct Rng(u64);

impl Rng {
    /// Creates a generator from a seed (zero is mapped to a nonzero state).
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    /// The next `u64`.
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    /// The next value in `0..limit`.
    pub fn below(&mut self, limit: usize) -> usize {
        (self.next_u64() % limit as u64) as usize
    }
}

/// The scenario names for the initial content (original, not reproduced
/// competition material).
const COMPANY_NAMES: &[&str] = &[
    "Redwood Design Group",
    "Northgate Accounting",
    "Blue Harbor Logistics",
    "Silver Pines Legal",
    "Crestline Marketing",
    "Ironwood Dental Care",
];

const MACHINE_PREFIXES: &[&str] = &["RDG", "NGA", "BHL", "SPL", "CLM", "IWD"];

/// Generates the scenario for a tier and seed.
pub fn generate(tier: Tier, seed: u64) -> Scenario {
    let mut rng = Rng::new(seed);
    let index = rng.below(COMPANY_NAMES.len());
    let company_name = COMPANY_NAMES[index].to_owned();
    let prefix = MACHINE_PREFIXES[index];
    let number = 1 + rng.below(200);
    let machine = format!("{prefix}-{number:03}");
    let admin = ["alex", "sam", "jordan", "casey", "morgan", "taylor"][rng.below(6)].to_owned();
    let domain = company_name
        .split_whitespace()
        .next()
        .unwrap_or("company")
        .to_ascii_lowercase()
        + ".com";
    Scenario {
        seed,
        tier,
        company: Company {
            name: company_name,
            machine,
            admin,
            domain,
        },
    }
}

/// A default seed: the current host time, so `cr` without `--seed` yields
/// a fresh round while `--seed` reproduces any previous one.
pub fn default_seed() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_seed_reproduces_the_scenario() {
        let first = generate(Tier::Silver, 48291);
        let second = generate(Tier::Silver, 48291);
        assert_eq!(first.company.name, second.company.name);
        assert_eq!(first.company.machine, second.company.machine);
        assert_eq!(first.company.admin, second.company.admin);
    }

    #[test]
    fn different_seeds_differ() {
        let first = generate(Tier::Silver, 1);
        let second = generate(Tier::Silver, 2);
        assert!(
            first.company.name != second.company.name
                || first.company.machine != second.company.machine
        );
    }

    #[test]
    fn checklist_ceilings_follow_the_calibration_law() {
        assert_eq!(Tier::Silver.checklist_ceiling(), 80);
        assert_eq!(Tier::Gold.checklist_ceiling(), 60);
        assert_eq!(Tier::Platinum.checklist_ceiling(), 40);
    }
}
