//! CyberRange: the security-training game built on VCE (cyber_range_spec.md).
//!
//! The game is an external application over VCE: it generates a scenario
//! from a seed, boots a clean OS, seeds real vulnerabilities, runs the real
//! VCE session, and scores the machine by reading its authoritative state.
//! The machine never knows it is in a game.

pub mod card;
pub mod checks;
pub mod image;
pub mod launcher;
pub mod scenario;
pub mod scoring;

pub use scenario::{Company, Scenario, Tier};
