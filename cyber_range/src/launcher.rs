//! The launcher (cyber_range_spec.md §2, §13): scenario → image → session.
//!
//! Boots the seeded image, authenticates the assigned administrator,
//! attaches the scoring engine, and runs the real VCE session — the same
//! machine the `vce` binary runs, with the game's seeding and observation
//! around it. Interactive terminals get the full virtual terminal; piped
//! stdin runs in line mode (usable by scripts and tests).

use std::sync::Arc;

use shell::bash::Bash;

use crate::image;
use crate::scenario::Scenario;
use crate::scoring::ScoringEngine;

/// Runs one round: boots the image, authenticates, and drives the session
/// to completion. Returns the final displayed score.
pub fn run(scenario: &Scenario, line_mode: bool) -> i32 {
    let linux = match image::build(scenario) {
        Ok(linux) => linux,
        Err(error) => {
            eprintln!("boot failed: {error}");
            return 1;
        }
    };

    // Authenticate the assigned administrator (password equals the user
    // name, the default account convention).
    let credentials = match vce::login(linux.unix(), &scenario.company.admin) {
        Ok(credentials) => credentials,
        Err(error) => {
            eprintln!("login failed: {error}");
            return 1;
        }
    };

    let mut shell: Box<dyn shell::Shell> = match Bash::new(linux.unix(), credentials) {
        Ok(shell) => Box::new(shell),
        Err(error) => {
            eprintln!("shell failed: {error}");
            return 1;
        }
    };

    // The scoring engine observes the machine's event stream and keeps the
    // card on the Desktop live.
    let scoring = ScoringEngine::new(Arc::clone(&linux), Arc::new(scenario.clone()));
    scoring.attach();
    scoring.refresh();

    let status = if line_mode {
        let mut stdin = std::io::stdin();
        vce::repl::run_line_mode(&mut *shell, &mut stdin)
    } else {
        let mut session = vce::repl::InteractiveSession::new(shell);
        session.run()
    };

    let final_score = scoring.score();
    eprintln!(
        "\n[CyberRange] final score: {}/100 ({} positive, {} penalty)",
        final_score.displayed,
        final_score.positive,
        final_score
            .penalties
            .iter()
            .filter(|penalty| penalty.active)
            .count()
    );
    status
}
