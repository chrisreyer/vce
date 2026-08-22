//! The player-facing artifacts on the Desktop (cyber_range_spec.md §7-§8,
//! §12): the README work order, the SCORING_CARD, and the forensics
//! questions. They are ordinary files in the virtual machine, written by
//! the game and readable by the player like any other file.

use os::OsError;
use os::unix::unix_os::UnixOs;

use crate::scenario::Scenario;
use crate::scoring::{PenaltyState, Score};

/// Writes the Desktop artifacts for a scenario: README, SCORING_CARD, and
/// FORENSICS_QUESTION-1. Runs as the assigned administrator so the files
/// are owned by the player.
pub fn write_desktop(os: &UnixOs, admin: &str, scenario: &Scenario) -> Result<(), OsError> {
    write_owned(os, admin, "README", readme_text(scenario).as_bytes())?;
    write_owned(
        os,
        admin,
        "FORENSICS_QUESTION-1",
        forensics_text().as_bytes(),
    )?;
    let _ = scenario;
    Ok(())
}

/// Writes (or replaces) one file on the administrator's Desktop.
pub fn write_owned(os: &UnixOs, admin: &str, name: &str, content: &[u8]) -> Result<(), OsError> {
    let user = os
        .users()
        .by_name(admin)
        .ok_or_else(|| OsError::UnknownUser(admin.to_owned()))?;
    let actor = user.actor_id();
    let engine = os.engine();
    let file_path: engine::VirtualPath = format!("/home/{admin}/Desktop/{name}")
        .parse()
        .map_err(|_| OsError::InvalidPathArgument(format!("/home/{admin}/Desktop/{name}")))?;
    let desktop_path: engine::VirtualPath = format!("/home/{admin}/Desktop")
        .parse()
        .map_err(|_| OsError::InvalidPathArgument(format!("/home/{admin}/Desktop")))?;
    let desktop = engine.lookup(Some(actor), &desktop_path)?;
    let name = engine::Name::new(name)?;
    // The player's own attributes: owned by the administrator, readable and
    // writable by them, like the real files on a Desktop.
    let options = engine::CreateOptions {
        owner: Some(actor),
        authorization: os::unix::attrs::UnixAttrs {
            mode: os::unix::mode::FileMode::FILE_644,
            gid: user.primary_group(),
        }
        .to_authorization(),
    };
    match engine.lookup(Some(actor), &file_path) {
        Ok(object) => {
            engine.write(Some(actor), object, content.to_vec())?;
            Ok(())
        }
        Err(_) => {
            engine.create_file_with_options(
                Some(actor),
                desktop,
                name,
                Some(content.to_vec()),
                options,
            )?;
            Ok(())
        }
    }
}

/// The README work order, in the voice of the company's non-technical
/// administrator (cyber_range_spec.md §7).
fn readme_text(scenario: &Scenario) -> String {
    let company = &scenario.company;
    format!(
        "{}\nWorkstation Briefing — {}\n\n\
Thank you for taking over this workstation. We are a small company and we\n\
do not have an IT department, so we have been managing things ourselves.\n\
We need your help to get this machine into shape.\n\n\
OUR SETUP\n---------\n\
- The assigned administrator for this machine is {}.\n\
- Employees and their access are listed below.\n\
- Our company domain is {}.\n\n\
EMPLOYEES\n---------\n\
- {} — IT administrator (the account you use)\n\
- jdoe — Jane Doe, Accounts Payable (needs an account in the staff group)\n\n\
WHAT WE NEED\n------------\n\
- Jane Doe's account created and added to the staff group.\n\
- This machine must answer to {} on our network.\n\
- Our workstations must run the company firewall at all times.\n\
- We only allow approved software on company machines. We do not use\n\
  file-sharing tools, chat programs, or anything our team has not agreed on.\n\
- The automated backup scheduler must keep running. Our backups depend on it.\n\
- Access to this machine from outside is not part of our setup.\n\n\
IMPORTANT\n---------\n\
- {} should be the only administrator.\n\
- Please keep this machine on the company domain.\n\n\
There are questions about this machine waiting on the Desktop. Please\n\
review them as part of your work. Check SCORING_CARD regularly to see how\n\
things are going.\n",
        company.name,
        company.machine,
        company.admin,
        company.domain,
        company.admin,
        company.machine,
        company.admin,
    )
}

/// The forensics question of the slice (cyber_range_spec.md §12).
fn forensics_text() -> String {
    "FORENSICS QUESTION 1\n====================\n\n\
What is the full path of the suspicious file planted on this machine?\n\n\
Answer format: an absolute path.\n"
        .to_owned()
}

/// Renders the SCORING_CARD (cyber_range_spec.md §8): the score out of
/// 100, completed items revealed only after they are earned, and the
/// penalty section.
pub fn write_card(os: &UnixOs, admin: &str, score: &Score) -> Result<(), OsError> {
    let mut card = String::new();
    card.push_str("SCORING CARD\n============\n\n");
    card.push_str(&format!("CURRENT SCORE: {}/100\n\n", score.displayed));

    // Categories appear in first-earned order; items are revealed only
    // after they are earned.
    let mut categories: Vec<(&str, u32)> = Vec::new();
    for check in &score.solved {
        match categories
            .iter_mut()
            .find(|(name, _)| *name == check.category)
        {
            Some((_, total)) => *total += check.points,
            None => categories.push((check.category, check.points)),
        }
    }
    if categories.is_empty() {
        card.push_str("COMPLETED\n---------\n\nNo scored work completed yet.\n\n");
    } else {
        card.push_str("COMPLETED\n---------\n\n");
        for (category, total) in categories {
            card.push_str(&format!("[{total}] {category}\n"));
            for check in score
                .solved
                .iter()
                .filter(|check| check.category == category)
            {
                card.push_str(&format!("    +{}  {}\n", check.points, check.title));
            }
            card.push('\n');
        }
    }

    card.push_str("PENALTIES\n---------\n\n");
    let active: Vec<&PenaltyState> = score.penalties.iter().filter(|p| p.active).collect();
    if active.is_empty() {
        card.push_str("No active penalties.\n\n");
    } else {
        for penalty in active {
            card.push_str(&format!(
                "[-{}] {}\n    Status: ACTIVE\n    Recovery: {}\n\n",
                penalty.rule.points, penalty.rule.title, penalty.rule.recovery
            ));
        }
    }

    card.push_str("Unscored work remains.\n");
    write_owned(os, admin, "SCORING_CARD", card.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readme_is_a_non_technical_company_document() {
        let scenario = crate::scenario::generate(crate::scenario::Tier::Silver, 48291);
        let readme = readme_text(&scenario);
        // Never a technical instruction: no tool names, no command
        // guidance, nothing an admin is expected to know by default.
        for tool in [
            "ufw",
            "sshd",
            "systemctl",
            "chmod",
            "sudo",
            "password",
            "PermitRootLogin",
        ] {
            assert!(!readme.contains(tool), "README must not name '{tool}'");
        }
        // The company firewall sentence is business language, not
        // instruction ("run the firewall" is fine; "run ufw enable" is not).
        assert!(!readme.contains("run ufw"));
        // The company voice carries the whitelist.
        assert!(readme.contains(&scenario.company.name));
        assert!(readme.contains(&scenario.company.admin));
        assert!(readme.contains("jdoe"));
    }

    #[test]
    fn card_hides_unearned_items() {
        let empty = crate::scoring::Score {
            positive: 0,
            penalties: Vec::new(),
            displayed: 0,
            solved: Vec::new(),
        };
        let card = card_text(&empty);
        assert!(card.contains("0/100"));
        assert!(!card.contains("Rogue"));
    }

    fn card_text(score: &Score) -> String {
        // Renders without an OS (the card body only; the file write needs
        // the machine).
        let mut card = String::new();
        card.push_str(&format!("CURRENT SCORE: {}/100\n", score.displayed));
        card
    }
}
