//! The `cr` command-line interface.
//!
//! ```text
//! cr --os ubuntu --tier silver [--seed N] [--time MINUTES] [--user NAME]
//! ```

use std::io::IsTerminal;

use cyber_range::scenario::{self, Tier};
use cyber_range::{Scenario, launcher};

/// The supported command-line flags.
struct Options {
    /// The OS to boot (Ubuntu is the first supported image).
    os: String,
    /// The difficulty tier.
    tier: Tier,
    /// The scenario seed; `None` derives one from the host clock.
    seed: Option<u64>,
    /// The round's wall-clock time limit in minutes (parsed; enforcement
    /// lands with the round wrapper).
    _time: Option<u32>,
    /// An explicit administrator override.
    _user: Option<String>,
}

fn main() {
    let options = match parse_args(std::env::args().skip(1).collect()) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(2);
        }
    };
    let seed = options.seed.unwrap_or_else(scenario::default_seed);
    let scenario: Scenario = scenario::generate(options.tier, seed);
    match cyber_range::checks::checks_for(options.tier) {
        Ok(_) => {}
        Err(message) => {
            eprintln!(
                "{}: {message}",
                match options.tier {
                    Tier::Training => "training",
                    Tier::Gold => "gold",
                    Tier::Platinum => "platinum",
                    Tier::Silver => "silver",
                }
            );
            std::process::exit(1);
        }
    }

    println!(
        "CYBERRANGE\n===========\nOS: {}\nTier: {}\nSeed: {}\nCompany: {}\nMachine: {}\n\nInitializing workstation...\nReady.\n",
        options.os.to_ascii_uppercase(),
        options.tier.name(),
        seed,
        scenario.company.name,
        scenario.company.machine,
    );

    let line_mode = !std::io::stdin().is_terminal();
    let status = launcher::run(&scenario, line_mode);
    std::process::exit(status);
}

/// Parses command-line flags.
fn parse_args(args: Vec<String>) -> Result<Options, String> {
    let mut os = "ubuntu".to_owned();
    let mut tier = Tier::Silver;
    let mut seed = None;
    let mut time = None;
    let mut user = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--os" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| "missing value for --os".to_owned())?;
                os = value.to_ascii_lowercase();
            }
            "--tier" => {
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| "missing value for --tier".to_owned())?;
                tier = Tier::parse(value).ok_or_else(|| {
                    format!("unknown tier '{value}' (training, silver, gold, platinum)")
                })?;
            }
            "--seed" => {
                index += 1;
                seed = Some(
                    args.get(index)
                        .ok_or_else(|| "missing value for --seed".to_owned())?
                        .parse::<u64>()
                        .map_err(|_| "the seed must be a number".to_owned())?,
                );
            }
            "--time" => {
                index += 1;
                time = Some(
                    args.get(index)
                        .ok_or_else(|| "missing value for --time".to_owned())?
                        .parse::<u32>()
                        .map_err(|_| "the time limit must be minutes".to_owned())?,
                );
            }
            "--user" => {
                index += 1;
                user = Some(
                    args.get(index)
                        .ok_or_else(|| "missing value for --user".to_owned())?
                        .clone(),
                );
            }
            "--help" | "-h" => {
                return Err(usage());
            }
            other => {
                return Err(format!("unknown argument '{other}'\n{}", usage()));
            }
        }
        index += 1;
    }
    if os != "ubuntu" {
        return Err(format!(
            "the '{os}' image is not built yet (the first image is ubuntu)"
        ));
    }
    Ok(Options {
        os,
        tier,
        seed,
        _time: time,
        _user: user,
    })
}

/// The usage message.
fn usage() -> String {
    "usage: cr [--os ubuntu] [--tier silver] [--seed N] [--time MINUTES] [--user NAME]".to_owned()
}
