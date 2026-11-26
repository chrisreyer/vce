//! Homebrew over its real macOS state locations.
//!
//! Only the upstream catalog is detached state. Installed formulae are
//! discovered from the Cellar, installed casks from the Caskroom, and their
//! artifacts from the Homebrew prefix and /Applications.

use std::sync::Arc;

use engine::{CreateOptions, MetadataPatch, MetadataValue, Name, ObjectId, VirtualPath};

use crate::OsError;
use crate::macos::applications::{ApplicationCommand, ApplicationRegistry};
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::attrs::UnixAttrs;
use crate::unix::mode::FileMode;

const PREFIX: &str = "/opt/homebrew";
const CELLAR: &str = "/opt/homebrew/Cellar";
const CASKROOM: &str = "/opt/homebrew/Caskroom";
const BIN: &str = "/opt/homebrew/bin";
const OPT: &str = "/opt/homebrew/opt";
const CATALOG_NAMESPACE: &str = "homebrew-catalog";

const KIND_KEY: &str = "package_kind";
const VERSION_KEY: &str = "version";
const DISPLAY_KEY: &str = "display_name";
const DESCRIPTION_KEY: &str = "description";
const HOMEPAGE_KEY: &str = "homepage";
const BINARY_KEY: &str = "binary";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Formula,
    Cask,
}

impl Kind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Formula => "formula",
            Self::Cask => "cask",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "formula" => Some(Self::Formula),
            "cask" => Some(Self::Cask),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
struct Seed {
    token: &'static str,
    kind: Kind,
    version: &'static str,
    display: &'static str,
    description: &'static str,
    homepage: &'static str,
    binary: &'static str,
}

const CATALOG: &[Seed] = &[
    Seed {
        token: "curl",
        kind: Kind::Formula,
        version: "8.14.1",
        display: "curl",
        description: "Command-line tool for transferring data with URLs",
        homepage: "https://curl.se/",
        binary: "curl",
    },
    Seed {
        token: "wget",
        kind: Kind::Formula,
        version: "1.25.0",
        display: "wget",
        description: "Internet file retriever",
        homepage: "https://www.gnu.org/software/wget/",
        binary: "wget",
    },
    Seed {
        token: "nmap",
        kind: Kind::Formula,
        version: "7.97",
        display: "nmap",
        description: "Port scanning utility for large networks",
        homepage: "https://nmap.org/",
        binary: "nmap",
    },
    Seed {
        token: "john",
        kind: Kind::Formula,
        version: "1.9.0",
        display: "john",
        description: "Featureful UNIX password cracker",
        homepage: "https://www.openwall.com/john/",
        binary: "john",
    },
    Seed {
        token: "hydra",
        kind: Kind::Formula,
        version: "9.5",
        display: "hydra",
        description: "Network logon cracker which supports many services",
        homepage: "https://github.com/vanhauser-thc/thc-hydra",
        binary: "hydra",
    },
    Seed {
        token: "aircrack-ng",
        kind: Kind::Formula,
        version: "1.7",
        display: "aircrack-ng",
        description: "Next-generation aircrack with lots of new features",
        homepage: "https://aircrack-ng.org/",
        binary: "aircrack-ng",
    },
    Seed {
        token: "firefox",
        kind: Kind::Cask,
        version: "142.0.1",
        display: "Firefox",
        description: "Web browser",
        homepage: "https://www.mozilla.org/firefox/",
        binary: "firefox",
    },
    Seed {
        token: "google-chrome",
        kind: Kind::Cask,
        version: "139.0.7258.155",
        display: "Google Chrome",
        description: "Web browser",
        homepage: "https://www.google.com/chrome/",
        binary: "google-chrome",
    },
];

#[derive(Clone, Debug)]
struct Entry {
    token: String,
    kind: Kind,
    version: String,
    display: String,
    description: String,
    homepage: String,
    binary: String,
}

/// The Homebrew command.
pub struct Brew;

/// Creates the Homebrew command.
pub const fn brew() -> Brew {
    Brew
}

impl Command for Brew {
    fn name(&self) -> &'static str {
        "brew"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        // Homebrew refuses root outright: it would hand build scripts the
        // whole system. Administrators run it as themselves.
        if context.credentials.is_root() {
            let _ = context.stderr.write(
                b"Error: Running Homebrew as root is extremely dangerous and no longer supported.\nAs Homebrew does not drop privileges on installation you would be giving all\nbuild scripts full access to your system.\n",
            );
            return Ok(ExitStatus::FAILURE);
        }
        match context.argv.get(1).map(String::as_str) {
            Some("search") => search(context),
            Some("install") => install(context),
            Some("uninstall" | "remove") => uninstall(context),
            Some("list") => list(context),
            Some("info") => info(context),
            Some("--prefix") => print_line(context, PREFIX),
            Some("--cellar") => print_line(context, CELLAR),
            Some(other) => {
                let _ = context
                    .stderr
                    .write(format!("Error: Unknown command: {other}\n").as_bytes());
                Ok(ExitStatus::FAILURE)
            }
            None => {
                let _ = context.stderr.write(
                    b"Usage: brew search|install|uninstall|list|info [--formula|--cask] name\n",
                );
                Ok(ExitStatus::FAILURE)
            }
        }
    }
}

fn print_line(
    context: &mut CommandContext<'_, '_, '_, '_>,
    line: &str,
) -> Result<ExitStatus, OsError> {
    let _ = context.stdout.write(format!("{line}\n").as_bytes());
    Ok(ExitStatus::SUCCESS)
}

fn requested_kind(args: &[String]) -> Option<Kind> {
    if args.iter().any(|arg| arg == "--cask") {
        Some(Kind::Cask)
    } else if args.iter().any(|arg| arg == "--formula") {
        Some(Kind::Formula)
    } else {
        None
    }
}

fn operands(args: &[String]) -> impl Iterator<Item = &str> {
    args.iter()
        .map(String::as_str)
        .filter(|arg| !arg.starts_with('-'))
}

fn search(context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
    let kind = requested_kind(&context.argv[2..]);
    let query = operands(&context.argv[2..]).next().unwrap_or("");
    let query_lower = query.to_lowercase();
    let found: Vec<Entry> = catalog(context)?
        .into_iter()
        .filter(|entry| kind.is_none_or(|wanted| entry.kind == wanted))
        .filter(|entry| {
            entry.token.contains(query) || entry.display.to_lowercase().contains(&query_lower)
        })
        .collect();
    if found.is_empty() {
        let _ = context
            .stderr
            .write(format!("Error: No formulae or casks found for \"{query}\".\n").as_bytes());
        return Ok(ExitStatus::FAILURE);
    }
    for section in [Kind::Formula, Kind::Cask] {
        let section_entries: Vec<&Entry> =
            found.iter().filter(|entry| entry.kind == section).collect();
        if section_entries.is_empty() {
            continue;
        }
        let heading = if section == Kind::Formula {
            "Formulae"
        } else {
            "Casks"
        };
        let _ = context.stdout.write(format!("==> {heading}\n").as_bytes());
        for entry in section_entries {
            let _ = context
                .stdout
                .write(format!("{}\n", entry.token).as_bytes());
        }
    }
    Ok(ExitStatus::SUCCESS)
}

fn install(context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
    let kind = requested_kind(&context.argv[2..]);
    let names: Vec<String> = operands(&context.argv[2..])
        .map(ToOwned::to_owned)
        .collect();
    if names.is_empty() {
        let _ = context
            .stderr
            .write(b"Error: No formula or cask specified.\n");
        return Ok(ExitStatus::FAILURE);
    }
    let mut status = ExitStatus::SUCCESS;
    for name in names {
        let Some(entry) = find_entry(context, &name, kind)? else {
            let _ = context.stderr.write(
                format!("Error: No available formula or cask with the name \"{name}\".\n")
                    .as_bytes(),
            );
            status = ExitStatus::FAILURE;
            continue;
        };
        if installed(context, &entry)? {
            let _ = context.stderr.write(
                format!(
                    "Warning: {} {} is already installed.\n",
                    entry.token, entry.version
                )
                .as_bytes(),
            );
            continue;
        }
        match entry.kind {
            Kind::Formula => install_formula(context, &entry)?,
            Kind::Cask => install_cask(context, &entry)?,
        }
        let noun = if entry.kind == Kind::Cask {
            "Cask"
        } else {
            "Formula"
        };
        let _ = context
            .stdout
            .write(format!("==> Installing {noun} {}\n", entry.token).as_bytes());
        let _ = context
            .stdout
            .write(format!("🍺  {} was successfully installed!\n", entry.token).as_bytes());
    }
    Ok(status)
}

fn uninstall(context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
    let kind = requested_kind(&context.argv[2..]);
    let names: Vec<String> = operands(&context.argv[2..])
        .map(ToOwned::to_owned)
        .collect();
    if names.is_empty() {
        let _ = context
            .stderr
            .write(b"Error: No formula or cask specified.\n");
        return Ok(ExitStatus::FAILURE);
    }
    let mut status = ExitStatus::SUCCESS;
    for name in names {
        let Some(entry) = find_entry(context, &name, kind)? else {
            let _ = context
                .stderr
                .write(format!("Error: No such keg or cask: {name}\n").as_bytes());
            status = ExitStatus::FAILURE;
            continue;
        };
        if !installed(context, &entry)? {
            let _ = context
                .stderr
                .write(format!("Error: {} is not installed\n", entry.token).as_bytes());
            status = ExitStatus::FAILURE;
            continue;
        }
        remove_path(context, &format!("{BIN}/{}", entry.binary))?;
        match entry.kind {
            Kind::Formula => {
                remove_path(context, &format!("{OPT}/{}", entry.token))?;
                remove_path(context, &format!("{CELLAR}/{}", entry.token))?;
            }
            Kind::Cask => {
                remove_path(context, &format!("/Applications/{}.app", entry.display))?;
                remove_path(context, &format!("{CASKROOM}/{}", entry.token))?;
            }
        }
        let _ = context
            .stdout
            .write(format!("Uninstalling {}...\n", entry.token).as_bytes());
    }
    Ok(status)
}

fn list(context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
    let kind = requested_kind(&context.argv[2..]);
    let name = operands(&context.argv[2..]).next().map(ToOwned::to_owned);
    if let Some(name) = name {
        let Some(entry) = find_entry(context, &name, kind)? else {
            return Ok(ExitStatus::FAILURE);
        };
        if !installed(context, &entry)? {
            return Ok(ExitStatus::FAILURE);
        }
        let artifact = match entry.kind {
            Kind::Formula => format!(
                "{CELLAR}/{}/{}/bin/{}",
                entry.token, entry.version, entry.binary
            ),
            Kind::Cask => format!("/Applications/{}.app", entry.display),
        };
        return print_line(context, &artifact);
    }
    for entry in catalog(context)? {
        if kind.is_none_or(|wanted| wanted == entry.kind) && installed(context, &entry)? {
            let _ = context
                .stdout
                .write(format!("{}\n", entry.token).as_bytes());
        }
    }
    Ok(ExitStatus::SUCCESS)
}

fn info(context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
    let kind = requested_kind(&context.argv[2..]);
    let Some(name) = operands(&context.argv[2..]).next().map(ToOwned::to_owned) else {
        let _ = context
            .stderr
            .write(b"Error: No formula or cask specified.\n");
        return Ok(ExitStatus::FAILURE);
    };
    let Some(entry) = find_entry(context, &name, kind)? else {
        return Ok(ExitStatus::FAILURE);
    };
    let state = if installed(context, &entry)? {
        "Installed"
    } else {
        "Not installed"
    };
    let _ = context.stdout.write(
        format!(
            "==> {}: {}\n{}\n{}\n{state}\n",
            entry.token, entry.version, entry.homepage, entry.description
        )
        .as_bytes(),
    );
    Ok(ExitStatus::SUCCESS)
}

fn install_formula(
    context: &mut CommandContext<'_, '_, '_, '_>,
    entry: &Entry,
) -> Result<(), OsError> {
    let actor = Some(context.credentials.actor());
    let keg_bin: VirtualPath = format!("{CELLAR}/{}/{}/bin", entry.token, entry.version).parse()?;
    let directory = crate::fs_util::ensure_directory_chain(
        context.os.engine(),
        actor,
        &keg_bin,
        &user_options(context, FileMode::DIR_755),
    )?;
    let executable = context.os.engine().create_file_with_options(
        actor,
        directory,
        Name::new(&entry.binary)?,
        Some(format!("{} {}\n", entry.token, entry.version).into_bytes()),
        user_options(context, FileMode::FILE_755),
    )?;
    if let Some(launcher) = context.launcher.as_mut() {
        launcher.register(
            executable,
            Arc::new(FormulaCommand {
                token: entry.token.clone(),
                version: entry.version.clone(),
            }),
        );
    }
    let receipt: VirtualPath = format!(
        "{CELLAR}/{}/{}/INSTALL_RECEIPT.json",
        entry.token, entry.version
    )
    .parse()?;
    write_user_file(
        context,
        &receipt,
        format!(
            "{{\"name\":\"{}\",\"version\":\"{}\"}}\n",
            entry.token, entry.version
        )
        .as_bytes(),
        FileMode::FILE_644,
    )?;
    replace_symlink(
        context,
        &format!("{BIN}/{}", entry.binary),
        &format!(
            "../Cellar/{}/{}/bin/{}",
            entry.token, entry.version, entry.binary
        ),
    )?;
    replace_symlink(
        context,
        &format!("{OPT}/{}", entry.token),
        &format!("../Cellar/{}/{}", entry.token, entry.version),
    )
}

fn install_cask(
    context: &mut CommandContext<'_, '_, '_, '_>,
    entry: &Entry,
) -> Result<(), OsError> {
    let actor = Some(context.credentials.actor());
    let metadata: VirtualPath =
        format!("{CASKROOM}/{}/{}/.metadata", entry.token, entry.version).parse()?;
    crate::fs_util::ensure_directory_chain(
        context.os.engine(),
        actor,
        &metadata,
        &user_options(context, FileMode::DIR_755),
    )?;
    let receipt = metadata.join(&Name::new("INSTALL_RECEIPT.json")?);
    write_user_file(
        context,
        &receipt,
        format!(
            "{{\"token\":\"{}\",\"version\":\"{}\",\"artifacts\":[\"/Applications/{}.app\"]}}\n",
            entry.token, entry.version, entry.display
        )
        .as_bytes(),
        FileMode::FILE_644,
    )?;
    let main = ApplicationRegistry::new().install(
        context.os.engine(),
        actor,
        &entry.display,
        &entry.version,
    )?;
    let seed = seed_for(&entry.token).ok_or_else(|| OsError::CannotExecute(entry.token.clone()))?;
    if let Some(launcher) = context.launcher.as_mut() {
        launcher.register(main, Arc::new(ApplicationCommand::new(seed.display)));
    }
    let wrapper_path: VirtualPath = format!(
        "{CASKROOM}/{}/{}/{}.wrapper.sh",
        entry.token, entry.version, entry.token
    )
    .parse()?;
    let wrapper = write_user_file(
        context,
        &wrapper_path,
        format!("#!/bin/sh\nopen -a '{}'\n", entry.display).as_bytes(),
        FileMode::FILE_755,
    )?;
    if let Some(launcher) = context.launcher.as_mut() {
        launcher.register(wrapper, Arc::new(ApplicationCommand::new(seed.display)));
    }
    replace_symlink(
        context,
        &format!("{BIN}/{}", entry.binary),
        &format!(
            "../Caskroom/{}/{}/{}.wrapper.sh",
            entry.token, entry.version, entry.token
        ),
    )
}

struct FormulaCommand {
    token: String,
    version: String,
}

impl Command for FormulaCommand {
    fn name(&self) -> &'static str {
        "homebrew-formula"
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let _ = context
            .stdout
            .write(format!("{} {}\n", self.token, self.version).as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}

fn installed(context: &CommandContext<'_, '_, '_, '_>, entry: &Entry) -> Result<bool, OsError> {
    let path: VirtualPath = match entry.kind {
        Kind::Formula => format!("{CELLAR}/{}/{}", entry.token, entry.version),
        Kind::Cask => format!("{CASKROOM}/{}/{}", entry.token, entry.version),
    }
    .parse()?;
    Ok(context
        .os
        .engine()
        .lookup(Some(context.credentials.actor()), &path)
        .is_ok())
}

/// Seeds the external catalog state once when macOS boots.
pub(crate) fn seed_catalog(os: &crate::unix::unix_os::UnixOs) -> Result<(), OsError> {
    let engine = os.engine();
    let root = Some(crate::unix::user::UserId::ROOT.actor_id());
    let namespace = os.namespace(CATALOG_NAMESPACE)?;
    for seed in CATALOG {
        let existing = engine
            .list(root, namespace)?
            .into_iter()
            .find(|(name, _)| name.as_str() == seed.token)
            .map(|(_, object)| object);
        let object = match existing {
            Some(_) => continue,
            None => engine.create_directory(root, namespace, Name::new(seed.token)?)?,
        };
        engine.update_metadata(
            root,
            object,
            &MetadataPatch {
                extensions: [
                    (
                        KIND_KEY.to_owned(),
                        Some(MetadataValue::String(seed.kind.as_str().to_owned())),
                    ),
                    (
                        VERSION_KEY.to_owned(),
                        Some(MetadataValue::String(seed.version.to_owned())),
                    ),
                    (
                        DISPLAY_KEY.to_owned(),
                        Some(MetadataValue::String(seed.display.to_owned())),
                    ),
                    (
                        DESCRIPTION_KEY.to_owned(),
                        Some(MetadataValue::String(seed.description.to_owned())),
                    ),
                    (
                        HOMEPAGE_KEY.to_owned(),
                        Some(MetadataValue::String(seed.homepage.to_owned())),
                    ),
                    (
                        BINARY_KEY.to_owned(),
                        Some(MetadataValue::String(seed.binary.to_owned())),
                    ),
                ]
                .into(),
                ..MetadataPatch::default()
            },
        )?;
    }
    Ok(())
}

fn catalog(context: &CommandContext<'_, '_, '_, '_>) -> Result<Vec<Entry>, OsError> {
    let engine = context.os.engine();
    let root = Some(crate::unix::user::UserId::ROOT.actor_id());
    let namespace = context.os.namespace(CATALOG_NAMESPACE)?;
    let mut entries = Vec::new();
    for (name, object) in engine.list(root, namespace)? {
        let metadata = engine.metadata(root, object)?;
        let text = |key: &str| {
            metadata.extension(key).and_then(|value| match value {
                MetadataValue::String(value) => Some(value.clone()),
                _ => None,
            })
        };
        let Some(kind) = text(KIND_KEY).as_deref().and_then(Kind::parse) else {
            continue;
        };
        entries.push(Entry {
            token: name.as_str().to_owned(),
            kind,
            version: text(VERSION_KEY).unwrap_or_default(),
            display: text(DISPLAY_KEY).unwrap_or_default(),
            description: text(DESCRIPTION_KEY).unwrap_or_default(),
            homepage: text(HOMEPAGE_KEY).unwrap_or_default(),
            binary: text(BINARY_KEY).unwrap_or_default(),
        });
    }
    entries.sort_by(|left, right| left.token.cmp(&right.token));
    Ok(entries)
}

fn find_entry(
    context: &CommandContext<'_, '_, '_, '_>,
    token: &str,
    kind: Option<Kind>,
) -> Result<Option<Entry>, OsError> {
    Ok(catalog(context)?
        .into_iter()
        .find(|entry| entry.token == token && kind.is_none_or(|wanted| entry.kind == wanted)))
}

fn seed_for(token: &str) -> Option<&'static Seed> {
    CATALOG.iter().find(|seed| seed.token == token)
}

fn user_options(context: &CommandContext<'_, '_, '_, '_>, mode: FileMode) -> CreateOptions {
    UnixAttrs {
        mode,
        gid: context.credentials.effective_gid(),
    }
    .to_create_options(Some(context.credentials.actor()))
}

fn write_user_file(
    context: &CommandContext<'_, '_, '_, '_>,
    path: &VirtualPath,
    content: &[u8],
    mode: FileMode,
) -> Result<ObjectId, OsError> {
    let engine = context.os.engine();
    let actor = Some(context.credentials.actor());
    if let Ok(object) = engine.lookup(actor, path) {
        engine.write(actor, object, content.to_vec())?;
        return Ok(object);
    }
    let parent_path = path.parent().expect("file has parent").clone();
    let parent = crate::fs_util::ensure_directory_chain(
        engine,
        actor,
        &parent_path,
        &user_options(context, FileMode::DIR_755),
    )?;
    Ok(engine.create_file_with_options(
        actor,
        parent,
        Name::new(path.name().expect("file has name"))?,
        Some(content.to_vec()),
        user_options(context, mode),
    )?)
}

fn replace_symlink(
    context: &CommandContext<'_, '_, '_, '_>,
    path: &str,
    target: &str,
) -> Result<(), OsError> {
    let engine = context.os.engine();
    let actor = Some(context.credentials.actor());
    let path: VirtualPath = path.parse()?;
    if let Ok(existing) = engine.lookup_no_follow(actor, &path) {
        engine.delete(actor, existing)?;
    }
    let parent = engine.lookup(actor, &path.parent().expect("link has parent"))?;
    engine.create_symlink_with_options(
        actor,
        parent,
        Name::new(path.name().expect("link has name"))?,
        target.to_owned(),
        user_options(context, FileMode::new(0o777)),
    )?;
    Ok(())
}

fn remove_path(context: &CommandContext<'_, '_, '_, '_>, path: &str) -> Result<(), OsError> {
    let path: VirtualPath = path.parse()?;
    let actor = Some(context.credentials.actor());
    if let Ok(object) = context.os.engine().lookup_no_follow(actor, &path) {
        context.os.engine().delete(actor, object)?;
    }
    Ok(())
}
