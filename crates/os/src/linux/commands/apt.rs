//! `apt` and `apt-get`: Ubuntu's package manager over the dpkg database.
//!
//! Installed state is dpkg's own: the status database under
//! `/var/lib/dpkg/status` and one file manifest per package under
//! `/var/lib/dpkg/info`, so `apt`, `dpkg -l`, and `cat` all read the same
//! bytes. Packages come from a declarative catalog of the noble archive;
//! installing materializes their files (bound to a stub executable) and
//! removing deletes exactly the files the catalog lists.
//!
//! Not modeled: dependency resolution (catalog packages are leaves), the
//! interactive `Do you want to continue?` confirmation, and download
//! progress.

use std::sync::Arc;

use engine::{Name, VirtualPath};

use crate::OsError;
use crate::runtime::{Command, CommandContext, ExitStatus};
use crate::unix::mode::FileMode;

/// A catalog package: name, noble version, short description, and files.
#[derive(Clone, Copy, Debug)]
pub struct Package {
    /// The package name.
    pub name: &'static str,
    /// The archive version.
    pub version: &'static str,
    /// The one-line description.
    pub description: &'static str,
    /// Executables to materialize, mode 0755.
    pub files: &'static [&'static str],
}

const fn package(
    name: &'static str,
    version: &'static str,
    description: &'static str,
    files: &'static [&'static str],
) -> Package {
    Package {
        name,
        version,
        description,
        files,
    }
}

/// The packages this archive offers.
pub const CATALOG: &[Package] = &[
    package(
        "aircrack-ng",
        "1:1.7-5",
        "wireless WEP/WPA cracking utilities",
        &["/usr/bin/aircrack-ng"],
    ),
    package(
        "apache2",
        "2.4.58-1ubuntu8.4",
        "Apache HTTP Server",
        &["/usr/sbin/apache2"],
    ),
    package(
        "curl",
        "8.5.0-2ubuntu10.6",
        "command line tool for transferring data with URL syntax",
        &["/usr/bin/curl"],
    ),
    package(
        "dovecot-core",
        "1:2.3.21+dfsg1-2ubuntu6",
        "secure POP3/IMAP server - core files",
        &["/usr/sbin/dovecot"],
    ),
    package(
        "git",
        "1:2.43.0-1ubuntu7.2",
        "fast, scalable, distributed revision control system",
        &["/usr/bin/git"],
    ),
    package(
        "htop",
        "3.3.0-4build1",
        "interactive processes viewer",
        &["/usr/bin/htop"],
    ),
    package(
        "hydra",
        "9.5-1build3",
        "very fast network logon cracker",
        &["/usr/bin/hydra"],
    ),
    package(
        "inetutils-telnetd",
        "2:2.5-3ubuntu4",
        "telnet server",
        &["/usr/sbin/telnetd"],
    ),
    package(
        "john",
        "1.9.0-2build1",
        "active password cracking tool",
        &["/usr/sbin/john"],
    ),
    package(
        "netcat-openbsd",
        "1.226-1ubuntu2",
        "TCP/IP swiss army knife",
        &["/usr/bin/nc.openbsd", "/usr/bin/nc"],
    ),
    package(
        "nmap",
        "7.94+git20230807.3be01efb1+dfsg-3build2",
        "The Network Mapper",
        &["/usr/bin/nmap"],
    ),
    package(
        "ophcrack",
        "3.8.0-4",
        "Microsoft Windows password cracker using rainbow tables",
        &["/usr/bin/ophcrack"],
    ),
    package(
        "samba",
        "2:4.19.5+dfsg-4ubuntu9",
        "SMB/CIFS file, print, and login server for Unix",
        &["/usr/sbin/smbd"],
    ),
    package(
        "snmpd",
        "5.9.4+dfsg-1.1ubuntu3",
        "SNMP (Simple Network Management Protocol) agents",
        &["/usr/sbin/snmpd"],
    ),
    package(
        "vim",
        "2:9.1.0016-1ubuntu7.5",
        "Vi IMproved - enhanced vi editor",
        &["/usr/bin/vim"],
    ),
    package(
        "vsftpd",
        "3.0.5-0ubuntu3",
        "lightweight, efficient FTP server written for security",
        &["/usr/sbin/vsftpd"],
    ),
    package(
        "wireshark",
        "4.2.2-1.1build3",
        "network traffic analyzer - meta-package",
        &["/usr/bin/wireshark"],
    ),
];

/// The canonical dpkg status database.
pub(crate) const DPKG_STATUS: &str = "/var/lib/dpkg/status";
/// The directory of dpkg per-package file lists.
pub(crate) const DPKG_INFO: &str = "/var/lib/dpkg/info";

const READING: &str = "Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n";

/// The `apt` / `apt-get` command.
pub struct Apt {
    name: &'static str,
}

impl Apt {
    /// The `apt` front end.
    pub const APT: Self = Self { name: "apt" };
    /// The `apt-get` front end (same state, same behavior).
    pub const APT_GET: Self = Self { name: "apt-get" };
}

/// One requested change.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    Install,
    Remove { purge: bool },
}

impl Command for Apt {
    fn name(&self) -> &'static str {
        self.name
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let mut words: Vec<String> = Vec::new();
        let mut purge_flag = false;
        let mut installed_only = false;
        for argument in context.argv.iter().skip(1) {
            match argument.as_str() {
                "-y"
                | "--yes"
                | "--assume-yes"
                | "-q"
                | "-qq"
                | "--quiet"
                | "--no-install-recommends" => {}
                "--purge" => purge_flag = true,
                "--installed" => installed_only = true,
                other if other.starts_with('-') => {
                    let _ = context.stderr.write(
                        format!("E: Command line option '{other}' is not understood in combination with the other options.\n")
                            .as_bytes(),
                    );
                    return Ok(ExitStatus::new(100));
                }
                other => words.push(other.to_owned()),
            }
        }
        let Some(subcommand) = words.first().cloned() else {
            let _ = context.stdout.write(
                format!(
                    "{0} 2.7.14build2 (amd64)\nUsage: {0} [options] command\n",
                    self.name
                )
                .as_bytes(),
            );
            return Ok(ExitStatus::FAILURE);
        };
        let packages = &words[1..];
        let mutating = matches!(
            subcommand.as_str(),
            "install"
                | "remove"
                | "purge"
                | "autoremove"
                | "update"
                | "upgrade"
                | "full-upgrade"
                | "dist-upgrade"
        );
        if mutating && !context.credentials.is_root() {
            let lock = if subcommand == "update" {
                "/var/lib/apt/lists/lock"
            } else {
                "/var/lib/dpkg/lock-frontend"
            };
            let _ = context.stderr.write(
                format!("E: Could not open lock file {lock} - open (13: Permission denied)\nE: Unable to acquire the dpkg frontend lock ({lock}), are you root?\n")
                    .as_bytes(),
            );
            return Ok(ExitStatus::new(100));
        }
        match subcommand.as_str() {
            "install" => change(context, packages, Change::Install),
            "remove" => change(context, packages, Change::Remove { purge: purge_flag }),
            "purge" => change(context, packages, Change::Remove { purge: true }),
            "autoremove" => {
                let _ = context.stdout.write(
                    format!(
                        "{READING}0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
                    )
                    .as_bytes(),
                );
                Ok(ExitStatus::SUCCESS)
            }
            "update" => {
                let _ = context.stdout.write(
                    format!(
                        "Hit:1 http://archive.ubuntu.com/ubuntu noble InRelease\n\
                         Hit:2 http://archive.ubuntu.com/ubuntu noble-updates InRelease\n\
                         Hit:3 http://security.ubuntu.com/ubuntu noble-security InRelease\n\
                         {READING}All packages are up to date.\n"
                    )
                    .as_bytes(),
                );
                Ok(ExitStatus::SUCCESS)
            }
            "upgrade" | "full-upgrade" | "dist-upgrade" => {
                let _ = context.stdout.write(
                    format!("{READING}Calculating upgrade... Done\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
                        .as_bytes(),
                );
                Ok(ExitStatus::SUCCESS)
            }
            "list" => list(context, packages, installed_only),
            "show" => show(context, packages),
            other => {
                let _ = context
                    .stderr
                    .write(format!("E: Invalid operation {other}\n").as_bytes());
                Ok(ExitStatus::new(100))
            }
        }
    }
}

fn find(name: &str) -> Option<&'static Package> {
    CATALOG.iter().find(|package| package.name == name)
}

fn change(
    context: &mut CommandContext<'_, '_, '_, '_>,
    names: &[String],
    change: Change,
) -> Result<ExitStatus, OsError> {
    let mut out = String::from(READING);
    let installed = installed_packages(context)?;
    let mut selected: Vec<&'static Package> = Vec::new();
    for name in names {
        let Some(package) = find(name) else {
            let _ = context.stdout.write(out.as_bytes());
            let _ = context
                .stderr
                .write(format!("E: Unable to locate package {name}\n").as_bytes());
            return Ok(ExitStatus::new(100));
        };
        let is_installed = installed.iter().any(|candidate| candidate == name);
        match (change, is_installed) {
            (Change::Install, true) => out.push_str(&format!(
                "{name} is already the newest version ({}).\n",
                package.version
            )),
            (Change::Remove { .. }, false) => {
                out.push_str(&format!(
                    "Package '{name}' is not installed, so not removed\n"
                ));
            }
            _ => selected.push(package),
        }
    }
    let listed = selected
        .iter()
        .map(|package| match change {
            Change::Remove { purge: true } => format!("{}*", package.name),
            _ => package.name.to_owned(),
        })
        .collect::<Vec<_>>()
        .join(" ");
    let count = selected.len();
    match change {
        Change::Install if count > 0 => {
            out.push_str(&format!(
                "The following NEW packages will be installed:\n  {listed}\n"
            ));
        }
        Change::Remove { .. } if count > 0 => {
            out.push_str(&format!(
                "The following packages will be REMOVED:\n  {listed}\n"
            ));
        }
        _ => {}
    }
    let (new, removed) = match change {
        Change::Install => (count, 0),
        Change::Remove { .. } => (0, count),
    };
    out.push_str(&format!(
        "0 upgraded, {new} newly installed, {removed} to remove and 0 not upgraded.\n"
    ));
    for package in selected {
        match change {
            Change::Install => {
                materialize(context, package)?;
                record_install(context, package)?;
                out.push_str(&format!(
                    "Selecting previously unselected package {0}.\nUnpacking {0} ({1}) ...\nSetting up {0} ({1}) ...\n",
                    package.name, package.version
                ));
            }
            Change::Remove { purge } => {
                dematerialize(context, package)?;
                record_remove(context, package)?;
                out.push_str(&format!(
                    "Removing {} ({}) ...\n",
                    package.name, package.version
                ));
                if purge {
                    out.push_str(&format!(
                        "Purging configuration files for {} ({}) ...\n",
                        package.name, package.version
                    ));
                }
            }
        }
    }
    let _ = context.stdout.write(out.as_bytes());
    Ok(ExitStatus::SUCCESS)
}

fn list(
    context: &mut CommandContext<'_, '_, '_, '_>,
    patterns: &[String],
    installed_only: bool,
) -> Result<ExitStatus, OsError> {
    let installed = installed_packages(context)?;
    let mut out = String::from("Listing... Done\n");
    for package in CATALOG {
        let is_installed = installed.iter().any(|name| name == package.name);
        if installed_only && !is_installed {
            continue;
        }
        if !patterns.is_empty() && !patterns.iter().any(|pattern| glob(pattern, package.name)) {
            continue;
        }
        out.push_str(&format!(
            "{}/noble {} amd64{}\n",
            package.name,
            package.version,
            if is_installed { " [installed]" } else { "" }
        ));
    }
    let _ = context.stdout.write(out.as_bytes());
    Ok(ExitStatus::SUCCESS)
}

fn show(
    context: &mut CommandContext<'_, '_, '_, '_>,
    names: &[String],
) -> Result<ExitStatus, OsError> {
    for name in names {
        let Some(package) = find(name) else {
            let _ = context.stderr.write(b"E: No packages found\n");
            return Ok(ExitStatus::new(100));
        };
        let _ = context.stdout.write(
            format!(
                "Package: {}\nVersion: {}\nPriority: optional\nSection: utils\nOrigin: Ubuntu\nArchitecture: amd64\nDescription: {}\n\n",
                package.name, package.version, package.description
            )
            .as_bytes(),
        );
    }
    Ok(ExitStatus::SUCCESS)
}

/// A shell-style `*` wildcard match for `apt list PATTERN`.
fn glob(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((prefix, rest)) => {
            name.starts_with(prefix)
                && (prefix.len()..=name.len()).any(|start| glob(rest, &name[start..]))
        }
    }
}

fn materialize(
    context: &mut CommandContext<'_, '_, '_, '_>,
    package: &Package,
) -> Result<(), OsError> {
    let root = Some(crate::unix::user::UserId::ROOT.actor_id());
    let options = |mode| engine::CreateOptions {
        owner: root,
        authorization: crate::unix::attrs::UnixAttrs {
            mode,
            gid: crate::unix::group::GroupId::ROOT,
        }
        .to_authorization(),
    };
    for path_text in package.files {
        let path: VirtualPath = path_text.parse()?;
        let parent_path = path.parent().expect("package file has a parent");
        let engine = context.os.engine();
        let parent = crate::fs_util::ensure_directory_chain(
            engine,
            root,
            &parent_path,
            &options(FileMode::DIR_755),
        )?;
        let object = match engine.lookup(root, &path) {
            Ok(existing) => existing,
            Err(_) => engine.create_file_with_options(
                root,
                parent,
                Name::new(path.name().expect("package file has a name"))?,
                Some(Vec::new()),
                options(FileMode::new(0o755)),
            )?,
        };
        if let Some(launcher) = context.launcher.as_mut()
            && launcher.binding(object).is_none()
        {
            launcher.register(object, Arc::new(PackageStub(package.name)));
        }
    }
    Ok(())
}

fn dematerialize(
    context: &mut CommandContext<'_, '_, '_, '_>,
    package: &Package,
) -> Result<(), OsError> {
    let root = Some(crate::unix::user::UserId::ROOT.actor_id());
    for path_text in package.files {
        let path: VirtualPath = path_text.parse()?;
        if let Ok(object) = context.os.engine().lookup(root, &path) {
            context.os.engine().delete(root, object)?;
        }
    }
    Ok(())
}

/// An installed package's executable: it runs and identifies itself, but
/// its program logic is not modeled.
struct PackageStub(&'static str);

impl Command for PackageStub {
    fn name(&self) -> &'static str {
        self.0
    }

    fn execute(&self, context: &mut CommandContext<'_, '_, '_, '_>) -> Result<ExitStatus, OsError> {
        let version = find(self.0).map_or("", |package| package.version);
        let _ = context
            .stdout
            .write(format!("{} {version}\n", self.0).as_bytes());
        Ok(ExitStatus::SUCCESS)
    }
}

/// Packages whose dpkg status paragraph says `install ok installed`.
pub(crate) fn installed_packages(
    context: &CommandContext<'_, '_, '_, '_>,
) -> Result<Vec<String>, OsError> {
    Ok(status_paragraphs(context)?
        .iter()
        .filter(|paragraph| {
            paragraph
                .lines()
                .any(|line| line == "Status: install ok installed")
        })
        .filter_map(|paragraph| {
            paragraph
                .lines()
                .find_map(|line| line.strip_prefix("Package: ").map(ToOwned::to_owned))
        })
        .collect())
}

/// The installed version and description of a package, from dpkg.
pub(crate) fn installed_version(
    context: &CommandContext<'_, '_, '_, '_>,
    name: &str,
) -> Option<(String, String)> {
    let paragraphs = status_paragraphs(context).ok()?;
    let paragraph = paragraphs
        .iter()
        .find(|paragraph| paragraph.starts_with(&format!("Package: {name}\n")))?;
    let field = |key: &str| {
        paragraph
            .lines()
            .find_map(|line| line.strip_prefix(key).map(ToOwned::to_owned))
            .unwrap_or_default()
    };
    Some((field("Version: "), field("Description: ")))
}

fn record_install(
    context: &mut CommandContext<'_, '_, '_, '_>,
    package: &Package,
) -> Result<(), OsError> {
    let actor = Some(crate::unix::user::UserId::ROOT.actor_id());
    let mut paragraphs = status_paragraphs(context)?;
    paragraphs.retain(|paragraph| !paragraph.starts_with(&format!("Package: {}\n", package.name)));
    paragraphs.push(format!(
        "Package: {}\nStatus: install ok installed\nPriority: optional\nSection: utils\nInstalled-Size: 1\nMaintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\nArchitecture: amd64\nVersion: {}\nDescription: {}",
        package.name, package.version, package.description
    ));
    paragraphs.sort();
    crate::fs_util::write_root_file(
        context.os.engine(),
        actor,
        DPKG_STATUS,
        format!("{}\n", paragraphs.join("\n\n")).as_bytes(),
    )?;
    crate::fs_util::write_root_file(
        context.os.engine(),
        actor,
        &format!("{DPKG_INFO}/{}.list", package.name),
        format!("{}\n", package.files.join("\n")).as_bytes(),
    )?;
    Ok(())
}

fn record_remove(
    context: &mut CommandContext<'_, '_, '_, '_>,
    package: &Package,
) -> Result<(), OsError> {
    let engine = context.os.engine();
    let actor = Some(crate::unix::user::UserId::ROOT.actor_id());
    let mut paragraphs = status_paragraphs(context)?;
    paragraphs.retain(|paragraph| !paragraph.starts_with(&format!("Package: {}\n", package.name)));
    let status = if paragraphs.is_empty() {
        String::new()
    } else {
        format!("{}\n", paragraphs.join("\n\n"))
    };
    crate::fs_util::write_root_file(engine, actor, DPKG_STATUS, status.as_bytes())?;
    let manifest: VirtualPath = format!("{DPKG_INFO}/{}.list", package.name).parse()?;
    if let Ok(object) = engine.lookup(actor, &manifest) {
        engine.delete(actor, object)?;
    }
    Ok(())
}

fn status_paragraphs(context: &CommandContext<'_, '_, '_, '_>) -> Result<Vec<String>, OsError> {
    let engine = context.os.engine();
    let actor = Some(crate::unix::user::UserId::ROOT.actor_id());
    let path: VirtualPath = DPKG_STATUS.parse()?;
    let text = match engine.lookup(actor, &path) {
        Ok(object) => {
            String::from_utf8_lossy(&engine.read(actor, object)?.unwrap_or_default()).into_owned()
        }
        Err(_) => String::new(),
    };
    Ok(text
        .split("\n\n")
        .map(str::trim)
        .filter(|paragraph| !paragraph.is_empty())
        .map(ToOwned::to_owned)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::glob;

    #[test]
    fn list_patterns_are_shell_globs() {
        assert!(glob("nmap", "nmap"));
        assert!(glob("net*", "netcat-openbsd"));
        assert!(glob("*cat*", "netcat-openbsd"));
        assert!(!glob("nm", "nmap"));
    }
}
