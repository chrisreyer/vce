//! Systemd unit state as files.
//!
//! On a real systemd system, a unit's entire visible world is three file
//! facts: its definition under `/lib/systemd/system` (carrying the
//! description), a symlink in
//! `/etc/systemd/system/multi-user.target.wants` when it is enabled, and
//! its run state under `/run/systemd`. There is no separate service
//! object: [`ServiceState`] reads and writes those files through the
//! Engine, so `ls -l /etc/systemd/system/multi-user.target.wants` shows
//! exactly what `systemctl is-enabled` reports.

use engine::{ActorId, Engine};

use crate::OsError;

/// The directory of unit definition files.
pub const UNITS_DIR: &str = "/lib/systemd/system";

/// The directory whose entries mark enabled units.
pub const WANTS_DIR: &str = "/etc/systemd/system/multi-user.target.wants";

/// The directory holding runtime state, one file per unit.
pub const RUN_DIR: &str = "/run/systemd";

/// A view over this OS's systemd unit state.
///
/// The handle borrows only the Engine; every fact is read from or written
/// to its real file at call time.
pub struct ServiceState<'a> {
    engine: &'a Engine,
}

impl<'a> ServiceState<'a> {
    /// Creates a view over the OS's unit files.
    pub fn new(engine: &'a Engine) -> Self {
        Self { engine }
    }

    /// Every installed unit name (without the `.service` suffix), sorted.
    pub fn unit_names(&self, actor: Option<ActorId>) -> Result<Vec<String>, OsError> {
        let dir: engine::VirtualPath = UNITS_DIR.parse()?;
        let Ok(directory) = self.engine.lookup(actor, &dir) else {
            return Ok(Vec::new());
        };
        let mut names: Vec<String> = self
            .engine
            .list(actor, directory)?
            .into_iter()
            .map(|(name, _)| {
                name.as_str()
                    .strip_suffix(".service")
                    .unwrap_or(name.as_str())
                    .to_owned()
            })
            .collect();
        names.sort();
        Ok(names)
    }

    /// Whether a unit is installed.
    pub fn exists(&self, actor: Option<ActorId>, name: &str) -> bool {
        match self.unit_path(name) {
            Some(path) => self.engine.lookup(actor, &path).is_ok(),
            None => false,
        }
    }

    /// A unit's run state: the content of `/run/systemd/<unit>`.
    pub fn state(&self, actor: Option<ActorId>, name: &str) -> String {
        let Some(path) = self.run_path(name) else {
            return String::new();
        };
        let Ok(object) = self.engine.lookup(actor, &path) else {
            return String::new();
        };
        self.engine
            .read(actor, object)
            .ok()
            .flatten()
            .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_owned())
            .unwrap_or_default()
    }

    /// Sets a unit's run state.
    pub fn set_state(
        &self,
        actor: Option<ActorId>,
        name: &str,
        state: &str,
    ) -> Result<(), OsError> {
        write_root_file(self.engine, actor, &self.run_path(name), state)
    }

    /// A unit's start type: `enabled` when the unit has an entry in the
    /// wants directory, `disabled` otherwise.
    pub fn start_type(&self, actor: Option<ActorId>, name: &str) -> String {
        match self.wants_path(name) {
            Some(path) if self.engine.lookup(actor, &path).is_ok() => "enabled".to_owned(),
            _ => "disabled".to_owned(),
        }
    }

    /// Enables or disables a unit by creating or removing its wants entry.
    pub fn set_start_type(
        &self,
        actor: Option<ActorId>,
        name: &str,
        start_type: &str,
    ) -> Result<(), OsError> {
        let path = self.wants_path(name);
        let exists = match &path {
            Some(path) => self.engine.lookup(actor, path).is_ok(),
            None => false,
        };
        if start_type == "enabled" && !exists {
            // A wants entry is a symbolic link to the unit definition,
            // exactly as `systemctl enable` creates it on a real system:
            // `ls -l /etc/systemd/system/multi-user.target.wants` shows
            // the links, and removing one disables the unit.
            let wants_path = path.as_ref().expect("wants path above");
            let parent_path = wants_path
                .parent()
                .expect("wants entry has a parent")
                .clone();
            let parent = self.engine.lookup(actor, &parent_path)?;
            let entry = engine::Name::new(wants_path.name().expect("wants entry has a name"))?;
            let target = self.unit_path(name).expect("unit path above");
            self.engine
                .create_symlink(actor, parent, entry, target.to_string())?;
        } else if start_type != "enabled"
            && let Some(path) = path
            && let Ok(object) = self.engine.lookup_no_follow(actor, &path)
        {
            // Disabling removes the wants *link*, never the unit
            // definition it points at.
            self.engine.delete(actor, object)?;
        }
        Ok(())
    }

    /// A unit's human description, from `Description=` in its definition.
    pub fn description(&self, actor: Option<ActorId>, name: &str) -> String {
        let Some(path) = self.unit_path(name) else {
            return String::new();
        };
        let Ok(object) = self.engine.lookup(actor, &path) else {
            return String::new();
        };
        let bytes = self
            .engine
            .read(actor, object)
            .ok()
            .flatten()
            .unwrap_or_default();
        String::from_utf8_lossy(&bytes)
            .lines()
            .find_map(|line| line.trim().strip_prefix("Description="))
            .unwrap_or_default()
            .to_owned()
    }

    /// Installs a unit with all three file facts in one step. Used by boot
    /// and by scenario seeding.
    pub fn install_unit(
        &self,
        actor: Option<ActorId>,
        name: &str,
        description: &str,
        state: &str,
        enabled: bool,
    ) -> Result<(), OsError> {
        let definition =
            format!("[Unit]\nDescription={description}\n\n[Install]\nWantedBy=multi-user.target\n");
        write_root_file(self.engine, actor, &self.unit_path(name), &definition)?;
        self.set_state(actor, name, state)?;
        self.set_start_type(actor, name, if enabled { "enabled" } else { "disabled" })
    }

    /// The definition-file path of a unit.
    fn unit_path(&self, name: &str) -> Option<engine::VirtualPath> {
        format!("{UNITS_DIR}/{name}.service").parse().ok()
    }

    /// The wants-entry path of a unit.
    fn wants_path(&self, name: &str) -> Option<engine::VirtualPath> {
        format!("{WANTS_DIR}/{name}.service").parse().ok()
    }

    /// The runtime-state path of a unit.
    fn run_path(&self, name: &str) -> Option<engine::VirtualPath> {
        format!("{RUN_DIR}/{name}").parse().ok()
    }
}

/// Writes a root-owned text file, creating it when missing.
/// Writes a root-owned unit-state file through the shared system-file
/// writer; `path` is the formatted absolute path.
fn write_root_file(
    engine: &Engine,
    actor: Option<ActorId>,
    path: &Option<engine::VirtualPath>,
    text: &str,
) -> Result<(), OsError> {
    let Some(path) = path else {
        return Err(OsError::InvalidPathArgument(String::new()));
    };
    crate::fs_util::write_root_file(engine, actor, &path.to_string(), text.as_bytes())?;
    Ok(())
}
