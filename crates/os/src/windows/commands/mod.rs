//! Windows-specific commands (spec §18).

pub mod console;

use engine::ObjectId;

use crate::OperatingSystem;
use crate::error::OsError;
use crate::runtime::ExitStatus;
use crate::windows::Windows;
use crate::windows::command::{WindowsCommand, WindowsCommandContext};

/// Installed command bindings: executable object to behavior.
pub type CommandBindings = Vec<(ObjectId, std::sync::Arc<dyn WindowsCommand>)>;

/// Installs Windows-specific commands.
pub fn install(windows: &Windows) -> Result<CommandBindings, OsError> {
    let engine = windows.engine();
    // Windows commands live under /Windows/System32
    let system32_path: engine::VirtualPath = "/Windows/System32".parse().expect("valid path");
    let admin_actor = engine::ActorId::new(500);
    let system32 = engine.lookup(Some(admin_actor), &system32_path)?;

    let commands: Vec<(&str, std::sync::Arc<dyn WindowsCommand>)> = vec![
        ("winget", std::sync::Arc::new(Stub::new("winget"))),
        ("ipconfig", std::sync::Arc::new(Stub::new("ipconfig"))),
        ("netstat", std::sync::Arc::new(Stub::new("netstat"))),
        ("tasklist", std::sync::Arc::new(Stub::new("tasklist"))),
        ("taskkill", std::sync::Arc::new(Stub::new("taskkill"))),
        ("net", std::sync::Arc::new(console::Net)),
        ("sc", std::sync::Arc::new(console::Sc)),
        ("whoami", std::sync::Arc::new(console::Whoami)),
        ("hostname", std::sync::Arc::new(console::Hostname)),
        ("ver", std::sync::Arc::new(console::Ver)),
    ];

    let mut bindings = Vec::new();
    for (name, command) in commands {
        let object = create_executable(engine, admin_actor, system32, name)?;
        bindings.push((object, command));
    }

    Ok(bindings)
}

fn create_executable(
    engine: &engine::Engine,
    actor: engine::ActorId,
    directory: ObjectId,
    name: &str,
) -> Result<ObjectId, OsError> {
    crate::fs_util::create_executable(engine, actor, directory, name)
}

/// A stub command for Windows tools not yet modeled.
///
/// Stubs are honest: they report that the tool is unimplemented and exit
/// with a failure status rather than pretending to produce real behavior.
struct Stub {
    name: &'static str,
}

impl Stub {
    fn new(name: &'static str) -> Self {
        Self { name }
    }
}

impl WindowsCommand for Stub {
    fn name(&self) -> &'static str {
        self.name
    }

    fn execute(&self, context: &mut WindowsCommandContext<'_>) -> Result<ExitStatus, OsError> {
        let _ = context.stderr.write(
            format!(
                "{}: not yet implemented in this virtual system\n",
                self.name
            )
            .as_bytes(),
        );
        Ok(ExitStatus::FAILURE)
    }
}
