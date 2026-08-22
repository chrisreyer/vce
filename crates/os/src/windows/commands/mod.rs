//! Windows-specific commands (spec §18).

pub mod console;
pub mod netsh;
pub mod network_console;
pub mod policy;
pub mod process;
pub mod registry;
pub mod system_admin;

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
        ("ipconfig", std::sync::Arc::new(network_console::Ipconfig)),
        ("netstat", std::sync::Arc::new(network_console::Netstat)),
        ("netsh", std::sync::Arc::new(netsh::Netsh)),
        ("reg", std::sync::Arc::new(registry::Reg)),
        ("wmic", std::sync::Arc::new(system_admin::Wmic)),
        ("systeminfo", std::sync::Arc::new(system_admin::Systeminfo)),
        ("secedit", std::sync::Arc::new(policy::Secedit)),
        ("auditpol", std::sync::Arc::new(policy::Auditpol)),
        ("tasklist", std::sync::Arc::new(process::Tasklist)),
        ("taskkill", std::sync::Arc::new(process::Taskkill)),
        ("net", std::sync::Arc::new(console::Net)),
        ("sc", std::sync::Arc::new(console::Sc)),
        ("sc.exe", std::sync::Arc::new(console::Sc)),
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

// Keeps the trait import used by the bindings above.
#[allow(unused_imports)]
use ExitStatus as _ExitStatus;
#[allow(unused_imports)]
use WindowsCommandContext as _WindowsCommandContext;
