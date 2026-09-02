# Embedding VCE

The `vce` crate is the supported boundary for applications built with VCE.
An application should depend on this crate—not on the workspace's `os`,
`shell`, or `engine` implementation crates.

```toml
[dependencies]
vce = "0.1"
```

VCE owns machine mechanics. The embedding application owns its product rules.
For example, an embedding application may decide that a firewall starts
disabled; VCE boots the machine, changes the real UFW files, executes the
shell, emits state events, and lets the application inspect the result.

## Public surface at a glance

| Need | API |
| --- | --- |
| Build and identify a machine | `Machine::builder`, `os_kind`, `display_name`, `hostname`, `default_user` |
| Configure through native semantics | `Machine::configuration`, `Configuration::run`, `run_checked`, `session` |
| Configure Unix files | `write_file`, `write_file_with_metadata`, `append_file`, `set_mode` |
| Open authenticated shell state | `Machine::session`, `login`, `Session::execute`, `execute_with_input` |
| Control long-running use | `Session::control`, `SessionControl`, controlled line/interactive runs |
| Discover structured support | `capabilities`, `supports`, `require` |
| Inspect OS state | `accounts`, `groups`, `services`, `firewall_rules`, `processes`, `file_metadata`, `password_policy`, `audit_policy`, `registry_values`, `preferences` |
| Configure structured Windows/macOS state | `set_password_policy`, `set_audit_policy`, `set_registry_value`, `set_preference` |
| Observe generic state | `read_file`, `path_exists`, `engine`, `subscribe`, `unsubscribe`, `time`, `advance_time` |

The facade also retains convenience mutators for Unix identity, UFW, modes,
and Linux systemd units (`add_user`, `add_group`, `add_user_to_group`,
`set_firewall_enabled`, `install_service`, and their related query/update
methods). Prefer `Configuration::run_checked` when an application specifically
needs native command validation; both routes mutate the same authoritative
state.

## Boot a machine

```rust
use vce::{Machine, OsKind, Timestamp};

fn main() -> Result<(), vce::MachineError> {
    let machine = Machine::builder(OsKind::Linux)
        .username("admin")
        .hostname("example-host")
        .boot_time(Timestamp::from_nanos(1_700_000_000_000_000_000))
        .build()?;
    Ok(())
}
```

`Machine` owns the booted OS and keeps it alive across any number of shell
sessions. The builder is deterministic: its defaults are `demo`, `vce`, and
the virtual epoch, and applications can set each value explicitly. User and
host names are normalized to portable lowercase OS names. Reserved system
account names such as `root` and `Administrator` are rejected with
`MachineError::InvalidConfiguration`, rather than producing a machine whose
standard session cannot authenticate.

## Configure the OS

Configuration is privileged machine construction. It performs changes through
the same commands and authoritative paths that ordinary sessions use.

```rust
use vce::{FileMode, Machine, OsKind};

fn main() -> Result<(), vce::MachineError> {
    let machine = Machine::builder(OsKind::Linux).build()?;
    let configuration = machine.configuration();

    configuration.write_file(
        "/etc/example.conf",
        b"enabled=yes\n",
        FileMode::FILE_644,
    )?;

    let result = configuration.run("ufw enable")?;
    assert!(result.success());

    let mut root = configuration.session()?;
    root.execute("groupadd operators")?;
    root.execute("useradd -m -g operators analyst")?;
    Ok(())
}
```

`write_file`, `append_file`, and `set_mode` are Unix configuration operations;
they write actual virtual files with Unix ownership and modes. `run` and
`session` use Bash on Linux, Zsh on macOS, and an Administrator PowerShell on
Windows, so registry, service, firewall, account, and package commands retain
their OS-specific semantics.

The application may randomize or load its own scenario before calling these
operations. VCE does not own scenario generation.

Use `write_file_with_metadata` when content, owner, group, and mode must become
visible together. Existing files are replaced in one Engine transaction and
new files are born with their final metadata:

```rust
configuration.write_file_with_metadata(
    "/opt/example/data.txt",
    b"evidence\n",
    "analyst",
    "staff",
    FileMode::FILE_600,
)?;
```

Use `run_checked` for construction steps that must succeed. A nonzero command
becomes `MachineError::CommandFailed`, retaining the complete `CommandOutput`.

## Open a user session

```rust
use vce::{Machine, OsKind, ShellChoice};

fn main() -> Result<(), vce::MachineError> {
    let machine = Machine::builder(OsKind::Linux).build()?;
    let mut session = machine.session(Some(ShellChoice::Bash))?;

    let first = session.execute("cd /etc")?;
    assert!(first.success());

    let second = session.execute("pwd")?;
    assert_eq!(second.stdout_text(), "/etc\n");
    Ok(())
}
```

A `Session` is persistent. Working directory, environment, shell state,
background work, and OS mutations survive between calls. `execute` captures
raw stdout and stderr bytes plus the exit status. `execute_with_input` supplies
stdin to commands such as `sudo -S`, `cat`, or an interactive prompt used in
line-oriented mode.

Use `Machine::login` when the username, password, or shell is selected by the
application. Authentication is real VCE OS authentication and records the
login attempt.

## Control a session

`Session::control` returns a cloneable, thread-safe handle. Another thread may
call `cancel`, set a wall-clock timeout, or clear it. `execute` reports
`SessionError::Cancelled` or `SessionError::DeadlineExceeded` distinctly.
`run_interactive_controlled` and `run_line_controlled` return `SessionOutcome`
and the interactive path restores the host terminal while unwinding.

```rust
use std::time::Duration;

let mut session = machine.session(None)?;
let control = session.control();
control.set_timeout(Duration::from_secs(30));
let output = session.execute("apt update")?;
```

Cancellation is cooperative. Interactive terminal reads and line-mode command
boundaries observe it; ordinary captured commands observe it before and after
execution.

## Structured OS state and capabilities

`Machine::capabilities`, `supports`, and `require` use semantic capabilities,
not command names. Unsupported structured operations return
`MachineError::UnsupportedCapability` rather than guessing.

Linux currently exposes structured accounts, groups, systemd services, UFW
rules, processes, and Unix file metadata. macOS exposes accounts, groups,
processes, preferences, and Unix file metadata. Windows exposes processes,
registry values, password/lockout policy, and audit policy. The capability
enum also names planned OS-owned surfaces so an
embedder can ask honestly whether a profile implements them.

| Capability | Linux | macOS | Windows |
| --- | :---: | :---: | :---: |
| Checked command execution | Yes | Yes | Yes |
| Session cancellation | Yes | Yes | Yes |
| Identity | Yes | Yes | No |
| Services | Yes | No | No |
| Firewall rules | Yes | No | No |
| File metadata | Yes | Yes | No |
| Processes | Yes | Yes | Yes |
| Authentication policy | No | No | Yes |
| Audit policy | No | No | Yes |
| Registry | No | No | Yes |
| Preferences | No | Yes | No |

The remaining variants (`Packages`, `PackageUpdates`, `StartupEntries`,
`ScheduledTasks`, and `FileAcls`) are discovery points for planned structured
facades and currently return unsupported on every profile. Native commands may
still expose implemented state that does not yet have a structured facade.

These public models are facades over OS state, never new authorities. Process
state remains owned by each OS process namespace; Linux services remain unit,
wants, and runtime files; UFW remains `/etc/ufw`; Windows policy remains in the
registry; macOS preferences remain plist files. Engine knows only generic
objects, authorization data, events, time, and I/O.

## Inspect state

For common file checks, use the machine facade:

```rust
use vce::{Machine, OsKind};

fn main() -> Result<(), vce::MachineError> {
    let machine = Machine::builder(OsKind::Linux).build()?;
    let config = machine.read_file("/etc/ufw/ufw.conf")?;
    assert!(config.is_some());
    assert_eq!(machine.read_file("/missing")?, None);
    assert!(machine.path_exists("/var/lib/dpkg/status"));
    Ok(())
}
```

`Machine::engine` exposes the generic object API for applications that need
metadata, object identity, detached namespaces, or exact event correlation.
The relevant Engine types are re-exported by `vce`, so an embedding application
still needs only one dependency. Generic Engine writes are deliberately
low-level; use OS commands or `Configuration` when a change has OS semantics.

`read_file` returns `None` for a missing path or for an object without file
bytes. Invalid virtual paths and authorization failures remain errors.

## Observe changes

Engine mutations dispatch events synchronously. A callback sees committed
state before the mutating command returns.

```rust
use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
use vce::{EventType, Machine, OsKind};

fn main() -> Result<(), vce::MachineError> {
    let machine = Machine::builder(OsKind::Linux).build()?;
    let writes = Arc::new(AtomicUsize::new(0));
    let observed = Arc::clone(&writes);

    let subscription = machine.subscribe(EventType::ObjectWritten, move |_event| {
        observed.fetch_add(1, Ordering::Relaxed);
    });

    machine.configuration().run("ufw enable")?;
    assert!(writes.load(Ordering::Relaxed) > 0);
    machine.unsubscribe(subscription);
    Ok(())
}
```

Callbacks may re-enter the machine's Engine. They should remain short; an
application can hand expensive work to its own executor.

## Virtual time

`Machine::time` reads the deterministic clock and `Machine::advance_time`
moves it forward. File timestamps, process start times, logs, and commands all
observe the same clock.

## API stability

The supported application boundary is the public surface of the `vce` crate.
The layer crates remain independently documented because they implement the
architecture, but external VCE applications should not couple themselves to
their module layout. New application capabilities belong on `Machine`,
`Configuration`, `Session`, or another VCE-owned facade.

## Errors

Boot and configuration failures use `MachineError`. OS, Engine, and Session
causes participate in the standard Rust error chain. Authentication failures,
invalid machine configuration, unsupported operations, unsupported semantic
capabilities, and nonzero checked commands remain distinct variants.

`Configuration::run` returns nonzero command output normally. Use
`run_checked` when nonzero status should become `MachineError::CommandFailed`;
the variant retains the complete `CommandOutput` for status, stdout, and
stderr inspection. Session cancellation and deadlines are distinct
`SessionError` and `SessionOutcome` variants.

## Consumer smoke application

The workspace includes `test-apps/api-smoke`, a separate package that depends
only on the public `vce` crate. It boots every OS profile and exercises builder
normalization, capabilities, structured state, native-command convergence,
file metadata, arbitrary modes, events, virtual time, authentication,
persistent Bash/Zsh/PowerShell/cmd sessions, stdin, registry and policy state,
and preference values containing XML metacharacters.

Run it as an application or through the workspace tests:

```sh
cargo run -p vce-api-smoke
cargo test -p vce-api-smoke
```
